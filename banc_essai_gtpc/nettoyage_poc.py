#!/usr/bin/env python3
"""GTPC Secure - nettoyage externe des sessions GTP-C creees par une attaque.

v4 : ajoute la RECEPTION et le TRAITEMENT des Delete Session Response
(verification par cause : REQUEST_ACCEPTED / CONTEXT_NOT_FOUND / autres /
sans reponse), sans AUCUNE modification du coeur Open5GS.

Modele (strictement externe au coeur) :
 1. On capture le trafic GTP-C de la source attaquante vers le SGW-C pendant
    l'attaque (filtre sur l'IP attaquante -> on ne reconstitue QUE des sessions
    illegitimes ; sur S11 le seul emetteur legitime de CSR est le MME).
 2. On reconstitue chaque session par correlation Create Session Request /
    Create Session Response sur le numero de sequence, et on retient la cle
    (F-TEID S11 du SGW-C, EBI). L'IMSI n'est qu'une etiquette lisible.
 3. On emet les Delete Session Request en usurpant le MME, a debit controle.
 4. On capture les reponses du SGW-C (SGW-C <-> MME) et on les classe par cause.
"""
import os, socket, subprocess, time, shutil
from collections import Counter
from scapy.contrib.gtp_v2 import (GTPHeader, GTPV2CreateSessionRequest,
                                  GTPV2CreateSessionResponse,
                                  GTPV2DeleteSessionRequest,
                                  GTPV2DeleteSessionResponse,
                                  IE_EPSBearerID, IE_Cause)
from scapy.layers.inet import IP, UDP
from scapy.utils import PcapReader
from scapy.all import conf

MME   = os.getenv("MME", "172.22.0.9")
SGWC  = os.getenv("CIBLE", "172.22.0.5")
CIBLE_NETTOYAGE = os.getenv("CIBLE_NETTOYAGE", "172.22.0.66")
PORT  = 2123
IFACE = os.getenv("GTPC_IFACE") or conf.route.route(SGWC)[0]
DEBIT = int(os.getenv("DEBIT_SUPPR", "30"))
GRACE = float(os.getenv("GRACE", "3"))          # delai d'attente des reponses
COEUR = set((os.getenv("COEUR") or
             "172.22.0.9,172.22.0.5,172.22.0.8,172.22.0.6,172.22.0.7").split(","))
PCAP_SESS = "/tmp/nettoyage_sessions.pcap"
PCAP_REP  = "/tmp/nettoyage_reponses.pcap"
NOMS_CAUSE = {16: "REQUEST_ACCEPTED", 64: "CONTEXT_NOT_FOUND"}


def walk(buf):
    """Parcourt une suite d'IE GTPv2 : rend (type, offset_valeur, longueur)."""
    i, out = 0, []
    while i + 4 <= len(buf):
        t = buf[i]; ln = (buf[i + 1] << 8) | buf[i + 2]
        out.append((t, i + 4, ln)); i = i + 4 + ln
    return out


def tbcd(b):
    """Decode un IMSI encode en TBCD."""
    s = ""
    for o in b:
        s += str(o & 0x0f)
        if (o >> 4) != 0x0f:
            s += str((o >> 4) & 0x0f)
    return s


def ebi_du_csr(body):
    """EBI = IE 73, a l'interieur de l'IE groupe Bearer Context to be created (93)."""
    for t, off, ln in walk(body):
        if t == 93:
            for t2, off2, ln2 in walk(body[off:off + ln]):
                if t2 == 73:
                    return body[off + off2]
    return None


def paquet_delete(teid, seq, ebi):
    return (IP(src=MME, dst=SGWC) / UDP(sport=PORT, dport=PORT)
            / GTPHeader(teid=teid, seq=seq)
            / GTPV2DeleteSessionRequest(IE_list=[IE_EPSBearerID(EBI=ebi)]))


def lancer_capture(flt, out):
    if shutil.which("dumpcap"):
        return subprocess.Popen(["dumpcap", "-i", IFACE, "-f", flt, "-w", out, "-q"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), "dumpcap"
    if shutil.which("tcpdump"):
        return subprocess.Popen(["tcpdump", "-i", IFACE, "-w", out, flt],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), "tcpdump"
    raise RuntimeError("ni dumpcap ni tcpdump installe")


def main():
    for f in (PCAP_SESS, PCAP_REP):
        if os.path.exists(f):
            os.remove(f)

    # --- Surete : on ne nettoie jamais une source du coeur ---
    if CIBLE_NETTOYAGE in COEUR:
        print(f"[surete] {CIBLE_NETTOYAGE} est un equipement du coeur -> "
              f"AUCUNE suppression (limitation + alerte seulement).", flush=True)
        return

    # --- Phase 1 : capturer les sessions creees par l'attaquant ---
    cap, tool = lancer_capture(
        f"udp port {PORT} and host {CIBLE_NETTOYAGE}", PCAP_SESS)
    print(f"Capture ({tool}) -> {PCAP_SESS} | interface={IFACE} | "
          f"attaquant {CIBLE_NETTOYAGE}", flush=True)
    print("1) Lance l'attaque.  2) Entree ici quand elle est finie.", flush=True)
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    time.sleep(1)
    cap.terminate()
    time.sleep(1)

    # --- Reconstitution : cle (F-TEID S11, EBI), IMSI = etiquette ---
    imsi_par_seq, ebi_par_seq = {}, {}
    registre = {}          # (teid, ebi) -> imsi
    try:
        for p in PcapReader(PCAP_SESS):
            if GTPHeader not in p:
                continue
            seq = p[GTPHeader].seq
            if GTPV2CreateSessionRequest in p:
                body = bytes(p[GTPV2CreateSessionRequest]); imsi = None
                for t, off, ln in walk(body):
                    if t == 1:
                        imsi = tbcd(body[off:off + ln]); break
                if imsi:
                    imsi_par_seq[seq] = imsi
                    e = ebi_du_csr(body)
                    ebi_par_seq[seq] = e if e is not None else 5
            elif GTPV2CreateSessionResponse in p:
                body = bytes(p[GTPV2CreateSessionResponse]); teid = None
                for t, off, ln in walk(body):
                    if t == 87 and (body[off] & 0x3f) == 11:
                        teid = int.from_bytes(body[off + 1:off + 5], 'big')
                if teid is not None and seq in imsi_par_seq:
                    registre[(teid, ebi_par_seq.get(seq, 5))] = imsi_par_seq[seq]
    except FileNotFoundError:
        print("Aucun fichier de capture (dumpcap n'a rien ecrit ?).", flush=True)
        return

    print(f"[capture] {len(registre)} sessions reconstituees "
          f"(cle F-TEID S11 + EBI)", flush=True)
    if not registre:
        print("Rien a supprimer.", flush=True)
        return

    # --- Phase 2 : capturer les reponses puis emettre les Delete ---
    cap2, _ = lancer_capture(
        f"host {SGWC} and host {MME} and udp port {PORT}", PCAP_REP)
    time.sleep(1.5)

    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    seq = 0x300000
    seqmap = {}             # seq -> (teid, ebi, imsi)
    print(f"[nettoyage] {len(registre)} sessions a supprimer, debit {DEBIT}/s",
          flush=True)
    for (teid, ebi), imsi in registre.items():
        seq = (seq + 1) & 0xFFFFFF
        seqmap[seq] = (teid, ebi, imsi)
        sock.sendto(bytes(paquet_delete(teid, seq, ebi)), (SGWC, 0))
        if len(seqmap) % DEBIT == 0:
            time.sleep(1)
    sock.close()
    print(f"[nettoyage] {len(seqmap)} Delete envoyes. Attente des reponses "
          f"({GRACE}s)...", flush=True)
    time.sleep(GRACE)
    cap2.terminate()
    time.sleep(1)

    # --- Verification : classer les reponses par cause, apparier par seq ---
    par_cause = Counter()
    vus = set()
    for p in PcapReader(PCAP_REP):
        if GTPV2DeleteSessionResponse not in p:
            continue
        rseq = p[GTPHeader].seq
        if rseq not in seqmap or rseq in vus:
            continue          # pas une reponse a nous, ou doublon
        vus.add(rseq)
        cause = next((ie.Cause for ie in p[GTPV2DeleteSessionResponse].IE_list
                      if isinstance(ie, IE_Cause)), None)
        par_cause[NOMS_CAUSE.get(cause, f"AUTRE({cause})")] += 1

    envoyes = len(seqmap)
    confirmes = par_cause.get("REQUEST_ACCEPTED", 0)
    absents = par_cause.get("CONTEXT_NOT_FOUND", 0)
    autres = sum(v for k, v in par_cause.items()
                 if k not in ("REQUEST_ACCEPTED", "CONTEXT_NOT_FOUND"))
    sans_reponse = envoyes - len(vus)

    print("\n========== BILAN DU NETTOYAGE ==========", flush=True)
    print(f"  Sessions reconstituees      : {len(registre)}", flush=True)
    print(f"  Delete Session Request emis : {envoyes}", flush=True)
    print(f"  Reponses recues             : {len(vus)}", flush=True)
    print(f"    - supprimees (ACCEPTED)   : {confirmes}", flush=True)
    print(f"    - deja absentes (NOT_FOUND): {absents}", flush=True)
    if autres:
        for k, v in par_cause.items():
            if k not in ("REQUEST_ACCEPTED", "CONTEXT_NOT_FOUND"):
                print(f"    - {k} : {v}", flush=True)
    print(f"  Sans reponse (perdu/timeout): {sans_reponse}", flush=True)
    print(f"\n  >>> {confirmes} session(s) effectivement supprimee(s) et "
          f"confirmee(s) par le SGW-C.", flush=True)


if __name__ == "__main__":
    main()
