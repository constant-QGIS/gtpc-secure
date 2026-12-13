#!/usr/bin/env python3
"""
GTPC Secure — Service de nettoyage des sessions frauduleuses (modules C, D, E).

Service PRIVILEGIE, separe du moteur (comme le dashboard en est separe), a
lancer avec sudo. Il ne modifie JAMAIS le coeur Open5GS, et n'ecrit PAS dans la
base SQLite partagee (pour ne pas interferer avec le moteur/dashboard non-root) :
il publie son etat dans sessions_nettoyage.json, que le dashboard lit.

Role :
 1. Identification (C) : capture en continu le GTP-C vers/depuis le SGW-C et
    tient un registre des sessions creees par des sources HORS-COEUR, par cle
    (F-TEID S11 du SGW-C, EBI) -> {source du CSR, IMSI, horodatage}.
 2. Suppression (D) : lit l'etat publie par le moteur (etat_systeme.json). Quand
    une source hors-coeur vient d'etre BLOQUEE, envoie les Delete Session Request
    des sessions qu'elle a creees, en usurpant le MME, a debit controle.
 3. Verification (E) : capture les Delete Session Response du SGW-C, les classe
    par cause (REQUEST_ACCEPTED / CONTEXT_NOT_FOUND / autres / sans reponse),
    et publie le bilan.

Surete : on ne supprime que les sessions des sources en mode "blocage" (par
construction du moteur, les equipements du coeur sont mis en "limitation", jamais
en "blocage"). Sur S11, le seul emetteur legitime de CSR est le MME : toute
session creee par une source hors-coeur est donc illegitime par nature.
"""
import json
import os
import socket
import subprocess
import threading
import time
from collections import Counter, deque

from scapy.contrib.gtp_v2 import (GTPHeader, GTPV2CreateSessionRequest,
                                  GTPV2CreateSessionResponse,
                                  GTPV2DeleteSessionRequest,
                                  GTPV2DeleteSessionResponse,
                                  IE_EPSBearerID, IE_Cause)
from scapy.layers.inet import IP, UDP
from scapy.sendrecv import AsyncSniffer
from scapy.utils import PcapReader

import config

MME       = config.IP_MME
SGWC      = config.IP_SGWC
PORT      = config.PORT_GTPC
IFACE     = config.INTERFACE
COEUR     = set(config.EQUIPEMENTS_COEUR)
DEBIT     = getattr(config, "DEBIT_SUPPRESSION_PAR_SEC", 30)
GRACE     = getattr(config, "DELAI_REPONSES_SECONDES", 3)
TTL       = getattr(config, "REGISTRE_TTL_SECONDES", 600)
MAX_SESS  = getattr(config, "REGISTRE_MAX_SESSIONS", 20000)
ETAT_FICHIER     = "etat_systeme.json"
SESSIONS_FICHIER = "sessions_nettoyage.json"
PCAP_REP  = "/tmp/gtpc_nettoyage_reponses.pcap"

NOMS_CAUSE = {16: "REQUEST_ACCEPTED", 64: "CONTEXT_NOT_FOUND"}
_lock = threading.Lock()


def walk(buf):
    i, out = 0, []
    while i + 4 <= len(buf):
        t = buf[i]; ln = (buf[i + 1] << 8) | buf[i + 2]
        out.append((t, i + 4, ln)); i = i + 4 + ln
    return out


def tbcd(b):
    s = ""
    for o in b:
        s += str(o & 0x0f)
        if (o >> 4) != 0x0f:
            s += str((o >> 4) & 0x0f)
    return s


def ebi_du_csr(body):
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


class Registre:
    def __init__(self):
        self._csr = {}
        self._sessions = {}
        self._par_source = {}

    def noter_csr(self, seq, source, imsi, ebi):
        if source in COEUR:
            return
        self._csr[seq] = (source, imsi, ebi)
        if len(self._csr) > MAX_SESS:
            self._csr.pop(next(iter(self._csr)))

    def noter_reponse(self, seq, teid):
        infos = self._csr.pop(seq, None)
        if infos is None:
            return
        source, imsi, ebi = infos
        cle = (teid, ebi)
        self._sessions[cle] = {"source": source, "imsi": imsi, "ts": time.time()}
        self._par_source.setdefault(source, set()).add(cle)
        if len(self._sessions) > MAX_SESS:
            self._retirer(min(self._sessions, key=lambda k: self._sessions[k]["ts"]))

    def sessions_de(self, source):
        with _lock:
            out = []
            for cle in list(self._par_source.get(source, set())):
                v = self._sessions.get(cle)
                if v:
                    out.append((cle[0], cle[1], v["imsi"]))
            return out

    def _retirer(self, cle):
        v = self._sessions.pop(cle, None)
        if v:
            s = self._par_source.get(v["source"])
            if s:
                s.discard(cle)
                if not s:
                    self._par_source.pop(v["source"], None)

    def retirer_plusieurs(self, cles):
        with _lock:
            for cle in cles:
                self._retirer(cle)

    def purger(self):
        with _lock:
            limite = time.time() - TTL
            for cle in [k for k, v in self._sessions.items() if v["ts"] < limite]:
                self._retirer(cle)

    def total(self):
        with _lock:
            return len(self._sessions)


class ServiceNettoyage:
    def __init__(self):
        self.registre = Registre()
        self.sniffer = None
        self.deja_nettoyees = set()
        self.cumul = Counter()
        self.par_source = {}
        self.journal = deque(maxlen=50)

    def _sur_paquet(self, p):
        try:
            if GTPHeader not in p or IP not in p:
                return
            seq = p[GTPHeader].seq
            if GTPV2CreateSessionRequest in p:
                body = bytes(p[GTPV2CreateSessionRequest]); imsi = None
                for t, off, ln in walk(body):
                    if t == 1:
                        imsi = tbcd(body[off:off + ln]); break
                ebi = ebi_du_csr(body)
                with _lock:
                    self.registre.noter_csr(seq, p[IP].src, imsi, ebi if ebi is not None else 5)
            elif GTPV2CreateSessionResponse in p:
                body = bytes(p[GTPV2CreateSessionResponse]); teid = None
                for t, off, ln in walk(body):
                    if t == 87 and (body[off] & 0x3f) == 11:
                        teid = int.from_bytes(body[off + 1:off + 5], 'big')
                if teid is not None:
                    with _lock:
                        self.registre.noter_reponse(seq, teid)
        except Exception:
            return

    def demarrer_capture(self):
        self.sniffer = AsyncSniffer(
            iface=IFACE, filter=f"udp port {PORT} and host {SGWC}",
            prn=self._sur_paquet, store=False)
        self.sniffer.start()

    def _note(self, source, texte):
        self.journal.appendleft({"ts": time.strftime("%H:%M:%S"),
                                 "source": source, "texte": texte})
        print(f"[nettoyage] {source} : {texte}", flush=True)

    def nettoyer_source(self, source):
        sessions = self.registre.sessions_de(source)
        if not sessions:
            self._note(source, "aucune session identifiee (capture incomplete ?)")
            return

        if os.path.exists(PCAP_REP):
            os.remove(PCAP_REP)
        cap = subprocess.Popen(
            ["dumpcap", "-i", IFACE, "-q",
             "-f", f"host {SGWC} and host {MME} and udp port {PORT}", "-w", PCAP_REP],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)

        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        seq = 0x300000
        seqmap = {}
        for teid, ebi, imsi in sessions:
            seq = (seq + 1) & 0xFFFFFF
            seqmap[seq] = (teid, ebi)
            try:
                sock.sendto(bytes(paquet_delete(teid, seq, ebi)), (SGWC, 0))
            except Exception:
                pass
            if len(seqmap) % DEBIT == 0:
                time.sleep(1)
        sock.close()
        time.sleep(GRACE)
        cap.terminate()
        time.sleep(1)

        par_cause = Counter()
        vus = set()
        confirmes_cles = []
        try:
            for p in PcapReader(PCAP_REP):
                if GTPV2DeleteSessionResponse not in p:
                    continue
                rseq = p[GTPHeader].seq
                if rseq not in seqmap or rseq in vus:
                    continue
                vus.add(rseq)
                cause = next((ie.Cause for ie in p[GTPV2DeleteSessionResponse].IE_list
                              if isinstance(ie, IE_Cause)), None)
                nom = NOMS_CAUSE.get(cause, f"AUTRE({cause})")
                par_cause[nom] += 1
                if nom in ("REQUEST_ACCEPTED", "CONTEXT_NOT_FOUND"):
                    confirmes_cles.append(seqmap[rseq])
        except FileNotFoundError:
            pass

        self.registre.retirer_plusieurs(confirmes_cles)

        envoyes = len(seqmap)
        confirmes = par_cause.get("REQUEST_ACCEPTED", 0)
        absents = par_cause.get("CONTEXT_NOT_FOUND", 0)
        sans_reponse = envoyes - len(vus)
        self.cumul.update({"supprimees": confirmes, "deja_absentes": absents})
        self.par_source[source] = {
            "sessions": len(sessions), "envoyes": envoyes, "recues": len(vus),
            "supprimees": confirmes, "deja_absentes": absents,
            "sans_reponse": sans_reponse, "ts": time.strftime("%H:%M:%S"),
        }
        self._note(source, f"{confirmes} supprimee(s), {absents} deja absente(s), "
                           f"{sans_reponse} sans reponse (sur {envoyes} envoyes)")
        self._publier()

    def _publier(self):
        donnees = {
            "sessions_suivies": self.registre.total(),
            "total_supprimees": self.cumul.get("supprimees", 0),
            "total_deja_absentes": self.cumul.get("deja_absentes", 0),
            "par_source": self.par_source,
            "journal": list(self.journal),
            "maj": time.strftime("%H:%M:%S"),
        }
        tmp = SESSIONS_FICHIER + ".tmp"
        with open(tmp, "w") as f:
            json.dump(donnees, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, SESSIONS_FICHIER)

    def boucle(self):
        while True:
            try:
                with open(ETAT_FICHIER) as f:
                    etat = json.load(f)
            except (FileNotFoundError, json.JSONDecodeError):
                etat = {}
            bloquees = etat.get("sources_bloquees", {})
            a_nettoyer = {s for s, info in bloquees.items()
                          if info.get("mode") == "blocage" and s not in COEUR}
            for source in a_nettoyer - self.deja_nettoyees:
                self.deja_nettoyees.add(source)
                self._note(source, "source bloquee -> nettoyage de ses sessions")
                try:
                    self.nettoyer_source(source)
                except Exception as e:
                    self._note(source, f"echec du nettoyage : {e}")
            self.deja_nettoyees &= a_nettoyer
            self.registre.purger()
            self._publier()
            time.sleep(1)

    def demarrer(self):
        if os.geteuid() != 0:
            raise SystemExit("Ce service doit etre lance avec sudo (capture + raw socket).")
        self.demarrer_capture()
        print(f"GTPC Secure — nettoyage des sessions actif (interface {IFACE}). "
              f"Ctrl+C pour arreter.", flush=True)
        self._publier()
        try:
            self.boucle()
        except KeyboardInterrupt:
            if self.sniffer:
                self.sniffer.stop()
            print("\nArret du service de nettoyage.", flush=True)


if __name__ == "__main__":
    ServiceNettoyage().demarrer()
