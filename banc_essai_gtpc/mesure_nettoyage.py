#!/usr/bin/env python3
"""Mesure autonome (ne modifie pas nettoyage_poc.py) : capture + attaque,
puis analyse, envoi des Delete avec capture des reponses, et 2 mesures.
A lancer avec sudo depuis ~/banc_essai_gtpc."""
import os, socket, subprocess, time
from collections import defaultdict, Counter
from scapy.contrib.gtp_v2 import (GTPHeader, GTPV2CreateSessionRequest,
                                  GTPV2CreateSessionResponse,
                                  GTPV2DeleteSessionRequest,
                                  GTPV2DeleteSessionResponse,
                                  IE_EPSBearerID, IE_Cause)
from scapy.layers.inet import IP, UDP
from scapy.utils import PcapReader
from scapy.all import conf

MME, SGWC, PORT = "172.22.0.9", "172.22.0.5", 2123
IFACE = conf.route.route(SGWC)[0]
HERE = os.path.dirname(os.path.abspath(__file__))
PCAP_ATT, PCAP_REP = "/tmp/mesure_attaque.pcap", "/tmp/mesure_reponses.pcap"

def walk(buf):
    i, out = 0, []
    while i + 4 <= len(buf):
        t = buf[i]; ln = (buf[i+1] << 8) | buf[i+2]
        out.append((t, i+4, ln)); i += 4 + ln
    return out

def tbcd(b):
    s = ""
    for o in b:
        s += str(o & 0xf)
        if (o >> 4) != 0xf: s += str((o >> 4) & 0xf)
    return s

def ebi_du_csr(body):
    for t, off, ln in walk(body):
        if t == 93:
            for t2, off2, ln2 in walk(body[off:off+ln]):
                if t2 == 73:
                    return body[off+off2]
    return None

def paquet_delete(teid, seq, ebi):
    return (IP(src=MME, dst=SGWC)/UDP(sport=PORT, dport=PORT)
            /GTPHeader(teid=teid, seq=seq)
            /GTPV2DeleteSessionRequest(IE_list=[IE_EPSBearerID(EBI=ebi)]))

def dumpcap(flt, out):
    return subprocess.Popen(["dumpcap", "-i", IFACE, "-f", flt, "-w", out, "-q"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def main():
    for f in (PCAP_ATT, PCAP_REP):
        if os.path.exists(f): os.remove(f)
    print(f"Interface = {IFACE}", flush=True)

    # Phase 1 : capture pendant l'attaque
    cap1 = dumpcap(f"udp port {PORT} and host {SGWC}", PCAP_ATT)
    time.sleep(1.5)
    print("Attaque 20 s en cours...", flush=True)
    subprocess.run(["python3", os.path.join(HERE, "attaque_flood.py")],
                   env={**os.environ, "DUREE": os.getenv("DUREE","10"), "RATE": os.getenv("RATE","20"), "POOL": os.getenv("POOL","500")})
    time.sleep(1.5)
    cap1.terminate(); time.sleep(1)

    # Analyse : registre (dedup IMSI, comme le script actuel) + multiplicite + EBI
    req, ebis, pairs = {}, {}, []
    for p in PcapReader(PCAP_ATT):
        if GTPHeader not in p: continue
        seq = p[GTPHeader].seq
        if GTPV2CreateSessionRequest in p:
            body = bytes(p[GTPV2CreateSessionRequest]); imsi = None
            for t, off, ln in walk(body):
                if t == 1: imsi = tbcd(body[off:off+ln]); break
            if imsi:
                req[seq] = imsi
                e = ebi_du_csr(body)
                if e is not None: ebis[imsi] = e
        elif GTPV2CreateSessionResponse in p:
            body = bytes(p[GTPV2CreateSessionResponse]); teid = None
            for t, off, ln in walk(body):
                if t == 87 and (body[off] & 0x3f) == 11:
                    teid = int.from_bytes(body[off+1:off+5], 'big')
            if teid is not None and seq in req:
                pairs.append((req[seq], teid))

    registre = {}
    for imsi, teid in pairs: registre[imsi] = teid
    par = defaultdict(set)
    for imsi, teid in pairs: par[imsi].add(teid)
    multi = {k: v for k, v in par.items() if len(v) > 1}

    # Phase 2 : capture des reponses + envoi des Delete
    cap2 = dumpcap(f"host {SGWC} and host {MME} and udp port {PORT}", PCAP_REP)
    time.sleep(1.5)
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    seq, seqmap = 0x300000, {}
    for imsi, teid in registre.items():
        seq = (seq + 1) & 0xFFFFFF
        ebi = ebis.get(imsi, 5)
        seqmap[seq] = (imsi, teid, ebi)
        sock.sendto(bytes(paquet_delete(teid, seq, ebi)), (SGWC, 0))
        if len(seqmap) % 30 == 0: time.sleep(1)
    sock.close()
    time.sleep(3)
    cap2.terminate(); time.sleep(1)

    # Mesure 1 : reponses par cause
    NOMS = {16: "REQUEST_ACCEPTED", 64: "CONTEXT_NOT_FOUND"}
    c, tot = Counter(), 0
    for p in PcapReader(PCAP_REP):
        if GTPV2DeleteSessionResponse in p:
            tot += 1
            cause = next((ie.Cause for ie in p[GTPV2DeleteSessionResponse].IE_list
                          if isinstance(ie, IE_Cause)), None)
            c[NOMS.get(cause, f"AUTRE({cause})")] += 1

    print("\n========== RESULTATS ==========")
    print(f"couples (IMSI,TEID) correles : {len(pairs)}")
    print(f"registre (dedup par IMSI)    : {len(registre)} sessions")
    print(f"EBI rencontres dans les CSR  : {sorted(set(ebis.values())) or 'aucun'}")
    print(f"Delete envoyes               : {len(seqmap)}")
    print(f"\nMESURE 1 - Delete Session Response capturees : {tot}")
    for k, v in c.items(): print(f"   {k}: {v}")
    print(f"\nMESURE 2 - multiplicite IMSI -> TEID")
    print(f"   IMSI distincts : {len(par)} | TEID S11 distincts : {len({t for _, t in pairs})}")
    print(f"   IMSI ayant PLUSIEURS TEID distincts : {len(multi)}")
    for k in list(multi)[:5]: print(f"      {k} -> {len(multi[k])} TEID")

if __name__ == "__main__":
    main()
