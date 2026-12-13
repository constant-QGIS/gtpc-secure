#!/usr/bin/env python3
"""
GTPC Secure - simulateur de reseau vivant (abonnes legitimes), a ETATS.
Client UDP normal : envoie les CSR depuis SA PROPRE adresse et RECOIT les
reponses sur sa socket liee au port 2123. Plus de sniffing ni de sudo.
"""
import math, os, random, socket, threading, time
from collections import Counter
from scapy.contrib.gtp_v2 import (GTPHeader, GTPV2CreateSessionResponse,
                                  GTPV2DeleteSessionResponse,
                                  GTPV2DeleteSessionRequest,
                                  IE_EPSBearerID, IE_Cause)

TARGET_SGWC = os.getenv("CIBLE", "172.22.0.5"); PORT = 2123
CAPACITE = 1024
CENTRE = int(os.getenv("OCC_CENTRE", "105"))
AMPLITUDE = int(os.getenv("OCC_AMPL", "22"))
PERIODE = float(os.getenv("OCC_PERIODE", "140"))
_pool_env = os.getenv("POOL")
POOL = int(_pool_env) if _pool_env else max(172, CENTRE + AMPLITUDE + 50)
MAX_PAR_PAS = int(os.getenv("MAX_PAR_PAS", "10"))
PENDING_TIMEOUT = 4.0
DELETE_TIMEOUT = 4.0
INCONNU_TTL = float(os.getenv("INCONNU_TTL", "60"))
COOLDOWN = float(os.getenv("COOLDOWN", "12"))
REPONSE_TTL = 15.0
PAS = 1.0

TEMPLATE = bytes.fromhex("0100080000010121436587f04b000800534309608937133556000d001800f110000100f11000019b015300030000f11052000100064d000a0000100000000002000000570009008a000000adac160009570009018700000000ac1600074700090008696e7465726e6574800001000063000100014f00050001000000007f0001000048000800000f4240000f42405d001f0049000100055000160061090000000000000000000000000000000000000000720002000000")
IMSI_OFF = 4; TEID_OFF = 72

_lock = threading.Lock(); _seq = 0; _teid = 0x100000
creations_recues = {}
suppressions_recues = {}
resp_lock = threading.Lock()
stop_event = threading.Event()


def next_seq():
    global _seq
    with _lock:
        _seq = (_seq + 1) & 0xFFFFFF
        return _seq


def next_teid():
    global _teid
    with _lock:
        _teid = (_teid + 1) & 0xFFFFFFFF
        return _teid


def imsi_for(i):
    return f"0010100{i:08d}"


def tbcd(imsi):
    s = imsi if len(imsi) % 2 == 0 else imsi + 'f'
    o = bytearray()
    for i in range(0, len(s), 2):
        a, b = s[i], s[i + 1]
        o.append((0xf0 | int(a, 16)) if b == 'f' else ((int(b, 16) << 4) | int(a, 16)))
    return bytes(o)


def walk(buf):
    i, out = 0, []
    while i + 4 <= len(buf):
        t = buf[i]; ln = (buf[i + 1] << 8) | buf[i + 2]
        out.append((t, i + 4, ln)); i = i + 4 + ln
    return out


def octets_create(imsi, mme_teid, seq):
    body = bytearray(TEMPLATE)
    body[IMSI_OFF:IMSI_OFF + 8] = tbcd(imsi)
    body[TEID_OFF:TEID_OFF + 4] = mme_teid.to_bytes(4, 'big')
    return bytes(GTPHeader(gtp_type=32, teid=0, seq=seq) / bytes(body))


def octets_delete(sgw_teid, seq):
    return bytes(GTPHeader(teid=sgw_teid, seq=seq)
                 / GTPV2DeleteSessionRequest(IE_list=[IE_EPSBearerID(EBI=5)]))


def ip_locale(cible):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((cible, PORT))
        return s.getsockname()[0]
    finally:
        s.close()


def on_message(data):
    try:
        p = GTPHeader(data)
        seq = p.seq
        if GTPV2CreateSessionResponse in p:
            raw = bytes(p[GTPV2CreateSessionResponse]); teid = None
            for t, off, ln in walk(raw):
                if t == 87 and (raw[off] & 0x3f) == 11:
                    teid = int.from_bytes(raw[off + 1:off + 5], 'big')
            if teid is not None:
                with resp_lock:
                    creations_recues[seq] = (teid, time.time())
        elif GTPV2DeleteSessionResponse in p:
            cause = next((ie.Cause for ie in p[GTPV2DeleteSessionResponse].IE_list
                          if isinstance(ie, IE_Cause)), None)
            with resp_lock:
                suppressions_recues[seq] = (cause, time.time())
    except Exception:
        pass


def recepteur(sock):
    while not stop_event.is_set():
        try:
            data, _ = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        on_message(data)


def main():
    gen_ip = os.getenv("GEN_IP") or ip_locale(TARGET_SGWC)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((gen_ip, PORT))
    except OSError as e:
        raise SystemExit(f"Impossible de lier {gen_ip}:{PORT} ({e}). "
                         f"Port deja pris ? Essaie GEN_IP=<autre_ip>.")
    sock.settimeout(0.5)
    threading.Thread(target=recepteur, args=(sock,), daemon=True).start()

    etats = {i: {"etat": "LIBRE", "seq": None, "teid": None, "ts": 0.0}
             for i in range(1, POOL + 1)}
    c = Counter()

    def dans(etat):
        return [i for i, e in etats.items() if e["etat"] == etat]

    def attacher():
        libs = dans("LIBRE")
        if not libs:
            return
        idx = random.choice(libs)
        seq = next_seq()
        try:
            sock.sendto(octets_create(imsi_for(idx), next_teid(), seq), (TARGET_SGWC, PORT))
        except OSError:
            return
        etats[idx] = {"etat": "CREATION_EN_ATTENTE", "seq": seq, "teid": None, "ts": time.time()}
        c["csr_envoyes"] += 1

    def detacher():
        actifs = dans("ACTIF")
        if not actifs:
            return
        idx = random.choice(actifs)
        teid = etats[idx]["teid"]
        seq = next_seq()
        try:
            sock.sendto(octets_delete(teid, seq), (TARGET_SGWC, PORT))
        except OSError:
            return
        etats[idx] = {"etat": "SUPPRESSION_EN_ATTENTE", "seq": seq, "teid": teid, "ts": time.time()}
        c["deletes_envoyes"] += 1

    pct = round(100 * CENTRE / CAPACITE)
    print(f"Reseau vivant a etats | centre={CENTRE} (~{pct}%) +/-{AMPLITUDE} | "
          f"periode={int(PERIODE)}s | pool={POOL} | source={gen_ip} | reception=socket", flush=True)
    print("Ctrl+C = fermeture propre des sessions actives.", flush=True)

    t0 = time.time(); lastp = 0.0
    try:
        while not stop_event.is_set():
            now = time.time()
            for idx in dans("CREATION_EN_ATTENTE"):
                e = etats[idx]
                with resp_lock:
                    got = creations_recues.pop(e["seq"], None)
                if got is not None:
                    etats[idx] = {"etat": "ACTIF", "seq": None, "teid": got[0], "ts": now}
                    c["creations_confirmees"] += 1
                elif now - e["ts"] > PENDING_TIMEOUT:
                    etats[idx] = {"etat": "INCONNU", "seq": None, "teid": None, "ts": now}
                    c["creations_inconnues"] += 1
            for idx in dans("SUPPRESSION_EN_ATTENTE"):
                e = etats[idx]
                with resp_lock:
                    got = suppressions_recues.pop(e["seq"], None)
                if got is not None:
                    c["suppressions_confirmees"] += 1
                    etats[idx] = {"etat": "COOLDOWN", "seq": None, "teid": None, "ts": now}
                elif now - e["ts"] > DELETE_TIMEOUT:
                    c["suppressions_inconnues"] += 1
                    etats[idx] = {"etat": "COOLDOWN", "seq": None, "teid": None, "ts": now}
            for idx in dans("INCONNU"):
                if now - etats[idx]["ts"] > INCONNU_TTL:
                    etats[idx] = {"etat": "LIBRE", "seq": None, "teid": None, "ts": now}
            for idx in dans("COOLDOWN"):
                if now - etats[idx]["ts"] > COOLDOWN:
                    etats[idx] = {"etat": "LIBRE", "seq": None, "teid": None, "ts": now}
            cible = CENTRE + AMPLITUDE * math.sin(2 * math.pi * (now - t0) / PERIODE) + random.uniform(-3, 3)
            cible = max(0, min(POOL, cible))
            n_actifs = len(dans("ACTIF"))
            n_attente = len(dans("CREATION_EN_ATTENTE"))
            n_inconnus = len(dans("INCONNU"))
            n_effectif = n_actifs + n_attente + n_inconnus
            diff = int(round(cible - n_effectif))
            if diff > 0:
                for _ in range(min(diff, MAX_PAR_PAS)):
                    attacher()
            elif diff < 0:
                for _ in range(min(-diff, MAX_PAR_PAS)):
                    detacher()
            with resp_lock:
                for d in (creations_recues, suppressions_recues):
                    for s in [s for s, v in d.items() if now - v[1] > REPONSE_TTL]:
                        del d[s]
            if now - lastp >= 5:
                lastp = now
                print(f"[reseau] actifs~{n_actifs:3d} cible~{int(cible):3d} | "
                      f"attente={n_attente} inconnus={n_inconnus} | "
                      f"CSR={c['csr_envoyes']} crees_ok={c['creations_confirmees']} "
                      f"crees_inconnus={c['creations_inconnues']} | "
                      f"DEL={c['deletes_envoyes']} suppr_ok={c['suppressions_confirmees']} "
                      f"suppr_inconnus={c['suppressions_inconnues']}", flush=True)
            time.sleep(PAS)
    except KeyboardInterrupt:
        print("\nArret - fermeture des sessions actives...", flush=True)

    stop_event.set()
    for idx in dans("ACTIF") + dans("SUPPRESSION_EN_ATTENTE"):
        teid = etats[idx]["teid"]
        if teid:
            try:
                sock.sendto(octets_delete(teid, next_seq()), (TARGET_SGWC, PORT))
            except Exception:
                pass
    time.sleep(1)
    sock.close()
    print(f"Arrete | CSR={c['csr_envoyes']} crees_ok={c['creations_confirmees']} "
          f"suppr_ok={c['suppressions_confirmees']}", flush=True)


if __name__ == "__main__":
    main()
