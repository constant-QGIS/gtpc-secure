#!/usr/bin/env python3
"""
Collecteur d'occupation par equipement du coeur EPC (Open5GS) - GTPC Secure.
Suit EN DIRECT les logs de chaque conteneur et expose snapshot() pour /api/etat
sous la cle "occupation_nf". 100% reel : aucune valeur simulee.
"""
import re, shutil, subprocess, threading, time

CAP = 1024  # capacite dimensionnee de l'etude

NF = {
    "MME":     {"cont": "mme",  "pat": r"MME-UEs is now (\d+)",      "kind": "ue"},
    "SGW-C":   {"cont": "sgwc", "pat": r"SGWC-Sessions is now (\d+)", "kind": "sessions"},
    "SGW-U":   {"cont": "sgwu", "pat": r"SGWU-Sessions is now (\d+)", "kind": "sessions"},
    "PGW/SMF": {"cont": "smf",  "pat": r"SMF-Sessions is now (\d+)",  "kind": "sessions"},
    "HSS":     {"cont": "hss",  "pat": None, "kind": "service", "note": "base d'abonnes - S6a"},
    "PCRF":    {"cont": "pcrf", "pat": None, "kind": "service", "note": "politiques - Gx"},
}

_val = {}
_up = {}
_lock = threading.Lock()


def _docker(args, timeout=8):
    return subprocess.run(["docker"] + args, capture_output=True, text=True, timeout=timeout)


def _seed(cle, cont, pat):
    try:
        r = _docker(["logs", "--tail", "8000", cont])
        last = None
        for m in re.finditer(pat, r.stdout + r.stderr):
            last = int(m.group(1))
        if last is not None:
            with _lock:
                _val[cle] = last
    except Exception:
        pass


def _follow(cle, cont, pat):
    rx = re.compile(pat)
    while True:
        try:
            with _lock:
                _up[cle] = True
            p = subprocess.Popen(["docker", "logs", "-f", "--tail", "0", cont],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in p.stdout:
                m = rx.search(line)
                if m:
                    with _lock:
                        _val[cle] = int(m.group(1))
        except Exception:
            pass
        with _lock:
            _up[cle] = False
        time.sleep(3)


def _ping(cle, cont):
    while True:
        try:
            r = _docker(["inspect", "-f", "{{.State.Running}}", cont])
            with _lock:
                _up[cle] = (r.stdout.strip() == "true")
        except Exception:
            with _lock:
                _up[cle] = False
        time.sleep(5)


_started = False


def demarrer():
    global _started
    if _started:
        return
    _started = True
    if not shutil.which("docker"):
        return
    for cle, c in NF.items():
        _up[cle] = True
        if c["pat"]:
            _seed(cle, c["cont"], c["pat"])
            threading.Thread(target=_follow, args=(cle, c["cont"], c["pat"]), daemon=True).start()
        else:
            threading.Thread(target=_ping, args=(cle, c["cont"]), daemon=True).start()


def snapshot():
    out = {}
    with _lock:
        for cle, c in NF.items():
            up = _up.get(cle, True)
            if c["pat"]:
                n = _val.get(cle)
                if n is None:
                    out[cle] = {"up": up, "kind": c["kind"], "note": "en attente de trafic"}
                else:
                    out[cle] = {"n": n, "cap": CAP, "pct": round(100 * n / CAP, 1),
                                "kind": c["kind"], "up": up}
            else:
                out[cle] = {"up": up, "kind": "service", "note": c.get("note", "")}
    return out


if __name__ == "__main__":
    demarrer()
    print("Collecteur coeur demarre. Ctrl+C pour arreter.")
    try:
        while True:
            time.sleep(2)
            print(snapshot())
    except KeyboardInterrupt:
        pass
