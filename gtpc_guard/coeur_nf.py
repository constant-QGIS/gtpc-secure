#!/usr/bin/env python3
"""
Collecteur d'occupation par equipement du coeur EPC (Open5GS) - GTPC Secure.

Suit EN DIRECT les logs de chaque conteneur et extrait le dernier compteur
reel "Number of <X> is now N" journalise par Open5GS. Expose snapshot() qui
renvoie le dict pret a injecter dans /api/etat sous la cle "occupation_nf".

100% reel : aucune valeur n'est simulee. Les NF porteurs de sessions (MME,
SGW-C, SGW-U, PGW/SMF) affichent un vrai taux d'occupation ; HSS et PCRF sont
des services sans file de sessions (base d'abonnes S6a / politiques Gx), donc
affiches en etat up/down, sans barre inventee.

Integration (2 lignes dans l'app Flask qui sert /api/etat) :
    from coeur_nf import demarrer as coeur_demarrer, snapshot as coeur_snapshot
    coeur_demarrer()                         # une fois, au demarrage
    etat["occupation_nf"] = coeur_snapshot() # dans le handler /api/etat
"""
import re, shutil, subprocess, threading, time
import config

# Capacite de REFERENCE, lue depuis la configuration (config.CAPACITE_CONTEXTES).
# RÉVISION (audit) : c'est une capacite DIMENSIONNEE DE L'ETUDE, PAS une limite
# materielle universelle. A distinguer de la limite logicielle reellement
# configuree dans Open5GS (global.max.ue), des contextes reellement presents
# (mesures via les logs, cf. snapshot) et de la capacite materielle observee.
CAP = getattr(config, "CAPACITE_CONTEXTES", 1024)

# cle dashboard -> conteneur docker, motif du compteur, genre d'occupation
NF = {
    "MME":     {"cont": "mme",  "pat": r"MME-UEs is now (\d+)",      "kind": "ue"},
    "SGW-C":   {"cont": "sgwc", "pat": r"SGWC-Sessions is now (\d+)", "kind": "sessions"},
    "SGW-U":   {"cont": "sgwu", "pat": r"SGWU-Sessions is now (\d+)", "kind": "sessions"},
    "PGW/SMF": {"cont": "smf",  "pat": r"SMF-Sessions is now (\d+)",  "kind": "sessions"},
    "HSS":     {"cont": "hss",  "pat": None, "kind": "service", "note": "base d'abonnes - S6a"},
    "PCRF":    {"cont": "pcrf", "pat": None, "kind": "service", "note": "politiques - Gx"},
}

_val = {}          # cle -> dernier compteur lu
_up = {}           # cle -> conteneur joignable/running
_lock = threading.Lock()


def _docker(args, timeout=8):
    return subprocess.run(["docker"] + args, capture_output=True, text=True, timeout=timeout)


def _seed(cle, cont, pat):
    """Valeur initiale = dernier compteur present dans l'historique du log."""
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
    """Suit le log en direct (-f) et met a jour le compteur a chaque evenement."""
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
        time.sleep(3)   # conteneur absent ou redemarre : on retente


def _ping(cle, cont):
    """Pour HSS/PCRF (sans compteur) : simple etat running du conteneur."""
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
