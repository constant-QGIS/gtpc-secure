#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Banc de mesure des performances — GTPC Secure
---------------------------------------------
Mesure (sans rien modifier) la reaction du systeme face a un essai d'attaque.

Sources de mesure :
  * t0 precis      : le banc lance l'attaque lui-meme (--lancer) et note l'instant.
  * temps reels    : lus dans la base SQLite du moteur (gtpc_guard.db), tables
                     'evenements' (SUSPECT_CSR / MENACE_ELEVE / BLOCAGE ...) et
                     'blocages' (debut du blocage). Isoles par rowid, donc propres.
  * maxima / charge: occupation, score et debit lus dans etat_systeme.json ;
                     CPU du moteur lu dans /proc.

Ecrit une ligne de CSV par essai. A lancer avec sudo (lecture de l'etat root).

Exemples :
  sudo python3 mesure_perf.py --scenario flood_150 --cible 172.22.0.5 \
       --lancer "CIBLE=172.22.0.5 RATE=150 DUREE=30 python3 attaque_flood.py"
  sudo python3 mesure_perf.py --scenario temoin --temoin --duree-fixe 120
"""
import argparse, json, os, sys, time, csv, pwd, re, sqlite3, subprocess
from datetime import datetime


def home_reel():
    su = os.environ.get("SUDO_USER")
    if su:
        try:
            return pwd.getpwnam(su).pw_dir
        except KeyError:
            return "/home/" + su
    return os.path.expanduser("~")


def _premier_existant(cands):
    for c in cands:
        if os.path.exists(c):
            return c
    return cands[0]


def trouver_etat(p):
    if p:
        return p
    h = home_reel()
    return _premier_existant([
        os.path.join(h, "docker_open5gs/gtpc_guard/etat_systeme.json"),
        os.path.join(h, "gtpc_guard/etat_systeme.json"),
        "/root/docker_open5gs/gtpc_guard/etat_systeme.json",
    ])


def trouver_db(p):
    if p:
        return p
    h = home_reel()
    return _premier_existant([
        os.path.join(h, "docker_open5gs/gtpc_guard/gtpc_guard.db"),
        os.path.join(h, "gtpc_guard/gtpc_guard.db"),
    ])


def lire_etat(path):
    try:
        with open(path, "r") as f:
            return json.load(f)
    except PermissionError:
        print("ERREUR : permission refusee sur %s — relance avec sudo." % path, file=sys.stderr)
        sys.exit(2)
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, ValueError):
        return None


def niveaux_sources(etat):
    se = etat.get("sources_etats") or {}
    return [(v.get("niveau") or "").upper() for v in se.values() if isinstance(v, dict)]


def nb_bloquees(etat):
    b = etat.get("sources_bloquees")
    try:
        return len(b) if b is not None else 0
    except TypeError:
        return 0


def db_max_rowid(dbpath, table):
    try:
        con = sqlite3.connect(dbpath)
        r = con.execute("SELECT COALESCE(MAX(rowid),0) FROM %s" % table).fetchone()
        con.close()
        return r[0] if r else 0
    except sqlite3.Error:
        return None


def parse_horodatage(h):
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(h, fmt).timestamp()
        except (ValueError, TypeError):
            pass
    return None


_RE_SCORE = re.compile(r"score\s+([\d.]+)\s*/\s*100")
_RE_CSR = re.compile(r"([\d.]+)\s*CSR/s")


def extraire_score_csr(detail):
    s = _RE_SCORE.search(detail or "")
    c = _RE_CSR.search(detail or "")
    return (float(s.group(1)) if s else None, float(c.group(1)) if c else None)


def lire_evenements_nouveaux(dbpath, rowid_min):
    try:
        con = sqlite3.connect(dbpath)
        rows = con.execute(
            "SELECT horodatage,type,source,detail FROM evenements WHERE rowid > ? ORDER BY rowid",
            (rowid_min,)).fetchall()
        con.close()
        return rows
    except sqlite3.Error:
        return []


def lire_blocage_nouveau(dbpath, rowid_min):
    try:
        con = sqlite3.connect(dbpath)
        rows = con.execute(
            "SELECT source,debut,fin_prevue,motif FROM blocages WHERE rowid > ? ORDER BY rowid",
            (rowid_min,)).fetchall()
        con.close()
        return rows
    except sqlite3.Error:
        return []


def pids_moteur(motif):
    pids = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % d, "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode("utf-8", "ignore")
        except (IOError, OSError):
            continue
        if motif in cmd and "mesure_perf" not in cmd:
            pids.append(int(d))
    return pids


def jiffies_proc(pids):
    total = 0
    for pid in pids:
        try:
            with open("/proc/%d/stat" % pid) as f:
                parts = f.read().split()
            total += int(parts[13]) + int(parts[14])
        except (IOError, OSError, IndexError, ValueError):
            pass
    return total


def jiffies_total():
    try:
        with open("/proc/stat") as f:
            return sum(int(x) for x in f.readline().split()[1:])
    except (IOError, OSError, ValueError):
        return None


def cpu_pct(prev, cur, ncpu):
    if not prev or not cur:
        return None
    dp = cur[0] - prev[0]
    dt = cur[1] - prev[1]
    if dt <= 0:
        return None
    return 100.0 * dp / dt * ncpu


def main():
    ap = argparse.ArgumentParser(description="Banc de mesure des performances GTPC Secure")
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--cible", default="")
    ap.add_argument("--lancer", default="", help="commande d'attaque a lancer (t0 precis)")
    ap.add_argument("--dossier", default="", help="dossier d'execution de --lancer")
    ap.add_argument("--etat", default="")
    ap.add_argument("--db", default="")
    ap.add_argument("--moteur", default="engine.py")
    ap.add_argument("--sortie", default="")
    ap.add_argument("--intervalle", type=float, default=0.3)
    ap.add_argument("--seuil", type=float, default=15.0)
    ap.add_argument("--retour", type=float, default=6.0)
    ap.add_argument("--attente-fin", type=float, default=8.0)
    ap.add_argument("--duree-max", type=float, default=180.0)
    ap.add_argument("--attente-max", type=float, default=120.0)
    ap.add_argument("--repos-max", type=float, default=150.0)
    ap.add_argument("--temoin", action="store_true")
    ap.add_argument("--duree-fixe", type=float, default=0.0)
    args = ap.parse_args()

    etat_path = trouver_etat(args.etat)
    db_path = trouver_db(args.db)
    dossier = args.dossier or os.path.join(home_reel(), "banc_essai_gtpc")
    sortie = args.sortie or os.path.join(home_reel(), "banc_essai_gtpc", "resultats_perf.csv")
    ncpu = os.cpu_count() or 1
    pids = pids_moteur(args.moteur)
    mode_temoin = args.temoin or args.duree_fixe > 0
    db_ok = db_max_rowid(db_path, "evenements") is not None

    print("=== Banc de mesure GTPC Secure ===")
    print("Etat surveille : %s" % etat_path)
    print("Base moteur    : %s%s" % (db_path, "" if db_ok else "  (ILLISIBLE — temps depuis l'etat seulement)"))
    print("Moteur         : PID %s (%d coeurs)" % (pids or "introuvable", ncpu))
    print("Sortie CSV     : %s" % sortie)

    rid_evt = db_max_rowid(db_path, "evenements") or 0
    rid_blo = db_max_rowid(db_path, "blocages") or 0

    t_wall0 = time.time()
    T0 = None
    samples = []
    max_score = max_occ = max_csr = 0.0
    max_bloq = 0
    cpu_prev = (jiffies_proc(pids), jiffies_total()) if pids else None
    cpu_list = []
    retour_compte = 0
    proc = None

    def est_propre(csr, score, nb, nv):
        return (csr < args.seuil * 0.6 and score < 30 and nb == 0
                and not any(x in ("ELEVE", "CRITIQUE") for x in nv))

    if mode_temoin:
        T0 = t_wall0
        print(">> Mode TEMOIN : %ds de trafic legitime. Lance ton trafic maintenant.\n"
              % int(args.duree_fixe or 120))
    else:
        t_repos0 = time.time()
        annonce = False
        while True:
            e = lire_etat(etat_path)
            if e is not None:
                csr = float(e.get("debit_csr") or 0)
                score = float(e.get("score_global") or 0)
                if est_propre(csr, score, nb_bloquees(e), niveaux_sources(e)):
                    print(">> Systeme au repos.")
                    break
                if not annonce:
                    print(">> Systeme PAS au repos (score=%.0f, bloquees=%d). J'attends la fin du blocage..."
                          % (score, nb_bloquees(e)))
                    annonce = True
            if time.time() - t_repos0 >= args.repos_max:
                print("Pas de retour au repos en %ds — abandon." % int(args.repos_max))
                return
            time.sleep(args.intervalle)

        rid_evt = db_max_rowid(db_path, "evenements") or rid_evt
        rid_blo = db_max_rowid(db_path, "blocages") or rid_blo
        if args.lancer:
            print(">> Lancement de l'attaque : %s" % args.lancer)
            T0 = time.time()
            proc = subprocess.Popen(args.lancer, shell=True, cwd=dossier)
        else:
            print(">> Mode veille : lance l'attaque, j'arme des que le debit depasse %.0f CSR/s." % args.seuil)
            while True:
                e = lire_etat(etat_path)
                if e is not None and float(e.get("debit_csr") or 0) >= args.seuil:
                    T0 = time.time()
                    print(">> t0 : debit = %.1f CSR/s" % float(e.get("debit_csr") or 0))
                    break
                if time.time() - t_wall0 >= args.attente_max:
                    print("Aucune attaque detectee en %ds — abandon." % int(args.attente_max))
                    return
                time.sleep(args.intervalle)

    try:
        while True:
            now = time.time()
            e = lire_etat(etat_path)
            csr = 0.0
            if e is not None:
                csr = float(e.get("debit_csr") or 0)
                max_score = max(max_score, float(e.get("score_global") or 0))
                max_occ = max(max_occ, float((e.get("occupation") or {}).get("pct") or 0))
                max_csr = max(max_csr, csr)
                max_bloq = max(max_bloq, nb_bloquees(e))
                samples.append((round(now - T0, 2), csr,
                                float(e.get("score_global") or 0),
                                float((e.get("occupation") or {}).get("pct") or 0),
                                nb_bloquees(e)))
            if pids:
                cur = (jiffies_proc(pids), jiffies_total())
                pc = cpu_pct(cpu_prev, cur, ncpu)
                cpu_prev = cur
                if pc is not None:
                    cpu_list.append(pc)

            if mode_temoin:
                if now - t_wall0 >= (args.duree_fixe or 120):
                    print(">> Fin du temoin.")
                    break
            elif proc is not None:
                if proc.poll() is not None and now - T0 >= 1:
                    if now - T0 >= args.duree_max:
                        break
                    if not hasattr(main, "_fin"):
                        main._fin = now
                    if now - main._fin >= args.attente_fin:
                        print(">> Attaque terminee, observation complete.")
                        break
                elif now - T0 >= args.duree_max:
                    break
            else:
                if csr < args.seuil * 0.5:
                    retour_compte += 1
                else:
                    retour_compte = 0
                if retour_compte * args.intervalle >= args.retour or now - T0 >= args.duree_max:
                    print(">> Trafic revenu a la normale — fin de l'essai.")
                    break
            time.sleep(args.intervalle)
    except KeyboardInterrupt:
        print("\n>> Interrompu.")
        if proc and proc.poll() is None:
            proc.terminate()

    time.sleep(1.5)
    t_detect = t_block = t_suspect = t_deblocage = t_distrib = None
    score_eleve = csr_eleve = score_suspect = None
    if db_ok:
        for (h, typ, src, detail) in lire_evenements_nouveaux(db_path, rid_evt):
            ts = parse_horodatage(h)
            if ts is None:
                continue
            dt = max(0.0, ts - T0)
            if typ.startswith("SUSPECT") and t_suspect is None:
                t_suspect = dt
                score_suspect, _ = extraire_score_csr(detail)
            elif typ in ("MENACE_ELEVE", "MENACE_CRITIQUE") and t_detect is None:
                t_detect = dt
                score_eleve, csr_eleve = extraire_score_csr(detail)
            elif typ == "BLOCAGE" and t_block is None:
                t_block = dt
            elif typ == "DEBLOCAGE" and t_deblocage is None:
                t_deblocage = dt
            elif typ == "DISTRIBUE" and t_distrib is None:
                t_distrib = dt
        blos = lire_blocage_nouveau(db_path, rid_blo)
        if blos and t_block is None:
            ts = parse_horodatage(blos[0][1])
            if ts is not None:
                t_block = max(0.0, ts - T0)

    detecte = 1 if t_detect is not None else 0
    bloque = 1 if t_block is not None else 0
    alerte_distrib = 1 if t_distrib is not None else 0
    faux_positif = ""
    if mode_temoin:
        faux_positif = 1 if (detecte or bloque or alerte_distrib or max_score >= 60) else 0
    cpu_moy = round(sum(cpu_list) / len(cpu_list), 1) if cpu_list else ""
    cpu_max = round(max(cpu_list), 1) if cpu_list else ""

    def s1(x):
        return round(x, 1) if x is not None else ""

    row = {
        "horodatage": time.strftime("%Y-%m-%d %H:%M:%S"),
        "scenario": args.scenario, "cible": args.cible,
        "detecte": detecte, "bloque": bloque, "alerte_distribuee": alerte_distrib,
        "t_detection_s": s1(t_detect), "t_blocage_s": s1(t_block), "t_deblocage_s": s1(t_deblocage),
        "score_eleve": score_eleve if score_eleve is not None else "",
        "csr_eleve_mesure": csr_eleve if csr_eleve is not None else "",
        "score_max": round(max_score, 1), "occ_pct_max": round(max_occ, 1), "csr_max": round(max_csr, 1),
        "n_bloquees_max": max_bloq, "faux_positif": faux_positif,
        "cpu_moteur_moy_pct": cpu_moy, "cpu_moteur_max_pct": cpu_max,
        "resolution_s": 1 if db_ok else round(args.intervalle, 2), "n_echantillons": len(samples),
    }
    existe = os.path.exists(sortie)
    os.makedirs(os.path.dirname(sortie) or ".", exist_ok=True)
    with open(sortie, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row.keys()))
        if not existe:
            w.writeheader()
        w.writerow(row)

    print("\n----- Resultat : %s -----" % args.scenario)
    print("  detecte / bloque   : %s / %s" % ("oui" if detecte else "NON", "oui" if bloque else "non"))
    if alerte_distrib:
        print("  alerte distribuee  : oui (t+%.1fs)" % t_distrib)
    print("  t detection        : %s" % (("%.1f s" % t_detect) if t_detect is not None else "—"))
    print("  t blocage          : %s" % (("%.1f s" % t_block) if t_block is not None else "—"))
    if t_deblocage is not None:
        print("  t deblocage auto   : %.1f s" % t_deblocage)
    if score_eleve is not None:
        print("  score moteur (ELEVE): %.1f/100  @ %s CSR/s" % (score_eleve, csr_eleve))
    print("  score max (etat)   : %.0f" % max_score)
    print("  occupation max     : %.0f %%" % max_occ)
    print("  debit CSR max      : %.1f CSR/s" % max_csr)
    if cpu_moy != "":
        print("  CPU moteur moy/max : %.0f %% / %.0f %% (100%% = 1 coeur)" % (cpu_moy, cpu_max))
    if mode_temoin:
        print("  FAUX POSITIF       : %s" % ("OUI (!)" if faux_positif else "non"))
    print("  resolution temps   : %s" % ("~1 s (base moteur)" if db_ok else ("%.1f s (etat)" % args.intervalle)))
    print("  -> ligne ajoutee a %s\n" % sortie)


if __name__ == "__main__":
    main()
