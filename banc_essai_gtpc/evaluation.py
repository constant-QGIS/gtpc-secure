#!/usr/bin/env python3
"""
GTPC Secure — Évaluation des performances.

Mesure, sur une série de scénarios répétés, trois indicateurs :
  - le TAUX DE DÉTECTION  : part des attaques correctement détectées ;
  - le TAUX DE FAUX POSITIFS : part du trafic bénin pris à tort pour une attaque ;
  - le TEMPS DE DÉTECTION : délai entre le début de l'attaque et sa détection.

Principe : le script joue chaque scénario (via les générateurs du banc d'essai),
puis lit les événements que le système a enregistrés dans sa base pour savoir ce
qui a été détecté et à quel moment. Il n'interprète donc pas lui-même le trafic :
il mesure la réaction réelle du système.

À lancer depuis ~/banc_essai_gtpc, pendant que le moteur tourne :
    sudo -v && python3 evaluation.py
(le « sudo -v » retient le mot de passe pour les générateurs, qui ont besoin
des privilèges réseau.)
"""
import csv
import os
import sqlite3
import statistics
import subprocess
import time
from datetime import datetime

BANC = os.path.dirname(os.path.abspath(__file__))
DB = os.path.expanduser("~/docker_open5gs/gtpc_guard/gtpc_guard.db")
CONTENEUR_SGWC = "sgwc"

REPETITIONS = 3          # nombre de répétitions par scénario
GRACE = 5                # secondes d'attente après l'attaque pour la détection
COOLDOWN = 6             # secondes de repos entre deux exécutions
DEVNULL = subprocess.DEVNULL

# Événements de la base qui comptent comme une DÉTECTION de menace.
TYPES_MENACE = ("SUSPECT", "MENACE_ELEVE", "MENACE_CRITIQUE",
                "BLOCAGE", "LIMITATION", "DISTRIBUE")


def est_menace(type_ev):
    return any(type_ev.startswith(t) for t in TYPES_MENACE)


def menaces_depuis(t0):
    """Événements de menace enregistrés à partir de l'instant t0 (epoch), triés par date."""
    try:
        conn = sqlite3.connect(DB)
        conn.row_factory = sqlite3.Row
        lignes = conn.execute(
            "SELECT horodatage, type FROM evenements ORDER BY id DESC LIMIT 3000").fetchall()
        conn.close()
    except sqlite3.Error:
        return []
    res = []
    for l in lignes:
        try:
            ts = datetime.strptime(l["horodatage"], "%Y-%m-%d %H:%M:%S").timestamp()
        except (ValueError, TypeError):
            continue
        if ts >= t0 - 1 and est_menace(l["type"]):
            res.append((ts, l["type"]))
    return sorted(res)


def cmd_generateur(source, duree, debit):
    """Commande lançant le générateur CSR avec une source, une durée et un débit donnés."""
    return ["sudo", "env", f"GTPC_ATTACK_SOURCE={source}", "python3",
            os.path.join(BANC, "attack_no_spoof.py"), str(duree), str(debit)]


# Matrice des scénarios. « attaque=False » = trafic bénin (sert aux faux positifs).
def scenarios():
    return [
        {"nom": "Trafic faible (bénin)", "attaque": False, "duree": 20,
         "cmds": [cmd_generateur("172.22.0.150", 20, 8)]},
        {"nom": "Trafic disperse modere (bénin)", "attaque": False, "duree": 20,
         "cmds": [cmd_generateur(f"172.22.0.{150 + i}", 20, 10) for i in range(3)]},
        {"nom": "Flood sans usurpation", "attaque": True, "duree": 20,
         "cmds": [cmd_generateur("172.22.0.200", 20, 60)]},
        {"nom": "Flood avec usurpation MME", "attaque": True, "duree": 20,
         "cmds": [cmd_generateur("172.22.0.9", 20, 60)]},
        {"nom": "Attaque furtive (IMSI aleatoires)", "attaque": True, "duree": 30,
         "cmds": [cmd_generateur("172.22.0.200", 30, 45)]},
        {"nom": "Attaque distribuee (4 sources)", "attaque": True, "duree": 30,
         "cmds": [cmd_generateur(f"172.22.0.{201 + i}", 30, 15) for i in range(4)]},
    ]


def flush_iptables():
    for chaine in ("OUTPUT", "FORWARD"):
        subprocess.run(["sudo", "iptables", "-F", chaine], stderr=DEVNULL, stdout=DEVNULL)


def reset_coeur():
    """Vide la table du SGW-C pour repartir d'un cœur non saturé."""
    subprocess.run(["docker", "restart", CONTENEUR_SGWC], stderr=DEVNULL, stdout=DEVNULL)
    time.sleep(12)


def jouer(scenario):
    """Joue un scénario une fois et retourne (detecte, latence_s, niveau_max)."""
    flush_iptables()
    t0 = time.time()
    procs = [subprocess.Popen(c, stdout=DEVNULL, stderr=DEVNULL) for c in scenario["cmds"]]
    time.sleep(scenario["duree"] + GRACE)
    for p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    evs = menaces_depuis(t0)
    if not evs:
        return False, None, "-"
    latence = round(evs[0][0] - t0, 1)
    niveaux = [t for _, t in evs]
    niveau_max = ("CRITIQUE" if any("CRITIQUE" in n for n in niveaux)
                  else "ELEVE" if any("ELEVE" in n or "BLOCAGE" in n or "LIMITATION" in n for n in niveaux)
                  else "DISTRIBUE" if any("DISTRIBUE" in n for n in niveaux)
                  else "SUSPECT")
    return True, latence, niveau_max


def main():
    print("Évaluation des performances de GTPC Secure")
    print("=" * 60)
    print("Réinitialisation du cœur...")
    reset_coeur()

    lignes = []
    for sc in scenarios():
        print(f"\nScénario : {sc['nom']}  ({'attaque' if sc['attaque'] else 'bénin'})")
        for i in range(1, REPETITIONS + 1):
            detecte, latence, niveau = jouer(sc)
            lignes.append({"scenario": sc["nom"], "attaque": sc["attaque"],
                           "run": i, "detecte": detecte, "latence_s": latence, "niveau": niveau})
            lat = f"{latence}s" if latence is not None else "-"
            print(f"  run {i}: détecté={detecte}  latence={lat}  niveau={niveau}")
            time.sleep(COOLDOWN)

    # ---- synthèse ----
    print("\n" + "=" * 60)
    print("SYNTHÈSE")
    print("=" * 60)
    attaques = [l for l in lignes if l["attaque"]]
    benins = [l for l in lignes if not l["attaque"]]
    detectees = [l for l in attaques if l["detecte"]]
    faux_pos = [l for l in benins if l["detecte"]]
    latences = [l["latence_s"] for l in detectees if l["latence_s"] is not None]

    if attaques:
        print(f"Taux de détection      : {len(detectees)}/{len(attaques)} "
              f"= {100*len(detectees)/len(attaques):.0f} %")
    if benins:
        print(f"Taux de faux positifs  : {len(faux_pos)}/{len(benins)} "
              f"= {100*len(faux_pos)/len(benins):.0f} %")
    if latences:
        print(f"Temps de détection     : moyenne {statistics.mean(latences):.1f}s "
              f"(min {min(latences)}s, max {max(latences)}s)")

    # détail par scénario
    print("\nPar scénario :")
    for sc in scenarios():
        runs = [l for l in lignes if l["scenario"] == sc["nom"]]
        d = sum(1 for l in runs if l["detecte"])
        lats = [l["latence_s"] for l in runs if l["detecte"] and l["latence_s"] is not None]
        moy = f"{statistics.mean(lats):.1f}s" if lats else "-"
        print(f"  {sc['nom']:<36} détecté {d}/{len(runs)}  latence moy. {moy}")

    # export CSV
    chemin = os.path.join(BANC, "evaluation_resultats.csv")
    with open(chemin, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["scenario", "attaque", "run", "detecte", "latence_s", "niveau"])
        w.writeheader()
        w.writerows(lignes)
    print(f"\nRésultats détaillés enregistrés dans : {chemin}")


if __name__ == "__main__":
    main()
