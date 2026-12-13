#!/usr/bin/env python3
"""GTPC Secure - Notificateur d'alertes (composant separe du moteur)."""
import json, os, shutil, smtplib, subprocess, time
from email.message import EmailMessage

# ===== Configuration (a adapter) =====
FICHIER_ETAT = os.getenv("GTPC_ETAT",
    "/home/constant/docker_open5gs/gtpc_guard/etat_systeme.json")
INTERVALLE = 3
RENVOI_SECONDES = 600
SEUIL_SCORE = 60

EMAIL_ACTIF = False
SMTP_HOTE = "smtp.exemple.com"
SMTP_PORT = 587
SMTP_TLS = True
SMTP_USER = "alerte@exemple.com"
SMTP_PASS = "a_remplir"
EMAIL_DE = "alerte@exemple.com"
EMAIL_A = ["noc@exemple.com"]

SNMP_ACTIF = False
SNMP_CIBLE = "127.0.0.1"
SNMP_PORT = 162
SNMP_COMMUNITY = "public"
SNMP_TRAP_OID = "1.3.6.1.4.1.99999.1"

def lire_etat():
    try:
        with open(FICHIER_ETAT, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None

def evaluer(etat):
    if not etat:
        return False, "", ""
    score = etat.get("score_global") or 0
    distribue = (etat.get("distribue") or {}).get("actif")
    bloquees = etat.get("sources_bloquees") or {}
    motifs = []
    if distribue: motifs.append("alerte distribuee")
    if bloquees: motifs.append("%d source(s) bloquee(s)" % len(bloquees))
    if score >= SEUIL_SCORE: motifs.append("score global %.0f" % score)
    if not motifs:
        return False, "", ""
    gravite = "CRITIQUE" if score >= 85 else "ELEVEE"
    return True, gravite, " ; ".join(motifs)

def envoyer_email(sujet, corps):
    if not EMAIL_ACTIF: return
    try:
        msg = EmailMessage()
        msg["Subject"] = sujet; msg["From"] = EMAIL_DE
        msg["To"] = ", ".join(EMAIL_A); msg.set_content(corps)
        with smtplib.SMTP(SMTP_HOTE, SMTP_PORT, timeout=10) as s:
            if SMTP_TLS: s.starttls()
            if SMTP_USER: s.login(SMTP_USER, SMTP_PASS)
            s.send_message(msg)
        print("[notif] e-mail envoye")
    except Exception as e:
        print("[notif] echec e-mail: %s" % e)

def envoyer_trap(message):
    if not SNMP_ACTIF: return
    if not shutil.which("snmptrap"):
        print("[notif] snmptrap introuvable (installer le paquet snmp)"); return
    try:
        subprocess.run(["snmptrap","-v","2c","-c",SNMP_COMMUNITY,
            "%s:%d" % (SNMP_CIBLE, SNMP_PORT), "", SNMP_TRAP_OID,
            SNMP_TRAP_OID + ".1","s",message],
            check=True, timeout=10, capture_output=True, text=True)
        print("[notif] trap SNMP envoye")
    except Exception as e:
        print("[notif] echec trap SNMP: %s" % e)

def notifier(gravite, motif, reprise=False):
    if reprise:
        sujet = "[GTPC Secure] Retour a la normale"
        corps = "Fin de l'episode d'attaque."
    else:
        sujet = "[GTPC Secure] Attaque %s" % gravite
        corps = ("Alerte de securite GTP-C.\n\nGravite : %s\nMotif   : %s\n"
                 "Heure   : %s\n" % (gravite, motif,
                 time.strftime("%Y-%m-%d %H:%M:%S")))
    envoyer_email(sujet, corps)
    if not reprise:
        envoyer_trap("GTPC Secure %s - %s" % (gravite, motif))

def main():
    en_alerte = False; dernier_envoi = 0.0
    print("[notif] demarre | mail=%s | snmp=%s" % (EMAIL_ACTIF, SNMP_ACTIF), flush=True)
    while True:
        attaque, gravite, motif = evaluer(lire_etat())
        maintenant = time.time()
        if attaque:
            if not en_alerte:
                en_alerte = True; dernier_envoi = maintenant
                print("[notif] ATTAQUE: %s (%s)" % (motif, gravite), flush=True)
                notifier(gravite, motif)
            elif maintenant - dernier_envoi >= RENVOI_SECONDES:
                dernier_envoi = maintenant; notifier(gravite, motif)
        else:
            if en_alerte:
                en_alerte = False
                print("[notif] retour a la normale", flush=True)
                notifier("", "", reprise=True)
        time.sleep(INTERVALLE)

if __name__ == "__main__":
    main()
