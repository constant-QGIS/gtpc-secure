"""
GTPC Secure — Serveur de supervision (centre des opérations de sécurité).

Lit l'état publié par le moteur et la base SQLite, et présente :
supervision temps réel, analyse par source et journaux.

Règles de sécurité appliquées (voir AUDIT_SECURITE_GTPC_SECURE.md) :
  - Ce serveur ne contient et ne lance AUCUN générateur de trafic.
    Le laboratoire de test vit hors du projet, et à terme sur une autre machine.
  - Ce serveur tourne SANS sudo : il ne touche ni à iptables ni à aucun
    script privilégié. Seul engine.py applique les règles, via une règle
    sudoers limitée à la commande iptables.
  - Toutes les pages et API exigent une connexion.
"""
import json
import os
from datetime import timedelta
from functools import wraps

from flask import Flask, jsonify, request, render_template, session, redirect, url_for
from werkzeug.security import check_password_hash

import config
import database
import scoring

app = Flask(__name__)
app.secret_key = config.SECRET_KEY
app.permanent_session_lifetime = timedelta(minutes=config.DUREE_SESSION_MINUTES)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")

# Sous un serveur de production (gunicorn), le bloc __main__ en bas de ce
# fichier ne s'exécute pas. On s'assure donc ici que la base existe dès le
# chargement du module, quelle que soit la façon dont le dashboard est lancé.
database.initialiser()

ETAT_FICHIER = "etat_systeme.json"
CONTROL_FICHIER = "controle.json"


# ---------------- Fichiers d'échange avec le moteur ----------------
def lire_etat():
    try:
        with open(ETAT_FICHIER) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"capture_actif": False, "debit_csr": 0, "debit_echo": 0,
                "score_global": 0, "sources_etats": {}, "sources_bloquees": {},
                "mode_automatique": True, "maj": "-"}


def lire_controle():
    try:
        with open(CONTROL_FICHIER) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {"debloquer": [], "mode_automatique": True}


def ecrire_controle(c):
    """Écrit le fichier de commandes, lisible et modifiable par son seul propriétaire."""
    with open(CONTROL_FICHIER, "w") as f:
        json.dump(c, f)
    os.chmod(CONTROL_FICHIER, 0o600)


# ---------------- Authentification ----------------
def connexion_requise(vue):
    @wraps(vue)
    def enveloppe(*args, **kwargs):
        if session.get("operateur") is None:
            if request.path.startswith("/api/"):
                return jsonify({"message": "Session expirée, reconnectez-vous"}), 401
            return redirect(url_for("connexion", suivant=request.path))
        return vue(*args, **kwargs)
    return enveloppe


def admin_requis(vue):
    """Réserve une action aux administrateurs. Un observateur reçoit un refus 403."""
    @wraps(vue)
    def enveloppe(*args, **kwargs):
        if session.get("operateur") is None:
            return jsonify({"message": "Session expirée, reconnectez-vous"}), 401
        if session.get("role") != "admin":
            return jsonify({"message": "Action réservée aux administrateurs"}), 403
        return vue(*args, **kwargs)
    return enveloppe


@app.route("/connexion", methods=["GET", "POST"])
def connexion():
    erreur = None
    if request.method == "POST":
        identifiant = request.form.get("identifiant", "").strip()
        mdp = request.form.get("mot_de_passe", "")
        hache = config.OPERATEURS.get(identifiant)
        if hache and check_password_hash(hache, mdp):
            session.clear()
            session.permanent = True
            session["operateur"] = identifiant
            session["role"] = "admin" if identifiant in config.ADMINS else "observateur"
            database.enregistrer_evenement("SYSTEME", request.remote_addr,
                                           f"Connexion de l'opérateur {identifiant} ({session['role']})")
            suivant = request.args.get("suivant", "/")
            sur = suivant.startswith("/") and not suivant.startswith("//") and "\\" not in suivant
            return redirect(suivant if sur else "/")
        database.enregistrer_evenement("SYSTEME", request.remote_addr,
                                       f"Échec de connexion (identifiant : {identifiant or '-'})")
        erreur = "Identifiant ou mot de passe incorrect."
    return render_template("connexion.html", erreur=erreur)


@app.route("/deconnexion")
def deconnexion():
    if session.get("operateur"):
        database.enregistrer_evenement("SYSTEME", request.remote_addr,
                                       f"Déconnexion de l'opérateur {session['operateur']}")
    session.clear()
    return redirect(url_for("connexion"))


@app.context_processor
def injecter_operateur():
    return {"operateur": session.get("operateur"), "role": session.get("role")}


# ---------------- Pages ----------------
@app.route("/")
@connexion_requise
def supervision():
    return render_template("supervision.html", page="supervision")


@app.route("/source/<ip>")
@connexion_requise
def analyse_source(ip):
    return render_template("source.html", page="supervision", ip=ip)


@app.route("/journaux")
@connexion_requise
def journaux():
    return render_template("journaux.html", page="journaux")


# ---------------- API données ----------------
@app.route("/api/etat")
@connexion_requise
def api_etat():
    etat = lire_etat()
    etat["total_evenements"] = database.compter_evenements()
    # detection distribuee derivee des sources publiees (seuils 3 sources / 40 CSR/s)
    _src = etat.get('sources_etats', {})
    _act = {v['source'] for v in _src.values() if v.get('debit', 0) > 0}
    _nb = len(_act); _deb = etat.get('debit_csr', 0)
    if not etat.get('distribue'):
        etat['distribue'] = {'actif': _nb >= 3 and _deb >= 40, 'sources': _nb, 'debit_total': _deb, 'seuil_debit': 40, 'seuil_sources': 3}
    if not etat.get('detecteur'):
        etat['detecteur'] = {'sources_suivies': len({v['source'] for v in _src.values()}), 'plafond': 2000, 'sature': False, 'ignorees': 0}
    return jsonify(etat)


@app.route("/api/source/<ip>")
@connexion_requise
def api_source(ip):
    etat = lire_etat()
    details = {k: v for k, v in etat.get("sources_etats", {}).items() if v.get("source") == ip}
    evenements = database.lire_evenements(limite=50, filtre_source=ip)
    info_bloc = etat.get("sources_bloquees", {}).get(ip)
    return jsonify({"ip": ip, "details": details, "evenements": evenements,
                    "bloquee": info_bloc is not None, "info_bloc": info_bloc})


@app.route("/api/evenements")
@connexion_requise
def api_evenements():
    ft = request.args.get("type") or None
    fs = request.args.get("source") or None
    return jsonify(database.lire_evenements(limite=300, filtre_type=ft, filtre_source=fs))


@app.route("/api/evenements.csv")
@connexion_requise
def api_evenements_csv():
    import csv, io
    from flask import Response
    ft = request.args.get("type") or None
    fs = request.args.get("source") or None
    evs = database.lire_evenements(limite=1000000, filtre_type=ft, filtre_source=fs)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["horodatage", "type", "source", "detail"])
    for e in evs:
        w.writerow([e.get("horodatage", ""), e.get("type", ""), e.get("source", ""), e.get("detail", "")])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=journaux_gtpc.csv"})


@app.route("/api/config")
@connexion_requise
def api_config():
    """Configuration réellement appliquée par le moteur (lecture seule, pour la page Paramètres).
    N'expose aucune valeur sensible (ni clé de session, ni identifiants)."""
    return jsonify({
        "detection": {
            "seuil_csr_par_sec": config.SEUIL_CSR_PAR_SEC,
            "seuil_echo_par_sec": config.SEUIL_ECHO_PAR_SEC,
            "fenetre_secondes": config.FENETRE_SECONDES,
            "persistance_min": config.PERSISTANCE_MIN,
            "seuil_suspect": scoring.SEUIL_SUSPECT,
            "seuil_eleve": scoring.SEUIL_ELEVE,
            "seuil_critique": scoring.SEUIL_CRITIQUE,
        },
        "protection": {
            "duree_blocage_secondes": config.DUREE_BLOCAGE_SECONDES,
            "max_blocages_par_minute": config.MAX_BLOCAGES_PAR_MINUTE,
            "debit_tolere_par_sec": config.DEBIT_TOLERE_PAR_SEC,
            "equipements_coeur": config.EQUIPEMENTS_COEUR,
        },
        "occupation": {
            "capacite_contextes": config.CAPACITE_CONTEXTES,
            "occ_seuil_attention": config.OCC_SEUIL_ATTENTION,
            "occ_seuil_critique": config.OCC_SEUIL_CRITIQUE,
        },
    })


# ---------------- API actions (tracées au nom de l'opérateur) ----------------
@app.route("/api/debloquer", methods=["POST"])
@admin_requis
def api_debloquer():
    ip = (request.get_json(silent=True) or {}).get("ip", "")
    c = lire_controle()
    c.setdefault("debloquer", []).append(ip)
    ecrire_controle(c)
    database.enregistrer_evenement("SYSTEME", ip,
                                   f"Levée de mesure demandée par {session['operateur']}")
    return jsonify({"message": f"Levée de la mesure sur {ip} demandée"})


@app.route("/api/mode", methods=["POST"])
@admin_requis
def api_mode():
    nouveau = not lire_etat().get("mode_automatique", True)
    c = lire_controle()
    c["mode_automatique"] = nouveau
    ecrire_controle(c)
    action = "réactivée" if nouveau else "suspendue"
    database.enregistrer_evenement("SYSTEME", "-",
                                   f"Protection automatique {action} par {session['operateur']}")
    return jsonify({"message": f"Protection automatique {action}"})


@app.route("/api/limiter_global", methods=["POST"])
@admin_requis
def api_limiter_global():
    """Active ou lève la limitation globale du cœur (réponse à une attaque distribuée)."""
    nouveau = not lire_etat().get("limitation_globale_active", False)
    c = lire_controle()
    c["limitation_globale"] = nouveau
    ecrire_controle(c)
    action = "activée" if nouveau else "levée"
    database.enregistrer_evenement("SYSTEME", "-",
                                   f"Limitation globale du cœur {action} par {session['operateur']}")
    return jsonify({"message": f"Limitation globale {action}"})


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Refus de démarrer en root : lancez le dashboard sans sudo.")
    database.initialiser()
    app.run(host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT)
