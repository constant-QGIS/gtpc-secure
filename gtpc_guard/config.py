"""
GTPC Secure — Configuration centrale du système.
Tous les paramètres ajustables du système sont regroupés ici.
"""

# ------------------------------------------------------------------
# Capture réseau
# ------------------------------------------------------------------
import subprocess, ipaddress


def detecter_interface_coeur(sous_reseau="172.22.0.0/24"):
    """Retrouve le pont Docker qui porte le sous-reseau du coeur Open5GS."""
    reseau = ipaddress.ip_network(sous_reseau)
    sortie = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                            capture_output=True, text=True).stdout
    for ligne in sortie.splitlines():
        champs = ligne.split()
        nom = champs[1]
        for i, tok in enumerate(champs):
            if tok == "inet":
                adresse = champs[i + 1].split("/")[0]
                if ipaddress.ip_address(adresse) in reseau:
                    return nom
    return None


# Interface Docker du reseau Open5GS, detectee automatiquement via le sous-reseau
# 172.22.0.0/24 (qui ne change jamais). Repli sur un nom fixe si la detection echoue.
INTERFACE = detecter_interface_coeur() or "br-9eea187a743c"
PORT_GTPC = 2123                # port standard GTP-C

# Adresses des équipements du cœur de réseau (depuis le .env d'Open5GS)
IP_MME = "172.22.0.9"
IP_SGWC = "172.22.0.5"

# ------------------------------------------------------------------
# Détection — seuils et fenêtre d'observation
# ------------------------------------------------------------------
FENETRE_SECONDES = 2            # fenêtre glissante d'observation du débit
SEUIL_CSR_PAR_SEC = 20          # seuil de Create Session Request par source
SEUIL_ECHO_PAR_SEC = 15         # seuil d'Echo Request par source

# Nombre de dépassements consécutifs avant de passer de SUSPECT à ATTAQUE
PERSISTANCE_MIN = 3

# ------------------------------------------------------------------
# Protection — blocage
# ------------------------------------------------------------------
DUREE_BLOCAGE_SECONDES = 120     # durée d'un blocage temporaire
MAX_BLOCAGES_PAR_MINUTE = 10    # circuit breaker : au-delà, passage en alerte seule

# ------------------------------------------------------------------
# Stockage et interface
# ------------------------------------------------------------------
BASE_DONNEES = "gtpc_guard.db"  # base SQLite (dans le dossier gtpc_guard/)
DASHBOARD_HOST = "0.0.0.0"      # banc de test : accès depuis la machine hôte.
                                # En production : interface d'administration dédiée
                                # derrière un proxy HTTPS, jamais 0.0.0.0.
DASHBOARD_PORT = 5000

# Types de messages GTP-C surveillés (codes selon la norme 3GPP TS 29.274)
MSG_CREATE_SESSION = "32"
MSG_ECHO_REQUEST = "1"

# ------------------------------------------------------------------
# Réponse adaptée selon la nature de la source
# ------------------------------------------------------------------
# Adresses des équipements cœur : un blocage total y serait dangereux
# (couperait le trafic légitime en cas d'usurpation). On y applique
# une limitation de débit plutôt qu'un blocage sec.
EQUIPEMENTS_COEUR = ["172.22.0.9", "172.22.0.5", "172.22.0.8", "172.22.0.6", "172.22.0.7"]

# Débit toléré (paquets/s) pour une adresse d'équipement cœur sous limitation.
# Doit être supérieur au trafic légitime normal, mais inférieur à une attaque.
DEBIT_TOLERE_PAR_SEC = 25

# ------------------------------------------------------------------
# Accès au tableau de bord (authentification)
# ------------------------------------------------------------------
# Clé de signature des sessions. À générer UNE fois, puis garder secrète :
#   python3 -c "import secrets; print(secrets.token_hex(32))"
SECRET_KEY = "3307ed8a6de0830f50b6e52c3e8a57ed6cbea6297fe4337b57e7e3d7ff28824d"

# Opérateurs autorisés : identifiant -> mot de passe HACHÉ (jamais en clair).
# Pour obtenir le haché d'un mot de passe :
#   python3 -c "from werkzeug.security import generate_password_hash as g; print(g('MotDePasse'))"
OPERATEURS = {
    "admin": "scrypt:32768:8:1$pEVL5hnwlcDn4OOb$c30202b6b912440b802466ffaeef1850726ed84d48828bc2fbb8ed877269987568b195797758bedeffd0d1a76682918753209491677772038ea46171f079de9e",
    "observateur": "scrypt:32768:8:1$OmBBckI6kGsXj6xN$4fa7d2a9dc62c987b3e89f7e421cb6c0126a883840d529785c7799a5d87732f6e3b67102bd3095902c57583f1b4c5f214c4df03cbc6def4b13a315eefe7e303d",
}

# Rôles : seuls les comptes listés ici sont administrateurs. Tout autre compte
# est un simple observateur (consultation seule, aucune action possible).
# Un administrateur peut débloquer une source et suspendre la protection ;
# un observateur voit tout mais ne peut rien modifier.
ADMINS = {"admin"}

# Durée d'inactivité avant déconnexion automatique
DUREE_SESSION_MINUTES = 30

# ------------------------------------------------------------------
# Occupation du cœur (lecture du compteur de contextes du SGW-C)
# ------------------------------------------------------------------
SGWC_CONTENEUR = "sgwc"        # nom du conteneur Docker du SGW-C
CAPACITE_CONTEXTES = 1024      # capacité en contextes de session du SGW-C
OCC_SEUIL_ATTENTION = 70       # % d'occupation : seuil d'alerte
OCC_SEUIL_CRITIQUE = 85        # % d'occupation : seuil de saturation

# Zone protegee : on ne score que le trafic ENTRANT vers ces equipements, pour
# ne pas prendre pour une attaque le trafic qu'un noeud du coeur emet lui-meme
# (ex. le SGW-C relayant une session vers le PGW). Detection orientee.
CIBLES_PROTEGEES = [IP_SGWC]

# ------------------------------------------------------------------
# Nettoyage des sessions frauduleuses (service sessions.py)
# ------------------------------------------------------------------
DEBIT_SUPPRESSION_PAR_SEC = 30   # Delete Session Request emis par seconde
DELAI_REPONSES_SECONDES = 3      # attente des reponses du SGW-C apres l'envoi
REGISTRE_TTL_SECONDES = 600      # oubli des sessions observees non confirmees
REGISTRE_MAX_SESSIONS = 20000    # borne memoire du registre

# --- Auto-détection du pont Docker (le nom br-... change à chaque recréation du cœur) ---
import subprocess as _sp
def _detecter_interface_172(_defaut=INTERFACE):
    try:
        _out = _sp.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
        for _l in _out.splitlines():
            _c = _l.split()
            if "inet" in _c and _c[_c.index("inet") + 1].startswith("172.22.0."):
                return _c[1]
    except Exception:
        pass
    return _defaut
INTERFACE = _detecter_interface_172()
