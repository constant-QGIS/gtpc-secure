"""
GTPC Secure — Table CENTRALE et unique des causes GTPv2-C (TS 29.274 §8.4). Revue 5 (§2).

Objectif : supprimer toute classification par INTERVALLE (16-63 / 64-239) dans le generateur et
les outils d'analyse, et la remplacer par une table EXPLICITE partagee. Une valeur non repertoriee
n'est JAMAIS assimilee d'office a un rejet : elle reste « non repertoriee » -> etat incertain.

Ce module est importe par generateur_source.py, correlation.py et analyse_causes.py (une seule
source de verite). Les entrees ont ete relevees dans TS 29.274 ; completer/retirer selon l'edition
retenue pour le rapport, sans inventer de valeurs.
"""

# --- Create Session Response : acceptations et REJETS RECONNUS applicables au CSR ---
CAUSES_CSR = {
    16: {"nom": "REQUEST_ACCEPTED", "categorie": "acceptation"},
    17: {"nom": "REQUEST_ACCEPTED_PARTIALLY", "categorie": "acceptation_partielle"},
    18: {"nom": "NEW_PDN_TYPE_NETWORK_PREFERENCE", "categorie": "acceptation"},
    19: {"nom": "NEW_PDN_TYPE_SINGLE_ADDRESS_BEARER", "categorie": "acceptation"},
    # Rejets reconnus et applicables au Create Session Response :
    64:  {"nom": "CONTEXT_NOT_FOUND", "categorie": "rejet_reconnu"},
    65:  {"nom": "INVALID_MESSAGE_FORMAT", "categorie": "rejet_reconnu"},
    68:  {"nom": "SERVICE_NOT_SUPPORTED", "categorie": "rejet_reconnu"},
    69:  {"nom": "MANDATORY_IE_INCORRECT", "categorie": "rejet_reconnu"},
    70:  {"nom": "MANDATORY_IE_MISSING", "categorie": "rejet_reconnu"},
    72:  {"nom": "SYSTEM_FAILURE", "categorie": "rejet_reconnu"},
    73:  {"nom": "NO_RESOURCES_AVAILABLE", "categorie": "rejet_reconnu"},
    84:  {"nom": "ALL_DYNAMIC_ADDRESSES_OCCUPIED", "categorie": "rejet_reconnu"},
    91:  {"nom": "NO_MEMORY_AVAILABLE", "categorie": "rejet_reconnu"},
    92:  {"nom": "USER_AUTHENTICATION_FAILED", "categorie": "rejet_reconnu"},
    93:  {"nom": "APN_ACCESS_DENIED_NO_SUBSCRIPTION", "categorie": "rejet_reconnu"},
    94:  {"nom": "REQUEST_REJECTED", "categorie": "rejet_reconnu"},
    96:  {"nom": "IMSI_IMEI_NOT_KNOWN", "categorie": "rejet_reconnu"},
    100: {"nom": "REMOTE_PEER_NOT_RESPONDING", "categorie": "rejet_reconnu"},
    103: {"nom": "CONDITIONAL_IE_MISSING", "categorie": "rejet_reconnu"},
}

# --- Delete Session Response : table SEPAREE (ne pas reutiliser celle du CSR) ---
# 16 et 64 sont traites a part (confirmee / deja_absent). Ici : les REFUS reconnus.
CAUSES_DELETE_RECONNUES = {
    69:  "MANDATORY_IE_INCORRECT",
    70:  "MANDATORY_IE_MISSING",
    72:  "SYSTEM_FAILURE",
    94:  "REQUEST_REJECTED",
    100: "REMOTE_PEER_NOT_RESPONDING",
}

# --- Categorie DIAGNOSTIQUE fine, PAR TYPE DE MESSAGE (P1-2). Une meme valeur de Cause n'est pas
#     interpretee pareil selon le message. 'DIAG' reste la table des libelles (nom_cause). ---
DIAG = {
    64:  ("contexte_absent", "Context Not Found"),
    65:  ("conformite", "Invalid Message Format"),
    66:  ("conformite", "Version not supported"),
    67:  ("conformite", "Invalid length"),
    68:  ("service", "Service not supported"),
    69:  ("conformite", "Mandatory IE incorrect"),
    70:  ("conformite", "Mandatory IE missing"),
    72:  ("systeme", "System failure"),
    73:  ("ressources", "No resources available"),
    84:  ("ressources", "All dynamic addresses occupied"),
    90:  ("paging", "Unable to page UE"),
    91:  ("memoire", "No memory available"),
    92:  ("autorisation", "User authentication failed"),
    93:  ("autorisation", "APN access denied - no subscription"),
    96:  ("identite", "IMSI/IMEI not known"),
    100: ("conformite", "Remote peer not responding"),
    103: ("conformite", "Conditional IE missing"),
}
# Causes de REJET applicables a chaque message (TS 29.274). Une cause hors de la table du message
# -> 'non_repertoriee' (jamais rangee par intervalle).
DIAG_CSR = {c: DIAG[c] for c in (64, 65, 66, 67, 68, 69, 70, 72, 73, 84, 91, 92, 93, 96, 100, 103)}
DIAG_DELETE = {c: DIAG[c] for c in (65, 67, 69, 70, 72, 100)}   # causes de refus plausibles au Delete


def _as_int(cause):
    try:
        return int(cause)
    except (TypeError, ValueError):
        return None


def classer_cause_csr(cause):
    """Create Session Response : 'cause_absente' | 'cause_non_repertoriee' | categorie reconnue."""
    if cause is None:
        return "cause_absente"
    c = _as_int(cause)
    if c is None:
        return "cause_non_repertoriee"
    d = CAUSES_CSR.get(c)
    return d["categorie"] if d is not None else "cause_non_repertoriee"


def est_acceptation(cause):
    return classer_cause_csr(cause) in ("acceptation", "acceptation_partielle")


def est_rejet_reconnu(cause):
    return classer_cause_csr(cause) == "rejet_reconnu"


def classer_suppression(cause):
    """Delete Session Response RECUE : confirmee / deja_absent / refusee / sans_cause / indeterminee.
    'cause absente' ici = reponse RECUE sans IE Cause exploitable (reponse malformee), a NE PAS
    confondre avec une absence reelle de reponse (timeout) qui ne passe jamais par cette fonction."""
    if cause is None:
        return "reponse_sans_cause"
    c = _as_int(cause)
    if c is None:
        return "reponse_sans_cause"
    if c == 16:
        return "suppression_confirmee"
    if c == 64:
        return "contexte_deja_absent"
    if c in CAUSES_DELETE_RECONNUES:
        return "suppression_refusee"
    return "suppression_indeterminee"


def categorie_diagnostic(cause, message="csr"):
    """Categorie fine, SELON LE TYPE DE MESSAGE (table dediee, P1-2) et SANS intervalle (P1-1).
    Un type de message inconnu est SIGNALE ('message_inconnu'). Une valeur hors de la table du
    message -> 'non_repertoriee' (jamais 'rejet' sur la seule base de l'intervalle)."""
    if message not in ("csr", "delete"):
        return "message_inconnu"
    if cause is None:
        return "non_interpretable"          # Cause IE absente / illisible
    c = _as_int(cause)
    if c is None:
        return "non_interpretable"
    if message == "csr":
        d = CAUSES_CSR.get(c)
        if d is not None and d["categorie"] in ("acceptation", "acceptation_partielle"):
            return "acceptation"
        return DIAG_CSR[c][0] if c in DIAG_CSR else "non_repertoriee"
    # message == "delete"
    if c == 16:
        return "acceptation"
    if c == 64:
        return "contexte_absent"
    return DIAG_DELETE[c][0] if c in DIAG_DELETE else "non_repertoriee"


def nom_cause(cause):
    c = _as_int(cause)
    if c is None:
        return "illisible" if cause is not None else "absente"
    if c in CAUSES_CSR:
        return CAUSES_CSR[c]["nom"]
    if c in DIAG:
        return DIAG[c][1]
    return "cause %d (non repertoriee)" % c
