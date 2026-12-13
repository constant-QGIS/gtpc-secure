#!/usr/bin/env python3
"""
GTPC Secure — Generateur de trafic pour UNE source (campagne scenario 2). v8 (revue 7).

Vraie source (pas d'usurpation) : socket UDP liee a l'alias GEN_IP, emet les CSR et recoit les
reponses du SGW-C. Classification par TABLE PARTAGEE (causes_gtp), machine a etats VERROUILLEE,
validation stricte du TEID d'en-tete ET du F-TEID (sur les octets), clotures sur toutes les issues.

Corrections revue 7 :
  - P1 Delete : TEID d'en-tete NUL accepte UNIQUEMENT pour Cause 64 (Context Not Found) ; pour
       Cause 16 / refus / indetermine, TEID STRICT. On distingue TEID present-et-nul, TEID ABSENT
       (flag d'en-tete) et TEID non concordant.
  - P1 F-TEID : validation sur les OCTETS (longueur compatible avec les drapeaux IPv4/IPv6, adresse
       IPv4 reellement presente et decodee), TEID entier strict (un booleen n'est pas un entier).
  - P1 Diagnostic : tables de causes PAR MESSAGE (causes_gtp) ; reponse sans Cause != timeout.
  - P1 Clotures : marqueurs 'fermes' sur TOUTES les issues terminales (rejet + suppressions) ; une
       reponse apres cloture est comptee, jamais rattachee ; sequences Delete en attente incluses
       dans l'allocation ; recherche d'allocation bornee.
  - P1 Parametres : valider_parametres refuse NaN/Inf, MAX_PAR_PAS<=0, IMSI_ALLOC<=0, plage IMSI
       debordante, IPv4 invalides, env illisible ; planifier_envois refuse un debit negatif.
  - P1 Transitions : chaque transitionner() est verifiee ; les donnees metier ne sont ecrites
       qu'apres une transition reussie.
"""
import os, math, signal, socket, threading, time, ipaddress, secrets
from collections import Counter
from scapy.contrib.gtp_v2 import (GTPHeader, GTPV2CreateSessionResponse,
                                  GTPV2DeleteSessionRequest, GTPV2DeleteSessionResponse,
                                  IE_EPSBearerID, IE_Cause)
import causes_gtp as cz

_ERREURS_ENV = []
def _num(name, default, conv):
    v = os.getenv(name)
    if v is None:
        return default
    try:
        return conv(v)
    except (ValueError, TypeError):
        _ERREURS_ENV.append(name); return default

CIBLE = os.getenv("CIBLE", "172.22.0.5"); PORT = 2123
GEN_IP = os.getenv("GEN_IP")
IMSI_OFFSET = _num("IMSI_OFFSET", 0, int)
IMSI_ALLOC = _num("IMSI_ALLOC", 0, int)
TEID_BASE = _num("TEID_BASE", 0x100000, lambda v: int(v, 0))
OCC_CENTRE = _num("OCC_CENTRE", 30, int)
POOL = _num("POOL", OCC_CENTRE + 50, int)
MAX_PAR_PAS = _num("MAX_PAR_PAS", 20, int)
DEBIT_CSR = _num("DEBIT_CSR", 0.0, float)
COHERENCE_FTEID = os.getenv("COHERENCE_FTEID", "1") == "1"
PENDING_TIMEOUT = _num("PENDING_TIMEOUT", 4.0, float)
RECUP_SECONDES = _num("RECUP_SECONDES", 8.0, float)
REP_TTL = 60.0; REP_MAX = 100000
FERMES_TTL = 60.0          # garde des sequences clôturées : > PENDING_TIMEOUT + fenetre de recup
PAS = 0.5
INTERFACE_SGW_S11 = 11     # F-TEID interface type attendu (S11/S4 SGW GTP-C), TS 29.274 Table 8.22-1

# --------------------------- MACHINE A ETATS (verrouillee) ---------------------------
LIBRE = "libre"; CREATION_EN_ATTENTE = "creation_en_attente"; ACTIF_CONFIRME = "actif_confirme"
INCERTAIN = "incertain"; ACCEPTE_SANS_TEID = "accepte_sans_teid"; REPONSE_INCOHERENTE = "reponse_incoherente"
REJET_RECONNU = "rejet_reconnu"; SUPPRESSION_EN_ATTENTE = "suppression_en_attente"
SUPPRESSION_CONFIRMEE = "suppression_confirmee"; CONTEXTE_DEJA_ABSENT = "contexte_deja_absent"
SUPPRESSION_REFUSEE = "suppression_refusee"; SUPPRESSION_SANS_REPONSE = "suppression_sans_reponse"
SUPPRESSION_INDETERMINEE = "suppression_indeterminee"

ETATS_POTENTIELLEMENT_PRESENTS = {ACTIF_CONFIRME, CREATION_EN_ATTENTE, INCERTAIN,
                                  ACCEPTE_SANS_TEID, REPONSE_INCOHERENTE}
ETATS_OUVERTS = {CREATION_EN_ATTENTE, INCERTAIN, ACCEPTE_SANS_TEID, REPONSE_INCOHERENTE}
ETATS_SUPPR_NON_CONFIRMEE = {SUPPRESSION_EN_ATTENTE, SUPPRESSION_SANS_REPONSE,
                             SUPPRESSION_REFUSEE, SUPPRESSION_INDETERMINEE}
ETATS_TERMINAUX = {REJET_RECONNU, SUPPRESSION_CONFIRMEE, CONTEXTE_DEJA_ABSENT,
                   SUPPRESSION_REFUSEE, SUPPRESSION_SANS_REPONSE, SUPPRESSION_INDETERMINEE}

TRANSITIONS_AUTORISEES = {
    LIBRE: {CREATION_EN_ATTENTE},
    CREATION_EN_ATTENTE: {ACTIF_CONFIRME, ACCEPTE_SANS_TEID, REPONSE_INCOHERENTE, REJET_RECONNU, INCERTAIN},
    INCERTAIN: {ACTIF_CONFIRME, ACCEPTE_SANS_TEID, REPONSE_INCOHERENTE, REJET_RECONNU},
    ACCEPTE_SANS_TEID: {ACTIF_CONFIRME, REPONSE_INCOHERENTE},
    REPONSE_INCOHERENTE: {ACTIF_CONFIRME},
    ACTIF_CONFIRME: {SUPPRESSION_EN_ATTENTE},
    SUPPRESSION_EN_ATTENTE: {SUPPRESSION_CONFIRMEE, CONTEXTE_DEJA_ABSENT, SUPPRESSION_REFUSEE,
                             SUPPRESSION_SANS_REPONSE, SUPPRESSION_INDETERMINEE},
}
for _e in ETATS_TERMINAUX:
    TRANSITIONS_AUTORISEES.setdefault(_e, set())    # etats terminaux : aucune sortie


def transitionner(tx, nouvel_etat, motif, compteurs=None):
    """Point UNIQUE de changement d'etat. Refuse (et compte) toute transition absente de la matrice.
    Retourne True/False : l'appelant DOIT verifier le resultat avant d'ecrire des donnees metier."""
    ancien = tx.get("etat")
    if nouvel_etat not in TRANSITIONS_AUTORISEES.get(ancien, set()):
        if compteurs is not None:
            compteurs["transition_illegale"] += 1
        return False
    tx["etat"] = nouvel_etat
    tx["motif_etat"] = motif
    tx["maj_etat"] = time.monotonic()
    tx["imsi_reservable"] = nouvel_etat in (LIBRE, REJET_RECONNU)
    return True


def verifier_teid_reponse(hdr_teid, teid_attendu):
    """Egalite STRICTE entre deux TEID ENTIERS valides (aucune conversion implicite : un booleen,
    un flottant ou une chaine est refuse). Le TEID d'en-tete peut etre nul ; le TEID attendu d'une
    creation doit etre non nul."""
    if isinstance(hdr_teid, bool) or isinstance(teid_attendu, bool):
        return False
    if not isinstance(hdr_teid, int) or not isinstance(teid_attendu, int):
        return False
    if not (0 <= hdr_teid <= 0xFFFFFFFF):
        return False
    if not (1 <= teid_attendu <= 0xFFFFFFFF):
        return False
    return hdr_teid == teid_attendu


def valider_fteid(desc):
    """P1 : F-TEID exploitable valide sur les OCTETS : descripteur present, TEID entier strict
    (1..0xFFFFFFFF, un booleen n'est pas accepte), interface S11 SGW (11), IPv4 PRESENTE et DECODEE,
    longueur de l'IE compatible avec les drapeaux de presence."""
    if not isinstance(desc, dict):
        return False
    teid = desc.get("teid")
    if isinstance(teid, bool) or not isinstance(teid, int):
        return False
    if not (1 <= teid <= 0xFFFFFFFF):
        return False
    if desc.get("interface") != INTERFACE_SGW_S11:
        return False
    if desc.get("ipv4_present") != 1:
        return False
    if not desc.get("longueur_ok"):
        return False
    ipv4 = desc.get("ipv4")
    if not isinstance(ipv4, str):
        return False
    try:
        ipaddress.IPv4Address(ipv4)      # IPv4 reellement decodable (pas de forme abregee/ambigue)
    except ipaddress.AddressValueError:
        return False
    return True


def traiter_reponse_csr(tx, cause, hdr_teid, fteid=None, compteurs=None, hdr_present=True):
    """VRAI traitement d'une Create Session Response. Les donnees metier ne sont ecrites qu'APRES
    une transition reussie (P1 : resultat de transitionner verifie)."""
    if compteurs is None:
        compteurs = Counter()
    cat = cz.classer_cause_csr(cause)
    if cat in ("acceptation", "acceptation_partielle"):
        if not (hdr_present and verifier_teid_reponse(hdr_teid, tx.get("teid_mme"))):
            if transitionner(tx, REPONSE_INCOHERENTE, "teid_incoherent", compteurs):
                compteurs["teid_incoherent"] += 1
        elif valider_fteid(fteid):
            if transitionner(tx, ACTIF_CONFIRME, "accept_fteid_valide", compteurs):
                tx["sgw_teid"] = fteid["teid"]; tx["cause"] = cause
        else:
            if transitionner(tx, ACCEPTE_SANS_TEID, "accept_fteid_invalide", compteurs):
                tx["cause"] = cause; compteurs["fteid_invalide"] += 1
    elif cat == "rejet_reconnu":
        if transitionner(tx, REJET_RECONNU, "rejet_%s" % cause, compteurs):
            tx["cause"] = cause
    else:
        transitionner(tx, INCERTAIN, "cause_%s" % cat, compteurs)
    return tx["etat"]


def appliquer_timeout(tx, maintenant=None, compteurs=None):
    if tx.get("etat") == CREATION_EN_ATTENTE:
        transitionner(tx, INCERTAIN, "timeout", compteurs)
    return tx["etat"]


def creer_transaction(idx, imsi, seq, teid_mme, maintenant=None):
    return {"idx": idx, "imsi": imsi, "seq": seq, "teid_mme": teid_mme, "sgw_teid": None,
            "delete_seq": None, "cause": None, "etat": CREATION_EN_ATTENTE, "motif_etat": "csr_envoye",
            "maj_etat": time.monotonic(), "t": maintenant if maintenant is not None else time.time(),
            "imsi_reservable": False}


def creer_transaction_test(idx=0, teid_mme=0x111):
    return creer_transaction(idx, "001010000000000", 1, teid_mme, maintenant=time.time())


def occupation_potentielle(registre):
    return sum(1 for tx in registre.values() if tx["etat"] in ETATS_POTENTIELLEMENT_PRESENTS)


def occupation_confirmee(registre):
    return sum(1 for tx in registre.values() if tx["etat"] == ACTIF_CONFIRME)


def planifier_envois(credit, debit_csr, pas, manque, max_par_pas):
    if manque <= 0:
        return 0, credit
    if debit_csr < 0:                 # P1 : un debit negatif n'est PAS 'libre' -> on n'envoie rien
        return 0, credit
    if debit_csr == 0:
        return min(manque, max_par_pas), credit
    credit += debit_csr * pas
    n = min(manque, max_par_pas, int(credit))
    credit -= n
    return n, credit


def prochaine_valeur(courant, masque, en_usage):
    """P1 : prochaine valeur != 0 et hors 'en_usage', recherche BORNEE (pas de boucle de milliards
    d'iterations) ; leve RuntimeError si l'espace utile est epuise."""
    taille = masque + 1
    bornes = min(taille, len(en_usage) + 2)
    n = courant
    for _ in range(bornes):
        n = (n + 1) & masque
        if n != 0 and n not in en_usage:
            return n
    raise RuntimeError("espace d'identifiants epuise (collision/debordement)")


def _ipv4_valide(s):
    if not isinstance(s, str):
        return False
    try:
        ipaddress.IPv4Address(s); return True
    except ipaddress.AddressValueError:
        return False


def valider_parametres(p):
    """P1 : (ok, message). Refuse NaN/Inf, MAX_PAR_PAS<=0, IMSI_ALLOC<=0, plage IMSI debordante,
    IPv4 invalides, env illisible, debit negatif."""
    if p.get("erreurs_env"):
        return False, "variables d'environnement illisibles : %s" % ",".join(p["erreurs_env"])
    for k in ("OCC_CENTRE", "POOL", "IMSI_ALLOC", "IMSI_OFFSET", "TEID_BASE", "MAX_PAR_PAS"):
        v = p.get(k)
        if isinstance(v, bool) or not isinstance(v, int):
            return False, "%s doit etre un entier strict" % k
    for k in ("DEBIT_CSR", "PENDING_TIMEOUT", "RECUP_SECONDES"):
        v = p.get(k)
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return False, "%s doit etre une valeur numerique" % k
        if not math.isfinite(v):
            return False, "%s non fini (NaN/Inf)" % k
    if p["OCC_CENTRE"] <= 0:
        return False, "OCC_CENTRE doit etre > 0"
    if p["POOL"] <= 0:
        return False, "POOL doit etre > 0"
    if p["MAX_PAR_PAS"] <= 0:
        return False, "MAX_PAR_PAS doit etre > 0"
    if p["IMSI_ALLOC"] <= 0:
        return False, "IMSI_ALLOC doit etre > 0 (aucune valeur par defaut silencieuse)"
    if p["POOL"] > p["IMSI_ALLOC"]:
        return False, "POOL (%d) > IMSI_ALLOC (%d)" % (p["POOL"], p["IMSI_ALLOC"])
    if p["IMSI_OFFSET"] < 0:
        return False, "IMSI_OFFSET negatif"
    if p["IMSI_OFFSET"] + p["IMSI_ALLOC"] - 1 > 99999999:   # prefixe "0010100" + 8 chiffres
        return False, "plage IMSI deborde les 8 chiffres (dernier IMSI > 99999999)"
    if not (1 <= p["TEID_BASE"] <= 0xFFFFFFFF):
        return False, "TEID_BASE hors plage 1..0xFFFFFFFF"
    if p["DEBIT_CSR"] < 0:
        return False, "DEBIT_CSR negatif (0 = libre ; un debit negatif n'est pas autorise)"
    if p["PENDING_TIMEOUT"] <= 0:
        return False, "PENDING_TIMEOUT doit etre > 0"
    if p["RECUP_SECONDES"] <= 0:
        return False, "RECUP_SECONDES doit etre > 0"
    for nom in ("GEN_IP", "CIBLE"):
        if nom in p and not _ipv4_valide(p[nom]):
            return False, "%s n'est pas une IPv4 valide : %r" % (nom, p.get(nom))
    return True, "ok"


# --------------------------- PRIMITIVES GTPv2-C ---------------------------
TEMPLATE = bytes.fromhex("0100080000010121436587f04b000800534309608937133556000d001800f110000100f11000019b015300030000f11052000100064d000a0000100000000002000000570009008a000000adac160009570009018700000000ac1600074700090008696e7465726e6574800001000063000100014f00050001000000007f0001000048000800000f4240000f42405d001f0049000100055000160061090000000000000000000000000000000000000000720002000000")
IMSI_OFF = 4; TEID_OFF = 72; FTEID_IP_OFF = 76

creations_recues = {}; suppressions_recues = {}
resp_lock = threading.Lock(); stop_event = threading.Event()
err = Counter()


def imsi_for(i):
    return f"0010100{IMSI_OFFSET + i:08d}"


def tbcd(imsi):
    s = imsi if len(imsi) % 2 == 0 else imsi + 'f'; o = bytearray()
    for i in range(0, len(s), 2):
        a, b = s[i], s[i + 1]
        o.append((0xf0 | int(a, 16)) if b == 'f' else ((int(b, 16) << 4) | int(a, 16)))
    return bytes(o)


def walk(buf):
    i, out, n, tronquee = 0, [], len(buf), False
    while i + 4 <= n:
        t = buf[i]; ln = (buf[i + 1] << 8) | buf[i + 2]
        if i + 4 + ln > n:
            err["ie_tronquee"] += 1; tronquee = True
            break
        out.append((t, i + 4, ln)); i = i + 4 + ln
    if not tronquee and i != n:
        err["ie_residuelle"] += 1       # octets residuels : NE PAS interpreter comme un IE valide
    return out


def extraire_fteid(raw):
    """Decode le F-TEID SGW S11 (interface 11) au 1er niveau, en VALIDANT la longueur disponible
    pour chaque adresse annoncee par les drapeaux. A defaut, rend le 1er F-TEID (que valider_fteid
    rejettera) ; None si aucun."""
    candidats = []
    for t, off, ln in walk(raw):
        if t == 87 and ln >= 1:
            flags = raw[off]; v4 = (flags >> 7) & 1; v6 = (flags >> 6) & 1
            besoin = 1 + 4 + (4 if v4 else 0) + (16 if v6 else 0)
            teid = int.from_bytes(raw[off + 1:off + 5], 'big') if ln >= 5 else None
            ipv4 = raw[off + 5:off + 9] if (v4 and ln >= 9) else None
            candidats.append({"interface": flags & 0x3f, "ipv4_present": v4, "ipv6_present": v6,
                              "teid": teid, "instance": raw[off - 1] & 0x0f, "longueur_ok": ln == besoin,
                              "ipv4": (socket.inet_ntoa(ipv4) if ipv4 else None)})
    for d in candidats:
        if d["interface"] == INTERFACE_SGW_S11:
            return d
    return candidats[0] if candidats else None


def octets_create(imsi, mme_teid, seq, gen_ip):
    body = bytearray(TEMPLATE)
    body[IMSI_OFF:IMSI_OFF + 8] = tbcd(imsi)
    body[TEID_OFF:TEID_OFF + 4] = mme_teid.to_bytes(4, 'big')
    if COHERENCE_FTEID:
        body[FTEID_IP_OFF:FTEID_IP_OFF + 4] = socket.inet_aton(gen_ip)
    return bytes(GTPHeader(gtp_type=32, teid=0, seq=seq) / bytes(body))


def octets_delete(sgw_teid, seq):
    return bytes(GTPHeader(gtp_type=36, teid=sgw_teid, seq=seq)
                 / GTPV2DeleteSessionRequest(IE_list=[IE_EPSBearerID(EBI=5)]))


def _hdr_teid(p):
    """Retourne (teid, present) : present=False si le drapeau TEID de l'en-tete GTPv2-C est absent."""
    present = bool(getattr(p, "T", 1))
    return (p.teid if present else None), present


def on_message(data, addr):
    if addr[0] != CIBLE or addr[1] != PORT:
        err["hors_pair"] += 1
        return
    try:
        p = GTPHeader(data); seq = p.seq; hdr_teid, hdr_present = _hdr_teid(p)
        if GTPV2CreateSessionResponse in p:
            raw = bytes(p[GTPV2CreateSessionResponse]); cause = None
            for t, off, ln in walk(raw):
                if t == 2 and ln >= 1 and cause is None:
                    cause = raw[off]
            fteid = extraire_fteid(raw)
            with resp_lock:
                if seq in creations_recues:
                    err["csr_reponse_dupliquee"] += 1   # on CONSERVE la premiere, on compte le doublon
                else:
                    creations_recues[seq] = (fteid, cause, hdr_teid, hdr_present, time.time())
        elif GTPV2DeleteSessionResponse in p:
            cause = next((ie.Cause for ie in p[GTPV2DeleteSessionResponse].IE_list
                          if isinstance(ie, IE_Cause)), None)
            with resp_lock:
                if seq in suppressions_recues:
                    err["delete_reponse_dupliquee"] += 1
                else:
                    suppressions_recues[seq] = (cause, hdr_teid, hdr_present, time.time())
        else:
            err["type_inattendu"] += 1
    except Exception:
        err["parsing"] += 1


def recepteur(sock):
    while not stop_event.is_set():
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break
        on_message(data, addr)


def purge_reponses(now):
    with resp_lock:
        for d, k in ((creations_recues, "reponses_abandonnees"), (suppressions_recues, "del_abandonnees")):
            for seq in [s for s, v in list(d.items()) if now - v[-1] > REP_TTL]:
                d.pop(seq, None); err[k] += 1
            if len(d) > REP_MAX:
                for seq in sorted(d, key=lambda s: d[s][-1])[:len(d) - REP_MAX]:
                    d.pop(seq, None); err["reponses_evincees"] += 1


# --------------------------- BOUCLE PRINCIPALE ---------------------------
def main():
    if not GEN_IP:
        raise SystemExit("GEN_IP obligatoire (adresse alias de la source).")
    params = {"OCC_CENTRE": OCC_CENTRE, "POOL": POOL, "IMSI_ALLOC": IMSI_ALLOC,
              "IMSI_OFFSET": IMSI_OFFSET, "TEID_BASE": TEID_BASE, "DEBIT_CSR": DEBIT_CSR,
              "PENDING_TIMEOUT": PENDING_TIMEOUT, "RECUP_SECONDES": RECUP_SECONDES,
              "MAX_PAR_PAS": MAX_PAR_PAS, "GEN_IP": GEN_IP, "CIBLE": CIBLE, "erreurs_env": _ERREURS_ENV}
    ok, msg = valider_parametres(params)
    if not ok:
        raise SystemExit("Parametres invalides : %s" % msg)
    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((GEN_IP, PORT))
    except OSError as e:
        raise SystemExit(f"Impossible de lier {GEN_IP}:{PORT} ({e}). Alias present ? port libre ?")
    sock.settimeout(0.5)
    threading.Thread(target=recepteur, args=(sock,), daemon=True).start()

    registre = {}; c = Counter(); fermes = {}; seqmap = {}
    # Point de depart de sequence RENOUVELE a chaque processus (reduit le risque de collision avec
    # une reponse retardee d'une ancienne campagne ; la recherche reste bornee par seqs_en_usage()).
    seq_cur = [secrets.randbelow(0xFFFFFF)]; teid_cur = [(TEID_BASE - 1) & 0xFFFFFFFF]

    def par_etat(e):
        return [t for t in registre.values() if t["etat"] == e]

    def seqs_en_usage():
        # P1 : registre (creations) + sequences Delete en attente (seqmap) + marqueurs clotures
        return {t["seq"] for t in registre.values()} | set(seqmap.keys()) | set(fermes.keys())

    def allouer_seq():
        seq_cur[0] = prochaine_valeur(seq_cur[0], 0xFFFFFF, seqs_en_usage()); return seq_cur[0]

    def allouer_teid():
        teids = {t["teid_mme"] for t in registre.values()}
        teid_cur[0] = prochaine_valeur(teid_cur[0], 0xFFFFFFFF, teids); return teid_cur[0]

    def clore(seq, resultat, cause, now):
        if seq is not None:
            fermes[seq] = (resultat, cause, now)

    def libre_idx():
        for idx in range(0, POOL):
            if idx not in registre:
                return idx
        return None

    def creer_un(now):
        idx = libre_idx()
        if idx is None:
            return
        try:
            seq = allouer_seq(); teid_mme = allouer_teid()
        except RuntimeError:
            err["espace_identifiants_epuise"] += 1; return
        try:
            sock.sendto(octets_create(imsi_for(idx), teid_mme, seq, GEN_IP), (CIBLE, PORT))
        except OSError:
            return
        registre[idx] = creer_transaction(idx, imsi_for(idx), seq, teid_mme, now)
        c["csr_envoyes"] += 1

    def noter_reponses_apres_cloture(now):
        with resp_lock:
            for seq in [s for s in creations_recues if s in fermes]:
                _, cause, _, _, _ = creations_recues.pop(seq)
                c["reponse_apres_cloture"] += 1
                if cz.est_acceptation(cause):   # acceptation apres une cloture = contradiction
                    c["reponse_contradictoire"] += 1
            for seq in [s for s in suppressions_recues if s in fermes]:
                suppressions_recues.pop(seq); c["reponse_apres_cloture"] += 1
        for seq in [s for s, v in list(fermes.items()) if now - v[2] > FERMES_TTL]:
            del fermes[seq]

    def reconcilier(now):
        for t in list(registre.values()):
            # Une CSR peut etre recue a nouveau pendant la suppression (contexte deja confirme avant
            # le Delete) : on la JOURNALISE sans toucher a la machine a etats (transition non prevue).
            if t["etat"] == SUPPRESSION_EN_ATTENTE:
                with resp_lock:
                    got = creations_recues.pop(t["seq"], None)
                if got is not None:
                    _, cause, hdr_teid, hdr_present, _ = got
                    c["csr_reponse_pendant_suppression"] += 1
                    if not (hdr_present and verifier_teid_reponse(hdr_teid, t.get("teid_mme"))):
                        c["csr_reponse_incoherente_pendant_suppression"] += 1
                    elif cz.est_acceptation(cause):
                        c["csr_acceptation_dupliquee_pendant_suppression"] += 1
                    else:
                        c["csr_reponse_non_acceptation_pendant_suppression"] += 1
                continue
            if t["etat"] not in ETATS_OUVERTS:
                continue
            with resp_lock:
                got = creations_recues.pop(t["seq"], None)
            if got is not None:
                fteid, cause, hdr_teid, hdr_present, _ = got
                avant = t["etat"]
                traiter_reponse_csr(t, cause, hdr_teid, fteid, c, hdr_present)
                if t["etat"] == ACTIF_CONFIRME and avant != ACTIF_CONFIRME:
                    c["crees_ok"] += 1
                    if avant != CREATION_EN_ATTENTE:
                        c["recuperes_tardifs"] += 1
                elif t["etat"] == REJET_RECONNU:
                    c["crees_rejetes"] += 1
                    clore(t["seq"], "rejet", cause, now)
                    del registre[t["idx"]]
            elif t["etat"] == CREATION_EN_ATTENTE and now - t["t"] > PENDING_TIMEOUT:
                appliquer_timeout(t, now, c)
        noter_reponses_apres_cloture(now)

    print(f"[source {GEN_IP}] PHASE 1 creation -> cible {OCC_CENTRE} | IMSI 0010100{IMSI_OFFSET:08d}"
          f"..0010100{IMSI_OFFSET+IMSI_ALLOC-1:08d} | TEID 0x{TEID_BASE:x} | F-TEID coherent={COHERENCE_FTEID} "
          f"| debit_vise={'libre' if DEBIT_CSR==0 else str(DEBIT_CSR)+' CSR/s'} | SGW-C {CIBLE}", flush=True)
    credit = 0.0; t_depart = time.time(); t_premier_csr = [None]
    csr_fin_creation = [None]; t_fin_creation = [None]; phase = 1; lastp = 0.0
    try:
        while not stop_event.is_set():
            now = time.time()
            reconcilier(now); purge_reponses(now)
            pot = occupation_potentielle(registre); conf = occupation_confirmee(registre)
            manque = OCC_CENTRE - pot
            n_env, credit = planifier_envois(credit, DEBIT_CSR, PAS, manque, MAX_PAR_PAS)
            for _ in range(n_env):
                if t_premier_csr[0] is None:
                    t_premier_csr[0] = now
                creer_un(now)
            if phase == 1 and conf >= OCC_CENTRE:
                phase = 2; csr_fin_creation[0] = c["csr_envoyes"]; t_fin_creation[0] = now
                print(f"[source {GEN_IP}] PHASE 2 maintien : {conf} contextes CONFIRMES.", flush=True)
            if now - lastp >= 5:
                lastp = now
                print(f"[source {GEN_IP}] confirmes={conf}/{OCC_CENTRE} potentiels={pot} | "
                      f"CSR={c['csr_envoyes']} ok={c['crees_ok']} rejetes={c['crees_rejetes']} "
                      f"incoherents={len(par_etat(REPONSE_INCOHERENTE))}", flush=True)
            time.sleep(PAS)
    except KeyboardInterrupt:
        pass

    # ---- PHASE 3 : nettoyage (reconciliation maintenue, fin sur etat defini, borne RECUP_SECONDES)
    print(f"[source {GEN_IP}] PHASE 3 nettoyage (borne {RECUP_SECONDES:.0f}s)...", flush=True)
    stop_event.clear()
    # Le thread recepteur a pu s'arreter sur le SIGTERM (stop_event mis puis efface) ; on garantit
    # un recepteur ACTIF pendant la phase 3, sinon les Delete Session Response arrivent sur le fil
    # mais ne sont jamais lues -> suppressions comptees a tort "sans reponse".
    threading.Thread(target=recepteur, args=(sock,), daemon=True).start()

    def envoyer_deletes():
        deja = {id(t) for t in seqmap.values()}
        for t in par_etat(ACTIF_CONFIRME):
            if id(t) in deja:
                continue
            try:
                seq = allouer_seq()
            except RuntimeError:
                err["espace_identifiants_epuise"] += 1; continue
            if not transitionner(t, SUPPRESSION_EN_ATTENTE, "delete_envoye", c):
                continue
            t["delete_seq"] = seq; seqmap[seq] = t
            try:
                sock.sendto(octets_delete(t["sgw_teid"], seq), (CIBLE, PORT)); c["delete_envoyes"] += 1
            except OSError:
                # L'ENVOI a echoue : ne pas laisser croire a une suppression sans reponse. Etat prudent.
                c["delete_echec_envoi"] += 1
                if transitionner(t, SUPPRESSION_INDETERMINEE, "echec_envoi_delete", c):
                    seqmap.pop(seq, None); c["suppr_indeterminee"] += 1
                    clore(t["seq"], SUPPRESSION_INDETERMINEE, None, time.time())
                    clore(seq, SUPPRESSION_INDETERMINEE, None, time.time())

    limite = time.time() + RECUP_SECONDES
    while True:
        now = time.time()
        reconcilier(now); purge_reponses(now); envoyer_deletes()
        with resp_lock:
            prets = [s for s in suppressions_recues if s in seqmap]
            for s in prets:
                cause, hdr_teid, hdr_present, _ = suppressions_recues.pop(s); t = seqmap[s]
                classe = cz.classer_suppression(cause)
                # S11 : la Delete Session Response (SGW-C -> MME) porte dans son en-tete le TEID du
                # MME (entite receptrice). On valide donc contre t["teid_mme"], JAMAIS sgw_teid.
                teid_ok = hdr_present and verifier_teid_reponse(hdr_teid, t.get("teid_mme"))
                teid_present_nul = hdr_present and (hdr_teid == 0)
                if classe == "suppression_confirmee":
                    if not teid_ok:
                        err["teid_mismatch_delete"] += 1; continue
                    cible_etat = SUPPRESSION_CONFIRMEE; compteur = "suppr_ok"
                elif classe == "contexte_deja_absent":
                    if not teid_present_nul:   # Cause 64 : TEID d'en-tete PRESENT ET NUL (strict)
                        err["teid_mismatch_delete"] += 1; continue
                    cible_etat = CONTEXTE_DEJA_ABSENT; compteur = "suppr_deja_absent"
                elif classe == "suppression_refusee":
                    if not teid_ok:                         # pas de tolerance du nul ici
                        err["teid_mismatch_delete"] += 1; continue
                    cible_etat = SUPPRESSION_REFUSEE; compteur = "suppr_refusee"
                else:                                       # indeterminee / reponse_sans_cause
                    if not teid_ok:
                        err["teid_mismatch_delete"] += 1; continue
                    cible_etat = SUPPRESSION_INDETERMINEE; compteur = "suppr_indeterminee"
                    if classe == "reponse_sans_cause":
                        c["suppr_sans_cause"] += 1
                if transitionner(t, cible_etat, "del_%s" % classe, c):
                    seqmap.pop(s); c[compteur] += 1
                    clore(t["seq"], cible_etat, cause, now); clore(s, cible_etat, cause, now)
        if not (bool(seqmap) or any(par_etat(e) for e in ETATS_OUVERTS)) or now >= limite:
            break
        time.sleep(0.2)
    for s, t in list(seqmap.items()):
        if transitionner(t, SUPPRESSION_SANS_REPONSE, "del_sans_reponse", c):
            c["suppr_sans_reponse"] += 1; clore(t["seq"], SUPPRESSION_SANS_REPONSE, None, time.time()); clore(s, SUPPRESSION_SANS_REPONSE, None, time.time())
    stop_event.set(); time.sleep(0.6); sock.close()

    # ---- BILAN ----
    conf = occupation_confirmee(registre); pot = occupation_potentielle(registre)
    incertaines = len(par_etat(INCERTAIN)) + len(par_etat(REPONSE_INCOHERENTE))
    acceptees_suivies = len(par_etat(ACTIF_CONFIRME)) + len(par_etat(ACCEPTE_SANS_TEID))
    residuels = pot + sum(len(par_etat(e)) for e in ETATS_SUPPR_NON_CONFIRMEE)
    debit_moyen = c["csr_envoyes"] / max(1e-6, time.time() - t_depart)
    if t_premier_csr[0] is not None:
        fin_c = t_fin_creation[0] if t_fin_creation[0] is not None else time.time()
        csr_c = csr_fin_creation[0] if csr_fin_creation[0] is not None else c["csr_envoyes"]
        debit_creation = csr_c / max(1e-6, fin_c - t_premier_csr[0])
    else:
        debit_creation = 0.0
    nettoyage_complet = "OUI" if residuels == 0 else "NON"
    print(f"[source {GEN_IP}] ---- BILAN ----")
    print(f"  Creations envoyees              : {c['csr_envoyes']}")
    print(f"  Creations acceptees et suivies  : {acceptees_suivies} (confirmees={conf}, sans_teid={len(par_etat(ACCEPTE_SANS_TEID))})")
    print(f"  Creations rejetees explicitement: {c['crees_rejetes']}")
    print(f"  Creations incertaines           : {incertaines} (incertain={len(par_etat(INCERTAIN))}, incoherentes={len(par_etat(REPONSE_INCOHERENTE))})")
    print(f"  Suppressions confirmees         : {c['suppr_ok']}")
    print(f"  Contextes deja absents          : {c['suppr_deja_absent']}")
    print(f"  Suppressions refusees           : {c['suppr_refusee']}")
    print(f"  Suppressions sans reponse       : {c['suppr_sans_reponse']} (indeterminees={c['suppr_indeterminee']}, sans_cause={c['suppr_sans_cause']})")
    print(f"  Contextes residuels             : {residuels}")
    print(f"  Occupation confirmee / potentielle : {conf} / {pot}")
    print(f"  Debit creation / moyen (CSR/s)  : {debit_creation:.2f} / {debit_moyen:.2f}")
    print(f"  Compteurs : tardifs={c['recuperes_tardifs']} teid_incoherent={c['teid_incoherent']} "
          f"fteid_invalide={c['fteid_invalide']} teid_mismatch_delete={err['teid_mismatch_delete']} "
          f"transition_illegale={c['transition_illegale']} reponse_apres_cloture={c['reponse_apres_cloture']} "
          f"reponse_contradictoire={c['reponse_contradictoire']} espace_ids_epuise={err['espace_identifiants_epuise']} "
          f"parsing_err={err['parsing']} ie_tronquee={err['ie_tronquee']} ie_residuelle={err['ie_residuelle']} "
          f"hors_pair={err['hors_pair']} rep_abandonnees={err['reponses_abandonnees']} rep_evincees={err['reponses_evincees']} "
          f"csr_reponse_dupliquee={err['csr_reponse_dupliquee']} delete_reponse_dupliquee={err['delete_reponse_dupliquee']} "
          f"delete_echec_envoi={c['delete_echec_envoi']} csr_reponse_pendant_suppression={c['csr_reponse_pendant_suppression']} "
          f"csr_acceptation_dupliquee_pendant_suppression={c['csr_acceptation_dupliquee_pendant_suppression']} "
          f"csr_reponse_incoherente_pendant_suppression={c['csr_reponse_incoherente_pendant_suppression']} "
          f"csr_reponse_non_acceptation_pendant_suppression={c['csr_reponse_non_acceptation_pendant_suppression']}")
    print(f"  Nettoyage complet : {nettoyage_complet}", flush=True)
    if residuels:
        print(f"[source {GEN_IP}] /!\\ {residuels} contexte(s) possiblement present(s) NON resolu(s) "
              f"-> a verifier cote SGW-C avant toute repetition.", flush=True)


if __name__ == "__main__":
    main()
