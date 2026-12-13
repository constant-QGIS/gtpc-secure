"""
GTPC Secure — Orchestrateur du système.
Chaîne : capture -> analyse (débit) + scoring (menace) -> décision graduée
-> protection adaptée -> journalisation. Publie l'état pour le dashboard.

La réponse est pilotée par le NIVEAU DE MENACE (score 0-100) :
  SUSPECT  -> surveillance renforcée (alerte)
  ELEVE    -> limitation de débit
  CRITIQUE -> limitation (équipement cœur) ou blocage sec (autre source)

RÉVISIONS (audit) :
  - Détection ORIENTÉE : on ne compte et on ne score que le trafic DESTINÉ à la
    zone protégée (config.CIBLES_PROTEGEES). Le trafic émis par le cœur lui-même
    ne gonfle plus les compteurs.
  - Détection DISTRIBUÉE fondée sur les SOURCES INCONNUES uniquement : nombre de
    sources inconnues actives + débit CSR inconnu cumulé. Le trafic légitime d'un
    MME autorisé ne peut plus faire franchir le seuil (il reste mesuré dans la
    charge totale, publiée à part).
  - Comptage agrégé indépendant du plafond de suivi détaillé par source.
  - Corrélation des transactions (Étape 2b) en JOURNAL TECHNIQUE seul : elle
    n'influence ni le score ni la protection.
"""
import json
import os
import time
import threading

import config
import database
import occupation
import coeur_nf
import correlation
from capture import ModuleCapture
from analyse import ModuleAnalyse, evaluer_distribue
from detection import ModuleDetection
from scoring import MoteurScoring
from protection import ModuleProtection, DEBIT_GLOBAL_TOLERE

ETAT_FICHIER = "etat_systeme.json"
CONTROL_FICHIER = "controle.json"

# Type de message GTPv2-C « Create Session Response » (pour la corrélation).
CSR_RESPONSE = "33"

# Anti-saturation des journaux : au lieu d'un événement par paquet, on n'écrit
# qu'au changement de niveau d'une source, ou au plus une fois toutes les
# INTERVALLE_JOURNAL secondes tant qu'elle reste au même niveau.
INTERVALLE_JOURNAL = 10

# Détection d'attaque DISTRIBUÉE : un attaquant répartit son flot sur plusieurs
# adresses INCONNUES, chacune sous le seuil par source, pour passer inaperçu. On
# surveille donc le nombre de sources INCONNUES actives et leur débit CSR cumulé
# (jamais la charge totale, qui inclurait le trafic légitime des MME autorisés).
SEUIL_SOURCES_DISTRIBUE = 3        # sources inconnues actives simultanément
SEUIL_DEBIT_GLOBAL_PAR_SEC = 40    # débit CSR INCONNU cumulé, par seconde

# Persistance de la détection distribuée. Évaluation à 1 Hz (boucle_fond, sleep 1 s)
# sur la fenêtre glissante de FENETRE_SECONDES (2 s). On exige PERSISTANCE_DISTRIBUE
# évaluations POSITIVES CONSÉCUTIVES avant de confirmer ; une seule évaluation
# négative remet le compteur à zéro. Avec 3 évaluations à 1 Hz, la condition doit
# donc tenir ~3 secondes consécutives.
PERSISTANCE_DISTRIBUE = 3

# Auto-protection du détecteur : on ne suit en DÉTAIL qu'un nombre borné de sources.
# Au-delà, les sources supplémentaires restent comptées dans les AGRÉGATS (bornés
# par le débit et par analyse.MAX_SOURCES_INCONNUES) mais ne consomment plus de
# mémoire par source. Ce plafond ne fausse jamais le comptage agrégé distribué.
MAX_SOURCES_SUIVIES = 2000

# Auto-réparation de la capture : si tshark s'arrête, on le relance après ce délai.
DELAI_RELANCE_CAPTURE = 3

_lock = threading.Lock()


def ecrire_json_protege(chemin, donnees):
    """Écriture atomique (pas de fichier à moitié écrit) et réservée au propriétaire."""
    temporaire = chemin + ".tmp"
    with open(temporaire, "w") as f:
        json.dump(donnees, f)
    os.chmod(temporaire, 0o600)
    os.replace(temporaire, chemin)


class Moteur:
    def __init__(self):
        self.capture = ModuleCapture()
        self.analyse = ModuleAnalyse()
        self.detection = ModuleDetection()
        self.scoring = MoteurScoring()
        self.protection = ModuleProtection()
        self.correlateur = correlation.Correlateur()   # journal technique seul (Étape 2b)
        self._equipements_coeur = set(config.EQUIPEMENTS_COEUR)
        self._cibles = set(config.CIBLES_PROTEGEES)
        self.etats_sources = {}   # état courant par source, pour le dashboard
        self._occupation = {"disponible": False, "actifs": 0,
                            "capacite": config.CAPACITE_CONTEXTES, "pct": 0, "niveau": "inconnu"}
        self._suivi_journal = {}  # source -> {niveau, ts} : anti-saturation des journaux
        self._distribue = {"actif": False, "sources": 0, "debit_inconnu": 0, "debit_total": 0,
                           "seuil_debit": SEUIL_DEBIT_GLOBAL_PAR_SEC,
                           "seuil_sources": SEUIL_SOURCES_DISTRIBUE, "sature": False}
        self._compteur_distribue = 0
        self._distribue_confirme = False
        self.sources_suivies = set()   # sources suivies en détail (bornées)
        self.sources_ignorees = 0      # sources non suivies faute de place (auto-protection)
        self._detecteur = {"sources_suivies": 0, "plafond": MAX_SOURCES_SUIVIES,
                           "sature": False, "ignorees": 0}

    def traiter_paquet(self, source, dest, type_message, imsi, horodatage,
                       sport=None, dport=None, seq=None, cause=None):
        """Chaîne de traitement d'un paquet capturé.
        Détection orientée : seuls les paquets DESTINÉS à la zone protégée
        (config.CIBLES_PROTEGEES) alimentent les compteurs et le scoring.
        La corrélation des transactions est tenue à part, en JOURNAL TECHNIQUE
        seulement : elle n'influence ni le score ni la protection (Étape 2b)."""
        with _lock:
            est_cible = dest in self._cibles

            # Corrélation CSR <-> Create Session Response (journal technique seul).
            # Les réponses partent du SGW-C (dest != cible) : on les traite ICI,
            # AVANT le filtrage orienté, pour ne pas les perdre.
            if type_message == config.MSG_CREATE_SESSION and est_cible:
                self.correlateur.note_csr(source, dest, sport, dport, seq, horodatage)
            elif type_message == CSR_RESPONSE and source in self._cibles:
                self.correlateur.note_reponse(source, dest, sport, dport, seq, cause, horodatage)

            # Détection orientée : on ignore pour le comptage/scoring tout ce qui
            # n'est pas destiné à la zone protégée (trafic sortant du cœur, réponses).
            if not est_cible:
                return

            est_coeur = source in self._equipements_coeur

            # Comptage AGRÉGÉ d'abord (avant le plafond de suivi) : charge totale
            # (global_csr) + débit/sources INCONNUES (décision distribuée).
            self.analyse.compter_global(type_message, horodatage, source, est_coeur)

            # Auto-protection : au-delà du plafond, plus d'état DÉTAILLÉ par source.
            # La source reste comptée dans les agrégats ci-dessus.
            if source not in self.sources_suivies:
                if len(self.sources_suivies) >= MAX_SOURCES_SUIVIES:
                    self.sources_ignorees += 1
                    return
                self.sources_suivies.add(source)

            indicateur = self.analyse.traiter(source, type_message, horodatage)
            if indicateur is None:
                return
            type_cat, debit = indicateur["type"], indicateur["debit"]

            self.scoring.enregistrer_message(source, type_cat, imsi)
            decision = self.detection.evaluer(indicateur)
            depasse = decision["etat"].value != "NORMAL"
            seuil = decision["seuil"]

            occ_pct = self._occupation["pct"] if self._occupation.get("disponible") else 0
            s = self.scoring.calculer(source, type_cat, debit, seuil, depasse, occ_pct)
            score, niveau = s["score"], s["niveau"]

            self.etats_sources[f"{source} ({type_cat})"] = {
                "source": source, "type": type_cat, "debit": round(debit, 1),
                "seuil": seuil, "score": score, "niveau": niveau,
                "coeur": est_coeur,
                "contributions": s["contributions"],
            }

            detail = f"score {score}/100 — {debit:.1f} {type_cat}/s (seuil {seuil})"
            self._journaliser(source, niveau, type_cat, detail)
            if niveau in ("ELEVE", "CRITIQUE"):
                self.protection.reagir(source, detail)

    def _journaliser(self, source, niveau, type_cat, detail):
        """
        Écrit un événement uniquement quand quelque chose change vraiment :
        au changement de niveau d'une source, ou au plus une fois toutes les
        INTERVALLE_JOURNAL secondes tant qu'elle reste au même niveau.
        """
        if niveau == "NORMAL":
            self._suivi_journal.pop(source, None)
            return
        maintenant = time.time()
        suivi = self._suivi_journal.get(source)
        transition = suivi is None or suivi["niveau"] != niveau
        periodique = suivi is not None and (maintenant - suivi["ts"]) >= INTERVALLE_JOURNAL
        if transition or periodique:
            type_ev = f"SUSPECT_{type_cat}" if niveau == "SUSPECT" else f"MENACE_{niveau}"
            database.enregistrer_evenement(type_ev, source, detail)
            self._suivi_journal[source] = {"niveau": niveau, "ts": maintenant}

    def _lire_commandes(self):
        try:
            with open(CONTROL_FICHIER) as f:
                cmds = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return
        modifie = False
        for ip in cmds.get("debloquer", []):
            self.protection.lever(ip, manuel=True)
            modifie = True
        if "mode_automatique" in cmds and cmds["mode_automatique"] != self.protection.mode_automatique:
            self.protection.mode_automatique = cmds["mode_automatique"]
            modifie = True
        if "limitation_globale" in cmds and cmds["limitation_globale"] != self.protection.limitation_globale_active:
            if cmds["limitation_globale"]:
                self.protection.activer_limitation_globale()
                database.enregistrer_evenement("LIMITATION", "-",
                    f"Limitation globale du cœur activée (plafond {DEBIT_GLOBAL_TOLERE} CSR/s)")
            else:
                self.protection.desactiver_limitation_globale()
                database.enregistrer_evenement("DEBLOCAGE", "-", "Limitation globale du cœur levée")
            modifie = True
        if modifie:
            ecrire_json_protege(CONTROL_FICHIER, {
                "debloquer": [],
                "mode_automatique": self.protection.mode_automatique,
                "limitation_globale": self.protection.limitation_globale_active,
            })

    def _actualiser_debits(self):
        """
        Chaque seconde, on nettoie les fenêtres de TOUTES les sources, puis on
        recalcule leur débit. Une source qui se tait voit son débit redescendre
        à 0, puis disparaît du tableau.
        """
        self.analyse.purger(time.time())
        for cle, e in list(self.etats_sources.items()):
            e["debit"] = round(self.analyse.debit(e["type"], e["source"]), 1)
            if e["debit"] == 0 and e["source"] not in self.protection.sources_bloquees:
                del self.etats_sources[cle]

        # Auto-protection : on resynchronise le suivi détaillé sur les sources
        # réellement actives, et on libère la mémoire des sources disparues.
        actives = self.analyse.sources_actives() | set(self.protection.sources_bloquees)
        for s in self.sources_suivies - actives:
            self.scoring.oublier(s)
        self.sources_suivies = actives
        self._detecteur = {"sources_suivies": len(actives), "plafond": MAX_SOURCES_SUIVIES,
                           "sature": len(actives) >= MAX_SOURCES_SUIVIES,
                           "ignorees": self.sources_ignorees}

    def _score_global(self):
        """Score de menace global du réseau = max des scores des sources actives."""
        return max((e["score"] for e in self.etats_sources.values()), default=0.0)

    def _maj_distribue(self):
        """
        Détecte une attaque distribuée à partir des SEULES sources inconnues :
        nombre de sources inconnues actives ET débit CSR inconnu cumulé (critères
        principaux volumétriques). La charge totale (debit_total) n'intervient PAS
        dans la décision ; elle n'est publiée que pour mesurer l'occupation du cœur.
        Confirmée après PERSISTANCE_DISTRIBUE évaluations positives consécutives
        (cf. en-tête du module). La détection distribuée lève une ALERTE et ne
        déclenche AUCUN blocage automatique.
        """
        nb = self.analyse.nb_sources_inconnues_actives()
        debit_inconnu = round(self.analyse.debit_csr_inconnu(), 1)
        debit_total = round(self.analyse.debit_csr_total(), 1)
        condition = evaluer_distribue(nb, debit_inconnu,
                                      SEUIL_SOURCES_DISTRIBUE, SEUIL_DEBIT_GLOBAL_PAR_SEC)
        self._compteur_distribue = self._compteur_distribue + 1 if condition else 0
        confirme = self._compteur_distribue >= PERSISTANCE_DISTRIBUE

        if confirme and not self._distribue_confirme:
            database.enregistrer_evenement(
                "DISTRIBUE", "-",
                f"Attaque distribuée probable : {nb} sources inconnues, "
                f"{debit_inconnu} CSR/s inconnus cumulés (charge totale {debit_total} CSR/s)")
        elif not confirme and self._distribue_confirme:
            database.enregistrer_evenement("SYSTEME", "-", "Fin de l'épisode d'attaque distribuée")
        self._distribue_confirme = confirme

        self._distribue = {"actif": confirme, "sources": nb,
                           "debit_inconnu": debit_inconnu, "debit_total": debit_total,
                           "seuil_debit": SEUIL_DEBIT_GLOBAL_PAR_SEC,
                           "seuil_sources": SEUIL_SOURCES_DISTRIBUE,
                           "sature": self.analyse.comptage_inconnu_sature()}

    def _publier_etat(self):
        blocages = {s: {"restant": self.protection.temps_restant(s),
                        "mode": self.protection.mode_source(s)}
                    for s in list(self.protection.sources_bloquees)}
        ecrire_json_protege(ETAT_FICHIER, {
            "capture_actif": self.capture.actif,
            "debit_csr": round(self.analyse.debit_csr_total(), 1),           # charge totale (compat.)
            "debit_csr_total": round(self.analyse.debit_csr_total(), 1),     # charge globale du SGW-C
            "debit_csr_inconnu": round(self.analyse.debit_csr_inconnu(), 1), # décision distribuée
            "debit_echo": round(self.analyse.debit_total("ECHO"), 1),
            "score_global": round(self._score_global(), 1),
            "sources_etats": dict(self.etats_sources),
            "sources_bloquees": blocages,
            "mode_automatique": self.protection.mode_automatique,
            "limitation_globale_active": self.protection.limitation_globale_active,
            "occupation": self._occupation,
            "occupation_nf": coeur_nf.snapshot(),
            "distribue": self._distribue,
            "detecteur": self._detecteur,
            "correlation": self.correlateur.indicateurs(),   # journal technique (n'influence pas le score)
            "maj": time.strftime("%H:%M:%S"),
        })

    def boucle_fond(self):
        tick = 0
        while True:
            if tick % 3 == 0:
                self._occupation = occupation.etat_occupation()
            tick += 1
            with _lock:
                self.protection.lever_blocages_expires()
                self._lire_commandes()
                self._actualiser_debits()
                self._maj_distribue()
                self.correlateur.expirer(time.time())   # journal technique (sans effet sur le score)
                self._publier_etat()
            time.sleep(1)

    def demarrer(self):
        database.initialiser()
        coeur_nf.demarrer()
        ecrire_json_protege(CONTROL_FICHIER, {"debloquer": [], "mode_automatique": True,
                                              "limitation_globale": False})
        database.enregistrer_evenement("SYSTEME", "-", "Démarrage du système GTPC Secure")
        threading.Thread(target=self.boucle_fond, daemon=True).start()
        print("GTPC Secure — moteur démarré. Surveillance en cours. Ctrl+C pour arrêter.")
        self._superviser_capture()

    def _superviser_capture(self):
        """
        Auto-réparation : la capture est bloquante et s'arrête si tshark est tué
        ou plante. On la relance alors automatiquement, en le signalant.
        """
        premiere = True
        while True:
            try:
                if not premiere:
                    database.enregistrer_evenement(
                        "SYSTEME", "-",
                        f"Capture interrompue — relance automatique dans {DELAI_RELANCE_CAPTURE}s")
                    print(f"Capture interrompue. Relance dans {DELAI_RELANCE_CAPTURE}s...", flush=True)
                    time.sleep(DELAI_RELANCE_CAPTURE)
                    self.capture = ModuleCapture()
                    database.enregistrer_evenement("SYSTEME", "-", "Capture relancée automatiquement")
                premiere = False
                self.capture.demarrer(self.traiter_paquet)
            except KeyboardInterrupt:
                self.capture.arreter()
                database.enregistrer_evenement("SYSTEME", "-", "Arrêt du système GTPC Secure")
                print("\nArrêt du moteur.", flush=True)
                break


if __name__ == "__main__":
    Moteur().demarrer()
