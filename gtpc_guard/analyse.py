"""
GTPC Secure — Module d'extraction et d'analyse (modules b et c).
Calcule le débit de messages par source sur une fenêtre glissante,
par type de message surveillé (CSR, Echo).

Correction (figement du débit) : purger() nettoie toutes les fenêtres chaque
seconde, pour qu'une source silencieuse revienne à 0.

RÉVISION (audit) — séparation des débits et comptage des sources inconnues :
  - debit_global_csr()  : débit CSR TOTAL vers la cible (charge globale du SGW-C).
  - debit_csr_inconnu() : débit CSR provenant des seules sources NON répertoriées
    dans EQUIPEMENTS_COEUR. SEUL ce débit sert à la décision de détection distribuée,
    pour que le trafic légitime d'un MME autorisé ne fasse pas franchir le seuil.
  - nb_sources_inconnues_actives() : nombre d'adresses inconnues DISTINCTES ayant
    émis un CSR vers la cible pendant la fenêtre. Ce comptage est alimenté AVANT le
    plafond de suivi détaillé du moteur : le plafond limite la mémoire par source,
    il ne fausse jamais le compteur agrégé (exigence de l'audit).
Les deux agrégats sont bornés par le DÉBIT (nb de messages dans la fenêtre) et, pour
le comptage des sources, par MAX_SOURCES_INCONNUES — jamais par le nombre total
d'adresses, ce qui protège le détecteur d'une attaque à des milliers de sources.
"""
from collections import defaultdict, deque
import config

# Borne mémoire du comptage des sources inconnues distinctes dans la fenêtre.
# Très au-delà de tout banc d'essai ; si elle était atteinte, le compteur serait
# marqué saturé (sous-estimation signalée plutôt que fausse précision).
MAX_SOURCES_INCONNUES = 50000


def evaluer_distribue(nb_sources_inconnues, debit_csr_inconnu,
                      seuil_sources, seuil_debit):
    """
    Règle de détection distribuée (critères PRINCIPAUX, volumétriques) :
    au moins `seuil_sources` sources inconnues actives ET un débit CSR inconnu
    cumulé d'au moins `seuil_debit`. Fonction pure, testable isolément.
    """
    return (nb_sources_inconnues >= seuil_sources
            and debit_csr_inconnu >= seuil_debit)


class ModuleAnalyse:
    def __init__(self, fenetre_sec=config.FENETRE_SECONDES):
        self.fenetre_sec = fenetre_sec
        # historique[catégorie][source] = file des horodatages récents (suivi détaillé)
        self.historique = {"CSR": defaultdict(deque), "ECHO": defaultdict(deque)}
        # Compteur GLOBAL de CSR (toutes sources vers la cible) : charge globale.
        self.global_csr = deque()
        # Compteur agrégé des CSR venant de sources INCONNUES (hors cœur).
        self.csr_inconnu = deque()
        # Dernier horodatage de CSR par source inconnue (comptage distinct dans la fenêtre).
        self._sources_inconnues = {}
        self._inconnu_sature = False

    def _type_surveille(self, type_message):
        """Convertit le code de message GTP-C en catégorie surveillée, ou None."""
        if type_message == config.MSG_CREATE_SESSION:
            return "CSR"
        if type_message == config.MSG_ECHO_REQUEST:
            return "ECHO"
        return None

    def traiter(self, source, type_message, horodatage):
        """
        Met à jour l'historique détaillé et retourne {source, type, debit},
        ou None si le message n'est pas surveillé. Appelé par le moteur
        uniquement pour les sources dans la limite de suivi détaillé.
        """
        categorie = self._type_surveille(type_message)
        if categorie is None:
            return None
        file_h = self.historique[categorie][source]
        file_h.append(horodatage)
        self._nettoyer(file_h, horodatage)
        return {"source": source, "type": categorie, "debit": len(file_h) / self.fenetre_sec}

    def compter_global(self, type_message, horodatage, source=None, est_coeur=False):
        """
        Compte un CSR dans les agrégats, quelle que soit sa source (borné par le débit).
        À appeler pour TOUT CSR vers la cible, AVANT le plafond de suivi détaillé,
        afin que les agrégats restent exacts au-delà de ce plafond.
          - global_csr : toujours (charge totale).
          - csr_inconnu + _sources_inconnues : seulement si la source n'est pas du cœur.
        """
        if type_message != config.MSG_CREATE_SESSION:
            return
        self.global_csr.append(horodatage)
        self._nettoyer(self.global_csr, horodatage)
        if source is not None and not est_coeur:
            self.csr_inconnu.append(horodatage)
            self._nettoyer(self.csr_inconnu, horodatage)
            if source in self._sources_inconnues or len(self._sources_inconnues) < MAX_SOURCES_INCONNUES:
                self._sources_inconnues[source] = horodatage
            else:
                self._inconnu_sature = True

    def debit_global_csr(self):
        """Débit CSR agrégé TOTAL vers la cible (charge globale, toutes sources)."""
        return len(self.global_csr) / self.fenetre_sec

    # Alias lisible utilisé par le moteur/dashboard.
    def debit_csr_total(self):
        return self.debit_global_csr()

    def debit_csr_inconnu(self):
        """Débit CSR agrégé des seules sources inconnues (sert à la décision distribuée)."""
        return len(self.csr_inconnu) / self.fenetre_sec

    def nb_sources_inconnues_actives(self):
        """Nombre d'adresses inconnues distinctes ayant émis un CSR dans la fenêtre."""
        return len(self._sources_inconnues)

    def comptage_inconnu_sature(self):
        """True si le comptage des sources inconnues a atteint sa borne mémoire."""
        return self._inconnu_sature

    def _nettoyer(self, file_h, maintenant):
        limite = maintenant - self.fenetre_sec
        while file_h and file_h[0] < limite:
            file_h.popleft()

    def purger(self, maintenant):
        """Nettoie toutes les fenêtres et oublie les sources devenues silencieuses."""
        self._nettoyer(self.global_csr, maintenant)
        self._nettoyer(self.csr_inconnu, maintenant)
        limite = maintenant - self.fenetre_sec
        for src in [s for s, ts in self._sources_inconnues.items() if ts < limite]:
            del self._sources_inconnues[src]
        if len(self._sources_inconnues) < MAX_SOURCES_INCONNUES:
            self._inconnu_sature = False
        for categorie in self.historique.values():
            for source in list(categorie):
                self._nettoyer(categorie[source], maintenant)
                if not categorie[source]:
                    del categorie[source]

    def sources_actives(self):
        """Ensemble des sources ayant du trafic récent (toutes catégories, suivi détaillé)."""
        return set(self.historique["CSR"]) | set(self.historique["ECHO"])

    def debit(self, categorie, source):
        """Débit actuel d'une source pour une catégorie."""
        return len(self.historique[categorie].get(source, ())) / self.fenetre_sec

    def debit_total(self, categorie):
        """Débit global cumulé de toutes les sources suivies, pour une catégorie."""
        return sum(len(f) for f in self.historique[categorie].values()) / self.fenetre_sec
