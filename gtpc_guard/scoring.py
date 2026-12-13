"""
GTPC Secure — Moteur de scoring de menace.
Calcule un score de menace (0-100) par source, en combinant plusieurs
signaux pondérés. La convergence de plusieurs signaux faibles produit
un score élevé : c'est le principe d'un vrai moteur de corrélation.

Chaque signal est transparent et explicable (pas de boîte noire) :
le score peut toujours être décomposé en ses contributions.

Signal « occupation du cœur » : une source qui dépasse son seuil pendant que
la table de contextes du SGW-C se remplit est un attaquant, même si ses IMSI
sont aléatoires. Ce signal ferme la faille de l'attaque à IMSI randomisés, qui
remplissait le cœur sans jamais franchir le seuil de blocage. La somme des
poids dépasse volontairement 100 ; le score reste plafonné à 100.

RÉVISION (audit) :
  - « entropie_imsi » renommé « sequentialite_imsi » : la mesure décrit une
    proximité numérique entre IMSI successifs, PAS une entropie, et n'est jamais
    une preuve de légitimité ou d'attaque — c'est un signal SECONDAIRE.
  - « sessions_incompletes » RETIRÉ du scoring : l'ancien calcul était faux (le
    compteur de suppressions n'était jamais incrémenté, le signal valait donc
    toujours 1.0). Le bon indicateur — taux de CSR sans Create Session Response
    corrélée après expiration d'un délai — ne sera réintroduit qu'APRÈS validation
    de la corrélation des transactions sur l'environnement réel (voir Étape 2).
"""
from collections import defaultdict, deque
import config


# Poids de chaque signal. La somme dépasse 100 : plusieurs chemins peuvent
# mener au blocage, et le score final est plafonné à 100.
# (sessions_incompletes retiré : 35+25+30+10+10 = 110, plafonné à 100.)
POIDS = {
    "debit": 35,
    "occupation_coeur": 25,
    "sequentialite_imsi": 30,
    "usurpation_coeur": 10,
    "nouveaute": 10,
}

# Seuils de niveaux de menace
SEUIL_SUSPECT = 30
SEUIL_ELEVE = 60
SEUIL_CRITIQUE = 85


class MoteurScoring:
    def __init__(self):
        self.equipements_coeur = set(config.EQUIPEMENTS_COEUR)
        self.imsi_vus = defaultdict(lambda: deque(maxlen=50))
        self.creates = defaultdict(int)
        self.sources_connues = set()      # sources déjà observées (mémoire)
        self.deja_scorees = set()         # sources déjà passées au scoring

    # ---------- signaux individuels ----------
    def _signal_debit(self, debit, seuil):
        """0 sous le seuil, monte vers 1 à mesure que le débit dépasse le seuil (saturation à 3x)."""
        if debit <= seuil:
            return 0.0
        return min(1.0, (debit - seuil) / (2 * seuil))

    def _signal_occupation(self, occupation_pct):
        """
        Pression sur le cœur. 0 sous le seuil d'alerte, 1 à la saturation.
        Une source suspecte pendant que le cœur se remplit est fortement suspecte,
        indépendamment de la signature de ses IMSI.
        """
        a, c = config.OCC_SEUIL_ATTENTION, config.OCC_SEUIL_CRITIQUE
        if occupation_pct <= a:
            return 0.0
        if occupation_pct >= c:
            return 1.0
        return (occupation_pct - a) / (c - a)

    def _signal_sequentialite_imsi(self, source):
        """
        Proximité numérique entre IMSI successifs (signal SECONDAIRE, jamais une preuve).
        Formule : sur les 50 derniers IMSI de la source, convertis en entiers, on
        calcule les écarts entre IMSI consécutifs ; le signal est la FRACTION des
        écarts inférieurs ou égaux à 2.
          - 1.0 : IMSI qui se suivent (génération automatique naïve) ;
          - 0.0 : IMSI dispersés.
        Limite connue : un attaquant qui randomise ses IMSI éteint ce signal. C'est
        pourquoi il reste secondaire ; la détection ne repose jamais sur lui seul.
        """
        imsis = list(self.imsi_vus[source])
        if len(imsis) < 5:
            return 0.0
        valeurs = []
        for i in imsis:
            try:
                valeurs.append(int(i))
            except (ValueError, TypeError):
                continue
        if len(valeurs) < 5:
            return 0.0
        ecarts = [abs(valeurs[i + 1] - valeurs[i]) for i in range(len(valeurs) - 1)]
        petits_ecarts = sum(1 for e in ecarts if e <= 2)
        return petits_ecarts / len(ecarts)

    def _signal_usurpation(self, source, type_message):
        """Une source dont l'IP est une adresse déclarée du cœur et qui dépasse les
        seuils : anomalie sur adresse cœur (usurpation À CONFIRMER, jamais établie
        par la seule adresse IP)."""
        return 1.0 if source in self.equipements_coeur else 0.0

    def _signal_nouveaute(self, source):
        """Une source encore jamais passée au scoring qui frappe = signal modéré."""
        return 0.0 if source in self.deja_scorees else 1.0

    # ---------- mise à jour mémoire ----------
    def enregistrer_message(self, source, type_message, imsi=None):
        self.sources_connues.add(source)
        if type_message == "CSR":
            self.creates[source] += 1
            if imsi:
                self.imsi_vus[source].append(imsi)

    def oublier(self, source):
        """
        Libère la mémoire d'une source devenue inactive (auto-protection) :
        la mémoire du moteur reste ainsi bornée par le nombre de sources ACTIVES,
        et ne gonfle pas indéfiniment sous une attaque à beaucoup d'adresses.
        """
        self.imsi_vus.pop(source, None)
        self.creates.pop(source, None)
        self.sources_connues.discard(source)
        self.deja_scorees.discard(source)

    # ---------- calcul du score ----------
    def calculer(self, source, type_message, debit, seuil, depasse, occupation_pct=0):
        """
        Retourne {score, niveau, contributions{...}}.
        Les contributions expliquent le score (transparence).
        occupation_pct : % d'occupation du cœur (0 si non disponible).
        """
        signaux = {
            "debit": self._signal_debit(debit, seuil),
            "occupation_coeur": self._signal_occupation(occupation_pct) if depasse else 0.0,
            "sequentialite_imsi": self._signal_sequentialite_imsi(source) if depasse else 0.0,
            "usurpation_coeur": self._signal_usurpation(source, type_message) if depasse else 0.0,
            "nouveaute": self._signal_nouveaute(source) if depasse else 0.0,
        }
        contributions = {k: round(signaux[k] * POIDS[k], 1) for k in signaux}
        score = min(100.0, round(sum(contributions.values()), 1))

        # mémorise que la source a été scorée (pour le signal de nouveauté)
        self.deja_scorees.add(source)

        if score >= SEUIL_CRITIQUE:
            niveau = "CRITIQUE"
        elif score >= SEUIL_ELEVE:
            niveau = "ELEVE"
        elif score >= SEUIL_SUSPECT:
            niveau = "SUSPECT"
        else:
            niveau = "NORMAL"

        return {"score": score, "niveau": niveau, "contributions": contributions}
