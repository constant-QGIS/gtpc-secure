"""
GTPC Secure — Module de protection et de mitigation (module e).

Réponse ADAPTÉE selon la nature de la source :
  - Adresse déclarée du cœur (EQUIPEMENTS_COEUR) : AUCUNE action automatique.
    Une adresse IP ne prouve pas l'identité de l'émetteur (GTP-C n'authentifie pas).
    On émet une ALERTE spécifique « anomalie de trafic sur adresse IP déclarée du
    cœur » ; toute mesure (limitation) sur une telle adresse est une décision
    MANUELLE d'administrateur. On évite ainsi de couper ou brider soi-même une
    liaison vitale du réseau sur la foi d'une adresse usurpable.
  - Autre source (attaquant pur) : BLOCAGE SEC temporaire (plus efficace).

Inclut un circuit breaker (exigence EF10 : gestion de la surcharge).

Réponse à une attaque DISTRIBUÉE : LIMITATION GLOBALE du débit de création de
session à l'entrée du cœur (plafond vers le SGW-C). Cette mesure peut affecter du
trafic légitime : elle n'est donc JAMAIS automatique. Seul un administrateur la
déclenche, après avoir jugé qu'il s'agit bien d'une attaque et non d'un pic légitime.

RÉVISION (audit) : la branche « équipement cœur » n'applique plus aucune limitation
automatique ; elle se limite à une alerte. Aucune autre branche n'agit
automatiquement sur une adresse de EQUIPEMENTS_COEUR (vérifié : _appliquer_limitation
n'est plus appelée pour ces adresses, et la limitation globale vise la DESTINATION
SGW-C, jamais une source, et reste manuelle).
"""
import subprocess
import time
from collections import deque
import config
import database

# Débit total toléré vers le cœur sous limitation globale (CSR/s).
DEBIT_GLOBAL_TOLERE = getattr(config, "DEBIT_GLOBAL_TOLERE", 30)

# Intervalle minimal entre deux alertes « anomalie adresse cœur » pour une même
# adresse, pour ne pas saturer le journal (une alerte par épisode, rafraîchie).
INTERVALLE_ALERTE_COEUR = 10


class ModuleProtection:
    def __init__(self):
        self.duree_blocage = config.DUREE_BLOCAGE_SECONDES
        self.max_blocages_min = config.MAX_BLOCAGES_PAR_MINUTE
        self.equipements_coeur = set(config.EQUIPEMENTS_COEUR)
        self.debit_tolere = config.DEBIT_TOLERE_PAR_SEC
        # source -> {"expire": ts, "mode": "blocage"|"limitation"}
        self.sources_bloquees = {}
        self.blocages_recents = deque()
        self.mode_automatique = True
        self.limitation_globale_active = False
        # anti-saturation des alertes d'anomalie sur adresse cœur : source -> ts
        self._coeur_dernier_signal = {}

    # ---------- règles iptables par source ----------
    def _appliquer_blocage(self, action, source):
        """Blocage total (DROP) sur OUTPUT et FORWARD."""
        for chaine in ("OUTPUT", "FORWARD"):
            subprocess.run(["sudo", "iptables", action, chaine, "-s", source, "-j", "DROP"],
                           stderr=subprocess.DEVNULL)

    def _appliquer_limitation(self, action, source):
        """
        Limitation de débit par source. N'est utilisée que pour une levée manuelle
        éventuelle d'une limitation décidée par un administrateur — JAMAIS appelée
        automatiquement sur une adresse du cœur (cf. reagir).
        """
        for chaine in ("OUTPUT", "FORWARD"):
            subprocess.run(["sudo", "iptables", action, chaine, "-s", source,
                            "-p", "udp", "--dport", str(config.PORT_GTPC),
                            "-m", "limit", "--limit", f"{self.debit_tolere}/sec",
                            "--limit-burst", str(self.debit_tolere),
                            "-j", "ACCEPT"], stderr=subprocess.DEVNULL)
            subprocess.run(["sudo", "iptables", action, chaine, "-s", source,
                            "-p", "udp", "--dport", str(config.PORT_GTPC),
                            "-j", "DROP"], stderr=subprocess.DEVNULL)

    # ---------- limitation GLOBALE (réponse à l'attaque distribuée) ----------
    def _appliquer_limitation_globale(self, action):
        """
        Plafonne le débit TOTAL de GTP-C vers le SGW-C, toutes sources confondues.
        Vise la destination (le SGW-C), pas la source, car les sources sont multiples.
        """
        cible = config.IP_SGWC
        for chaine in ("OUTPUT", "FORWARD"):
            subprocess.run(["sudo", "iptables", action, chaine, "-d", cible,
                            "-p", "udp", "--dport", str(config.PORT_GTPC),
                            "-m", "limit", "--limit", f"{DEBIT_GLOBAL_TOLERE}/sec",
                            "--limit-burst", str(DEBIT_GLOBAL_TOLERE),
                            "-j", "ACCEPT"], stderr=subprocess.DEVNULL)
            subprocess.run(["sudo", "iptables", action, chaine, "-d", cible,
                            "-p", "udp", "--dport", str(config.PORT_GTPC),
                            "-j", "DROP"], stderr=subprocess.DEVNULL)

    def activer_limitation_globale(self):
        """Déclenche la limitation globale (décision d'un administrateur)."""
        if self.limitation_globale_active:
            return False
        self._appliquer_limitation_globale("-A")
        self.limitation_globale_active = True
        return True

    def desactiver_limitation_globale(self):
        """Lève la limitation globale."""
        if not self.limitation_globale_active:
            return False
        self._appliquer_limitation_globale("-D")
        self.limitation_globale_active = False
        return True

    # ---------- logique de réponse par source ----------
    def reagir(self, source, motif):
        """Applique la réponse adaptée à la nature de la source."""
        if source in self.sources_bloquees or not self.mode_automatique:
            return False

        # Adresse déclarée du cœur : JAMAIS d'action automatique (ni blocage, ni
        # limitation). On émet une alerte spécifique, dédupliquée dans le temps.
        # Ce chemin ne consomme pas le budget du circuit breaker.
        if source in self.equipements_coeur:
            maintenant = time.time()
            dernier = self._coeur_dernier_signal.get(source, 0)
            if maintenant - dernier >= INTERVALLE_ALERTE_COEUR:
                database.enregistrer_evenement(
                    "ANOMALIE_COEUR", source,
                    f"{motif} — anomalie de trafic sur adresse IP déclarée du cœur "
                    f"(usurpation à confirmer ; aucune action automatique, "
                    f"toute limitation est une décision d'administrateur)")
                self._coeur_dernier_signal[source] = maintenant
            return False

        maintenant = time.time()
        self.blocages_recents.append(maintenant)
        while self.blocages_recents and self.blocages_recents[0] < maintenant - 60:
            self.blocages_recents.popleft()
        if len(self.blocages_recents) > self.max_blocages_min:
            self.mode_automatique = False
            database.enregistrer_evenement(
                "SYSTEME", "-",
                "Trop d'actions en 1 minute : protection automatique suspendue (EF10)")
            return False

        self._appliquer_blocage("-A", source)
        mode = "blocage"
        detail = f"{motif} — blocage {self.duree_blocage}s"
        self.sources_bloquees[source] = {"expire": maintenant + self.duree_blocage, "mode": mode}
        database.enregistrer_blocage(source, self.duree_blocage, detail)
        database.enregistrer_evenement("BLOCAGE", source, detail)
        return True

    def lever(self, source, manuel=False):
        """Lève la mesure appliquée à une source (blocage ou limitation)."""
        if source not in self.sources_bloquees:
            return False
        mode = self.sources_bloquees[source]["mode"]
        if mode == "limitation":
            self._appliquer_limitation("-D", source)
        else:
            self._appliquer_blocage("-D", source)
        del self.sources_bloquees[source]
        database.marquer_blocage_leve(source)
        motif = "Levée manuelle" if manuel else "Fin de la période de protection temporaire"
        database.enregistrer_evenement("DEBLOCAGE", source, motif)
        return True

    def lever_blocages_expires(self):
        maintenant = time.time()
        expirees = [s for s, i in self.sources_bloquees.items() if i["expire"] <= maintenant]
        for source in expirees:
            self.lever(source, manuel=False)

    def temps_restant(self, source):
        if source not in self.sources_bloquees:
            return 0
        return max(0, round(self.sources_bloquees[source]["expire"] - time.time()))

    def mode_source(self, source):
        if source in self.sources_bloquees:
            return self.sources_bloquees[source]["mode"]
        return None
