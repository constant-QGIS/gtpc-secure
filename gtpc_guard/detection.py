"""
GTPC Guard — Module de détection et de décision (modules c et d).
Compare les indicateurs aux seuils définis, puis détermine le niveau
de risque en tenant compte de la persistance du comportement anormal.

Trois états possibles :
  - NORMAL            : débit sous le seuil
  - SUSPECT           : seuil dépassé, mais pas encore de façon persistante
  - ATTAQUE_DETECTEE  : dépassement persistant (déclenche la protection)
"""
from collections import defaultdict
from enum import Enum
import config


class Etat(Enum):
    NORMAL = "NORMAL"
    SUSPECT = "SUSPECT"
    ATTAQUE_DETECTEE = "ATTAQUE_DETECTEE"


class ModuleDetection:
    def __init__(self):
        self.seuils = {
            "CSR": config.SEUIL_CSR_PAR_SEC,
            "ECHO": config.SEUIL_ECHO_PAR_SEC,
        }
        self.persistance_min = config.PERSISTANCE_MIN
        # compteur de dépassements consécutifs par (source, type)
        self.compteurs = defaultdict(int)

    def evaluer(self, indicateur):
        """
        Reçoit un indicateur {source, type, debit}.
        Retourne un dictionnaire de décision :
          {source, type, debit, seuil, etat}
        """
        source = indicateur["source"]
        type_msg = indicateur["type"]
        debit = indicateur["debit"]
        seuil = self.seuils[type_msg]

        cle = f"{source}:{type_msg}"
        depasse = debit > seuil

        if depasse:
            self.compteurs[cle] += 1
        else:
            self.compteurs[cle] = 0

        n = self.compteurs[cle]
        if n == 0:
            etat = Etat.NORMAL
        elif n < self.persistance_min:
            etat = Etat.SUSPECT
        else:
            etat = Etat.ATTAQUE_DETECTEE

        return {
            "source": source,
            "type": type_msg,
            "debit": debit,
            "seuil": seuil,
            "etat": etat,
        }
