"""
GTPC Secure — Lecture de l'occupation du cœur.

Le SGW-C maintient un contexte par session. Ce nombre, rapporté à sa capacité,
est l'indicateur le plus parlant de l'effet d'une attaque : une inondation de
Create Session Request fait grimper ce compteur vers la saturation.

Open5GS ne publie pas ce chiffre sur un port de métriques pour le SGW-C, mais
il l'écrit dans son journal (compteur tant qu'il reste de la place, rejets
« Maximum ... reached » une fois saturé).

Robustesse :
  - on détecte un REDÉMARRAGE du conteneur (la table repart alors de zéro) et
    on réinitialise le compteur, pour ne pas rester figé sur une saturation ;
  - on ne lit que les lignes écrites DEPUIS ce démarrage (--since), afin de ne
    pas retenir la saturation d'une exécution précédente ;
  - on conserve la dernière valeur lue en cas d'échec ponctuel (pas de
    clignotement).
"""
import re
import subprocess

import config

_COMPTEUR = re.compile(r"Number of SGWC-Sessions is now (\d+)")
_SATURATION = re.compile(r"Maximum number of sgwc_ue\[(\d+)\] reached")

_dernier_connu = None       # dernier nombre de contextes lu
_demarrage_connu = None     # date de démarrage du conteneur (détection de redémarrage)


def _demarrage_sgwc():
    """Date de démarrage du conteneur SGW-C (RFC3339), ou None si illisible."""
    try:
        r = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.StartedAt}}", config.SGWC_CONTENEUR],
            capture_output=True, text=True, timeout=5,
        )
        return r.stdout.strip() or None
    except (subprocess.SubprocessError, OSError):
        return None


def _since(demarrage):
    """Normalise la date pour `docker logs --since` (précision à la seconde)."""
    if not demarrage:
        return None
    base = demarrage.split(".")[0]
    return base if base.endswith("Z") else base + "Z"


def lire_contextes():
    """
    Nombre de contextes actifs du SGW-C, d'après le journal du conteneur.
    Repart de zéro si le conteneur a redémarré depuis la dernière lecture.
    """
    global _dernier_connu, _demarrage_connu
    demarrage = _demarrage_sgwc()
    if demarrage and demarrage != _demarrage_connu:
        _demarrage_connu = demarrage
        _dernier_connu = 0
    try:
        cmd = ["docker", "logs", "--tail", "2000"]
        depuis = _since(_demarrage_connu)
        if depuis:
            cmd += ["--since", depuis]
        cmd.append(config.SGWC_CONTENEUR)
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        texte = r.stdout + r.stderr
        candidats = []
        for m in _COMPTEUR.finditer(texte):
            candidats.append((m.start(), int(m.group(1))))
        for m in _SATURATION.finditer(texte):
            candidats.append((m.start(), int(m.group(1))))
        if candidats:
            _dernier_connu = max(candidats, key=lambda t: t[0])[1]
    except (subprocess.SubprocessError, OSError):
        pass
    return _dernier_connu


def etat_occupation():
    """État d'occupation prêt à publier : {disponible, actifs, capacite, pct, niveau, sature}."""
    actifs = lire_contextes()
    cap = config.CAPACITE_CONTEXTES
    if actifs is None or cap <= 0:
        return {"disponible": False, "actifs": 0, "capacite": cap, "pct": 0,
                "niveau": "inconnu", "sature": False}
    pct = round(100 * actifs / cap, 1)
    if pct >= config.OCC_SEUIL_CRITIQUE:
        niveau = "critique"
    elif pct >= config.OCC_SEUIL_ATTENTION:
        niveau = "attention"
    else:
        niveau = "normal"
    return {"disponible": True, "actifs": actifs, "capacite": cap, "pct": pct,
            "niveau": niveau, "sature": actifs >= cap}
