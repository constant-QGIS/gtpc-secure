"""
GTPC Guard — Module de stockage (SQLite).
Gère la persistance des événements, des blocages et des actions du système.
Toute la traçabilité passe par ce module.
"""
import sqlite3
import threading
import time
from datetime import datetime
import config

_lock = threading.Lock()


def _connexion():
    conn = sqlite3.connect(config.BASE_DONNEES, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def initialiser():
    """Crée les tables si elles n'existent pas encore."""
    with _lock, _connexion() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS evenements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                horodatage TEXT NOT NULL,
                type TEXT NOT NULL,
                source TEXT,
                detail TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS blocages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                debut TEXT NOT NULL,
                fin_prevue TEXT,
                motif TEXT,
                actif INTEGER DEFAULT 1
            )
        """)
        conn.commit()


def enregistrer_evenement(type_evenement, source, detail):
    """Enregistre un événement (alerte, détection, action système)."""
    horodatage = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _lock, _connexion() as conn:
        conn.execute(
            "INSERT INTO evenements (horodatage, type, source, detail) VALUES (?, ?, ?, ?)",
            (horodatage, type_evenement, source, detail)
        )
        conn.commit()


def enregistrer_blocage(source, duree_sec, motif):
    """Enregistre un nouveau blocage actif."""
    maintenant = datetime.now()
    debut = maintenant.strftime("%Y-%m-%d %H:%M:%S")
    fin = datetime.fromtimestamp(maintenant.timestamp() + duree_sec).strftime("%Y-%m-%d %H:%M:%S")
    with _lock, _connexion() as conn:
        conn.execute(
            "INSERT INTO blocages (source, debut, fin_prevue, motif, actif) VALUES (?, ?, ?, ?, 1)",
            (source, debut, fin, motif)
        )
        conn.commit()


def marquer_blocage_leve(source):
    """Marque les blocages d'une source comme levés (inactifs)."""
    with _lock, _connexion() as conn:
        conn.execute("UPDATE blocages SET actif = 0 WHERE source = ? AND actif = 1", (source,))
        conn.commit()


def lire_evenements(limite=300, filtre_type=None, filtre_source=None):
    """Retourne les derniers événements, avec filtres optionnels."""
    requete = "SELECT * FROM evenements WHERE 1=1"
    params = []
    if filtre_type:
        requete += " AND type LIKE ?"
        params.append(f"%{filtre_type}%")
    if filtre_source:
        requete += " AND source LIKE ?"
        params.append(f"%{filtre_source}%")
    requete += " ORDER BY id DESC LIMIT ?"
    params.append(limite)
    with _lock, _connexion() as conn:
        return [dict(r) for r in conn.execute(requete, params).fetchall()]


def lire_blocages_actifs():
    """Retourne la liste des blocages actuellement actifs."""
    with _lock, _connexion() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM blocages WHERE actif = 1 ORDER BY id DESC"
        ).fetchall()]


def compter_evenements():
    """Compte total d'événements enregistrés."""
    with _lock, _connexion() as conn:
        return conn.execute("SELECT COUNT(*) AS n FROM evenements").fetchone()["n"]
