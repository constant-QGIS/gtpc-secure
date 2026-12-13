#!/usr/bin/env python3

import json
import os
import random
import socket
import threading
import time
from dataclasses import dataclass

from scapy.contrib.gtp_v2 import (
    GTPHeader,
    GTPV2CreateSessionRequest,
    GTPV2EchoRequest,
    IE_IMSI,
    IE_APN,
    IE_RAT,
    IE_ServingNetwork,
    IE_PDN_type,
    IE_PAA,
    IE_FTEID,
    IE_AMBR,
    IE_APN_Restriction,
    IE_SelectionMode,
    IE_BearerContext,
    IE_EPSBearerID,
    IE_Bearer_QoS,
)

try:
    from scapy.contrib.gtp_v2 import GTPV2DeleteSessionRequest
    DELETE_DISPONIBLE = True
except ImportError:
    DELETE_DISPONIBLE = False

from scapy.layers.inet import IP, UDP


# ============================================================
# Configuration
# ============================================================

SOURCE_MME = os.getenv("GTPC_MME_IP", "172.22.0.9")
TARGET_SGWC = os.getenv("GTPC_SGWC_IP", "172.22.0.5")
PORT = int(os.getenv("GTPC_PORT", "2123"))

NB_ABONNES = int(os.getenv("NB_ABONNES", "25"))

# Définir LAB_SEED permet de reproduire une expérience.
SEED = os.getenv("LAB_SEED")

# Journal réservé au laboratoire.
EVENT_LOG = os.getenv(
    "LAB_EVENT_LOG",
    "lab_normal_events.jsonl"
)

ECHO_MIN = float(os.getenv("ECHO_MIN_SEC", "15"))
ECHO_MAX = float(os.getenv("ECHO_MAX_SEC", "30"))

LOG_LOCK = threading.Lock()


# ============================================================
# Profils de trafic
# ============================================================

PROFILS = {
    "FAIBLE": {
        "poids": 3,
        "attente_min": 25.0,
        "attente_max": 50.0,
        "duree_min": 15.0,
        "duree_max": 35.0,
        "ambr_ul": 2_000_000,
        "ambr_dl": 5_000_000,
    },

    "REGULIER": {
        "poids": 6,
        "attente_min": 12.0,
        "attente_max": 30.0,
        "duree_min": 20.0,
        "duree_max": 55.0,
        "ambr_ul": 5_000_000,
        "ambr_dl": 10_000_000,
    },

    "INTENSIF": {
        "poids": 1,
        "attente_min": 7.0,
        "attente_max": 20.0,
        "duree_min": 25.0,
        "duree_max": 70.0,
        "ambr_ul": 10_000_000,
        "ambr_dl": 20_000_000,
    },
}


# ============================================================
# État local d'un abonné
# ============================================================

@dataclass
class SessionLab:
    session_id: str
    imsi: str
    profil: str
    etat: str = "IDLE"
    dernier_evenement: float = 0.0
    creations_envoyees: int = 0
    suppressions_envoyees: int = 0


# ============================================================
# Journalisation du laboratoire
# ============================================================

def log_event(event_type, session, detail):
    entree = {
        "timestamp": time.time(),
        "heure": time.strftime("%Y-%m-%d %H:%M:%S"),
        "type": event_type,
        "source": SOURCE_MME,
        "destination": TARGET_SGWC,
        "message": detail.get("message", ""),
        "imsi": session.imsi,
        "session_id": session.session_id,
        "profil": session.profil,
        "etat": session.etat,
        **detail,
    }

    with LOG_LOCK:
        with open(EVENT_LOG, "a", encoding="utf-8") as f:
            f.write(
                json.dumps(
                    entree,
                    ensure_ascii=False
                ) + "\n"
            )


# ============================================================
# Génération d'IMSI
# ============================================================

def creer_imsi(index):
    # IMSI de laboratoire stable et reproductible.
    return f"0010100{index:08d}"


# ============================================================
# Sélection du profil
# ============================================================

def choisir_profil(rng):
    noms = list(PROFILS.keys())
    poids = [PROFILS[n]["poids"] for n in noms]
    return rng.choices(
        noms,
        weights=poids,
        k=1
    )[0]


# ============================================================
# Create Session Request
# ============================================================

def paquet_create(session):

    profil = PROFILS[session.profil]

    bearer = IE_BearerContext(
        IE_list=[
            IE_EPSBearerID(EBI=5),

            IE_Bearer_QoS(
                PCI=1,
                PriorityLevel=15,
                PVI=0,
                QCI=9,
                MaxBitRateForUplink=profil["ambr_ul"],
                MaxBitRateForDownlink=profil["ambr_dl"],
                GuaranteedBitRateForUplink=0,
                GuaranteedBitRateForDownlink=0,
            ),
        ]
    )

    ies = [
        IE_IMSI(IMSI=session.imsi),

        IE_RAT(
            RAT_type=6
        ),

        IE_ServingNetwork(
            MCC="001",
            MNC="01"
        ),

        IE_PDN_type(
            PDN_type=1
        ),

        IE_PAA(
            PDN_type=1,
            ipv4="0.0.0.0"
        ),

        IE_APN(
            APN="internet"
        ),

        IE_SelectionMode(
            SelectionMode=0
        ),

        IE_FTEID(
            InterfaceType=10,
            ipv4=SOURCE_MME
        ),

        IE_AMBR(
            AMBR_Uplink=profil["ambr_ul"],
            AMBR_Downlink=profil["ambr_dl"]
        ),

        IE_APN_Restriction(
            APN_Restriction=0
        ),

        bearer,
    ]

    return (
        IP(
            src=SOURCE_MME,
            dst=TARGET_SGWC
        )
        / UDP(
            dport=PORT
        )
        / GTPHeader(
            teid=0
        )
        / GTPV2CreateSessionRequest(
            IE_list=ies
        )
    )


# ============================================================
# Delete Session Request
# ============================================================

def paquet_delete(session):

    if not DELETE_DISPONIBLE:
        return None

    return (
        IP(
            src=SOURCE_MME,
            dst=TARGET_SGWC
        )
        / UDP(
            dport=PORT
        )
        / GTPHeader(
            teid=0
        )
        / GTPV2DeleteSessionRequest()
    )


# ============================================================
# Echo Request
# ============================================================

def paquet_echo():

    return (
        IP(
            src=SOURCE_MME,
            dst=TARGET_SGWC
        )
        / UDP(
            dport=PORT
        )
        / GTPHeader(
            teid=0
        )
        / GTPV2EchoRequest()
    )


# ============================================================
# Envoi
# ============================================================

def envoyer(pkt, sock):
    sock.sendto(
        bytes(pkt),
        (
            str(pkt[IP].dst),
            0
        )
    )


# ============================================================
# Cycle d'un abonné
# ============================================================

def cycle_abonne(
    session,
    stop_event,
    sock,
    rng
):

    while not stop_event.is_set():

        profil = PROFILS[session.profil]

        attente = rng.uniform(
            profil["attente_min"],
            profil["attente_max"]
        )

        if stop_event.wait(attente):
            break

        # Nouvel identifiant logique de session de laboratoire.
        session.session_id = (
            f"{session.imsi}-{int(time.time() * 1000)}"
        )

        session.etat = "CREATE_REQUESTED"
        session.dernier_evenement = time.time()

        envoyer(
            paquet_create(session),
            sock
        )

        session.creations_envoyees += 1

        log_event(
            "TRAFIC_NORMAL",
            session,
            {
                "message": "Create Session Request",
                "action": "CREATE",
            }
        )

        print(
            f"[normal] CSR | "
            f"profil={session.profil} | "
            f"IMSI={session.imsi}",
            flush=True
        )

        # Le générateur ne consomme pas encore le
        # Create Session Response.
        # L'état est donc une représentation locale
        # du laboratoire et non la preuve qu'Open5GS
        # a réellement établi la session.
        session.etat = "SESSION_SHADOW"

        duree = rng.uniform(
            profil["duree_min"],
            profil["duree_max"]
        )

        if stop_event.wait(duree):
            break

        if DELETE_DISPONIBLE:

            delete_pkt = paquet_delete(session)

            if delete_pkt is not None:

                envoyer(
                    delete_pkt,
                    sock
                )

                session.suppressions_envoyees += 1
                session.dernier_evenement = time.time()

                log_event(
                    "TRAFIC_NORMAL",
                    session,
                    {
                        "message": "Delete Session Request",
                        "action": "DELETE",
                    }
                )

                print(
                    f"[normal] Delete | "
                    f"profil={session.profil} | "
                    f"IMSI={session.imsi}",
                    flush=True
                )

        session.etat = "IDLE"


# ============================================================
# Echo global
# ============================================================

def boucle_echo(
    stop_event,
    sock,
    rng
):

    while not stop_event.is_set():

        attente = rng.uniform(
            ECHO_MIN,
            ECHO_MAX
        )

        if stop_event.wait(attente):
            break

        envoyer(
            paquet_echo(),
            sock
        )

        print(
            "[normal] Echo Request",
            flush=True
        )


# ============================================================
# Programme principal
# ============================================================

def main():

    if SEED:
        try:
            seed_value = int(SEED)
        except ValueError:
            seed_value = 12345

        rng_global = random.Random(seed_value)

    else:
        rng_global = random.Random()

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_RAW,
        socket.IPPROTO_RAW
    )

    sock.setsockopt(
        socket.IPPROTO_IP,
        socket.IP_HDRINCL,
        1
    )

    stop_event = threading.Event()

    sessions = []

    # --------------------------------------------------------
    # Création des abonnés
    # --------------------------------------------------------

    for index in range(
        1,
        NB_ABONNES + 1
    ):

        profil = choisir_profil(
            rng_global
        )

        session = SessionLab(
            session_id=f"LAB-{index:03d}",
            imsi=creer_imsi(index),
            profil=profil,
        )

        sessions.append(session)

    # --------------------------------------------------------
    # Threads abonnés
    # --------------------------------------------------------

    threads = []

    for session in sessions:

        local_seed = rng_global.randint(
            0,
            2**31 - 1
        )

        local_rng = random.Random(
            local_seed
        )

        thread = threading.Thread(
            target=cycle_abonne,
            args=(
                session,
                stop_event,
                sock,
                local_rng,
            ),
            daemon=True,
            name=f"subscriber-{session.imsi}"
        )

        threads.append(thread)
        thread.start()

    # --------------------------------------------------------
    # Thread Echo
    # --------------------------------------------------------

    echo_rng = random.Random(
        rng_global.randint(
            0,
            2**31 - 1
        )
    )

    echo_thread = threading.Thread(
        target=boucle_echo,
        args=(
            stop_event,
            sock,
            echo_rng,
        ),
        daemon=True,
        name="gtpc-echo"
    )

    echo_thread.start()

    print(
        f"Trafic normal démarré | "
        f"abonnés={NB_ABONNES} | "
        f"MME={SOURCE_MME} | "
        f"SGW-C={TARGET_SGWC} | "
        f"Delete={DELETE_DISPONIBLE}",
        flush=True
    )

    # --------------------------------------------------------
    # Boucle principale
    # --------------------------------------------------------

    try:

        while True:
            time.sleep(1)

    except KeyboardInterrupt:

        print(
            "\nArrêt du trafic normal...",
            flush=True
        )

        stop_event.set()

    # --------------------------------------------------------
    # Arrêt propre
    # --------------------------------------------------------

    for thread in threads:
        thread.join(timeout=2)

    echo_thread.join(timeout=2)

    sock.close()

    print(
        "Trafic normal arrêté",
        flush=True
    )


if __name__ == "__main__":
    main()

