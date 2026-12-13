"""
GTPC Secure — Module de capture (module a).
Capture les paquets GTP-C sur l'interface surveillée via TShark et transmet,
pour chaque message, un enregistrement à une fonction de rappel (callback).

RÉVISION (Étape 2b) : on extrait en plus les champs nécessaires à la CORRÉLATION
des transactions (Create Session Request <-> Create Session Response) :
  - ports UDP source/destination ;
  - numéro de séquence GTPv2-C : gtpv2.seq (FT_UINT24, en-tete). NE PAS confondre
    avec gtpv2.sequence_number (FT_UINT32, autre IE) ;
  - cause GTPv2-C : gtpv2.cause (présente surtout dans les réponses).
Le filtre de capture reste « udp port 2123 » dans LES DEUX SENS : les réponses
(type 33), qui partent du SGW-C, doivent rester visibles pour la corrélation ;
c'est le MOTEUR qui applique ensuite la détection orientée pour le comptage.
"""
import subprocess
import config


class ModuleCapture:
    def __init__(self, interface=config.INTERFACE, port=config.PORT_GTPC):
        self.interface = interface
        self.port = port
        self.actif = False
        self._processus = None

    def demarrer(self, callback):
        """
        Lance la capture en continu. Pour chaque paquet GTP-C capturé, appelle :
            callback(source_ip, dest_ip, type_message, imsi, horodatage,
                     sport, dport, seq, cause)
        imsi/seq/cause valent None s'ils sont absents. Méthode bloquante.
        """
        commande = [
            "tshark", "-i", self.interface,
            "-f", f"udp port {self.port}",
            "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "gtpv2.message_type",
            "-e", "e212.imsi",
            "-e", "gtpv2.seq",
            "-e", "gtpv2.cause",
            "-e", "frame.time_epoch",
            "-l",
        ]
        self._processus = subprocess.Popen(
            commande, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
        )
        self.actif = True
        for ligne in self._processus.stdout:
            champs = ligne.rstrip("\n").split("\t")
            if len(champs) < 9:
                continue
            (src, dst, sport, dport, mtype, imsi, seq, cause, horodatage) = champs[:9]
            # Piggyback : un champ peut porter plusieurs valeurs séparées par « , ».
            # On retient la première (le message primaire de la trame).
            prem = lambda v: v.split(",")[0] if v else ""
            mtype = prem(mtype)
            if not src or not dst or not mtype or not horodatage:
                continue
            imsi = imsi if imsi else None
            seq = prem(seq) or None
            cause = prem(cause) or None
            try:
                t = float(horodatage)
            except ValueError:
                continue
            callback(src, dst, mtype, imsi, t, sport, dport, seq, cause)
        self.actif = False

    def arreter(self):
        if self._processus:
            self._processus.terminate()
            self.actif = False
