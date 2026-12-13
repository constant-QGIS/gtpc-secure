"""
GTPC Secure — Corrélateur de transactions GTPv2-C (Étape 2b-1). v3 (revue 3).

MODULE ISOLÉ. Corrèle les Create Session Request (type 32) et leurs Create Session Response
(type 33) pour produire des INDICATEURS (taux de réponse, délais, causes). Il N'INFLUENCE NI
LE SCORE NI LA PROTECTION : journal technique, en attente de validation (Étape 2b-2).

Clé composite (le seq 24 bits seul est réutilisable) :
    (ip.src, ip.dst, udp.sport, udp.dport, gtpv2.seq) ; la réponse = clé INVERSÉE.

Corrections revue 3 :
  - P0-1 : lecture PCAP avec « -r <fichier> -Y <filtre d'affichage> » (le filtre de capture -f
    n'est valable qu'en direct). Les deux modes sont construits séparément.
  - P0-2 : aucune association d'une ancienne réponse à une nouvelle transaction réutilisant la
    même clé. Toute clé dont une transaction s'est terminée (répondue / abandonnée / évincée)
    reste marquée pendant une fenêtre de garde ; une transaction ouverte sur une clé marquée est
    « réutilisée » et ses réponses sont AMBIGUËS ; une réponse tardive/dupliquée sur une clé
    marquée est classée dupliquée (après réponse) ou ambiguë (après abandon/éviction), jamais
    rattachée à la nouvelle transaction.
  - P1-13 : taux d'appariement calculé sur les transactions ARRIVÉES À ÉCHÉANCE (hors en_attente) ;
    le dénominateur est publié.
  - P1-14 : taux de non-réponse = « N/A » quand aucune transaction n'est encore à échéance
    (jamais 0 % par défaut).
"""
from collections import Counter
import causes_gtp as cz        # §2 : table de causes PARTAGEE (aucune table dupliquee ici)

FENETRE_STATS = 60.0     # fenêtre glissante des statistiques (s)
MAX_TX = 50000           # plafond STRICT du nombre de transactions suivies
MAX_CLOSES = 100000      # plafond des marqueurs de clés terminées (anti-ambiguïté)


def classer_cause(cause):
    """Classification via la TABLE PARTAGEE (causes_gtp), plus d'intervalle (§2).
    Une cause non repertoriee/absente -> 'non_interpretable' (jamais 'rejetee' d'office)."""
    cat = cz.classer_cause_csr(cause)
    if cat in ("acceptation", "acceptation_partielle"):
        return "acceptee"
    if cat == "rejet_reconnu":
        return "rejetee"
    return "non_interpretable"


class Transaction:
    __slots__ = ("cle", "t_first", "src", "reemissions", "repondu", "cause", "t_resp")

    def __init__(self, cle, t_first, src):
        self.cle = cle
        self.t_first = t_first
        self.src = src
        self.reemissions = 0
        self.repondu = False
        self.cause = None
        self.t_resp = None


class Correlateur:
    def __init__(self, delai=3.0, ttl=10.0):
        self.delai = float(delai)
        self.ttl = float(ttl)
        self.garde = self.ttl + self.delai       # fenêtre de garde des clés terminées
        self.txs = []
        self.ouverts = {}         # cle -> UNIQUE transaction ouverte
        self.closes = {}          # cle -> (instant, raison) : repondu | abandonnee | evincee
        self.extra = Counter()
        self.degradee = False     # §6 : passe a True si des marqueurs de fermeture ont ete evinces
        self._now = 0.0

    # ---------- entretien ----------
    def _fermer_expirees(self, maintenant):
        for cle, tx in list(self.ouverts.items()):
            if tx.repondu:
                del self.ouverts[cle]
            elif (maintenant - tx.t_first) >= self.ttl:
                del self.ouverts[cle]
                self.closes[cle] = (maintenant, "abandonnee")
                self.extra["abandonnees"] += 1
        for cle, (t, _r) in list(self.closes.items()):
            if (maintenant - t) > self.garde:
                del self.closes[cle]
        # P1-9 : borne memoire des marqueurs de cles terminees. Si le plafond est atteint, on
        # evince les PLUS ANCIENS (les moins susceptibles de recevoir encore une reponse tardive)
        # et on les COMPTE ; cela peut re-exposer une ambiguite pour ces cles tres anciennes, ce
        # qui est documente et trace par le compteur closes_evinces.
        if len(self.closes) > MAX_CLOSES:
            for cle in sorted(self.closes, key=lambda k: self.closes[k][0])[:len(self.closes) - MAX_CLOSES]:
                del self.closes[cle]; self.extra["closes_evinces"] += 1
            self.degradee = True   # §6 : l'eviction d'un marqueur peut re-exposer une ambiguite

    # ---------- alimentation ----------
    def note_csr(self, src, dst, sport, dport, seq, horodatage):
        self._now = max(self._now, horodatage)
        self.extra["trame_csr"] += 1
        self._fermer_expirees(horodatage)
        cle = (src, dst, sport, dport, seq)
        ouv = self.ouverts.get(cle)
        if ouv is not None and not ouv.repondu and (horodatage - ouv.t_first) < self.ttl:
            ouv.reemissions += 1
            self.extra["reemissions"] += 1
            return
        if cle in self.closes and (horodatage - self.closes[cle][0]) < self.garde:
            self.extra["cles_reutilisees"] += 1        # information ; l'ambiguite est evaluee a la REPONSE
        tx = Transaction(cle, horodatage, src)
        self.ouverts[cle] = tx
        self.txs.append(tx)
        self._borner_memoire()

    def note_reponse(self, src, dst, sport, dport, seq, cause, horodatage):
        self._now = max(self._now, horodatage)
        self.extra["trame_resp"] += 1
        self._fermer_expirees(horodatage)
        cle = (dst, src, dport, sport, seq)             # requête = sens inversé
        cand = self.ouverts.get(cle)
        if cand is not None and (horodatage - cand.t_first) < self.ttl:
            # §6 : ambiguite BORNEE DANS LE TEMPS. Si la cle a ete FERMEE recemment (dans la garde)
            # par une AUTRE transaction et que 'cand' a ete ouverte APRES cette fermeture, on ne
            # peut pas trancher -> ambigue. Passe la garde, le marqueur est purge et on apparie
            # normalement (l'indicateur d'ambiguite ne reste pas actif indefiniment).
            cl = self.closes.get(cle)
            if cl is not None and (horodatage - cl[0]) < self.garde and cand.t_first >= cl[0]:
                self.extra["ambigues"] += 1
                return
            cand.repondu = True
            cand.cause = cause
            cand.t_resp = horodatage
            del self.ouverts[cle]
            self.closes[cle] = (horodatage, "repondu")
            return
        # pas de transaction ouverte sur la clé
        if cle in self.closes and (horodatage - self.closes[cle][0]) < self.garde:
            raison = self.closes[cle][1]
            if raison == "repondu":
                self.extra["dupliquees"] += 1           # réponse dupliquée (pas de réutilisation)
            else:
                self.extra["ambigues"] += 1             # tardive après abandon/éviction : ambiguë
            return
        self.extra["orphelines"] += 1

    def piggyback(self, n=1):
        """6.4 : trames piggyback repérées — NON corrélées par cette version (limite déclarée)."""
        self.extra["piggyback_non_traitees"] += n

    # ---------- bornage mémoire ----------
    def _borner_memoire(self):
        if len(self.txs) <= MAX_TX:
            return
        self._purger(self._now)
        if len(self.txs) <= MAX_TX:
            return
        trop = len(self.txs) - MAX_TX
        self.txs.sort(key=lambda t: t.t_first)
        evincees = self.txs[:trop]
        self.txs = self.txs[trop:]
        for t in evincees:                              # P0-2 : l'éviction marque la clé (garde)
            if self.ouverts.get(t.cle) is t:
                del self.ouverts[t.cle]
            self.closes[t.cle] = (self._now, "evincee")
        self.extra["evincees"] += len(evincees)

    def expirer(self, maintenant):
        self._now = max(self._now, maintenant)
        self._fermer_expirees(self._now)
        self._purger(self._now)

    def _purger(self, maintenant):
        limite = maintenant - FENETRE_STATS
        if self.txs and min(t.t_first for t in self.txs) < limite:
            self.txs = [t for t in self.txs if t.t_first >= limite]
            vivantes = set(id(t) for t in self.txs)
            self.ouverts = {k: t for k, t in self.ouverts.items() if id(t) in vivantes}

    # ---------- états ----------
    def _etat(self, tx, maintenant):
        if tx.repondu:
            return classer_cause(tx.cause), (tx.t_resp - tx.t_first) >= self.delai
        age = maintenant - tx.t_first
        if age >= self.ttl:
            return "abandonnee", False
        if age >= self.delai:
            return "sans_reponse", False
        return "en_attente", False

    def delais(self):
        return [tx.t_resp - tx.t_first for tx in self.txs if tx.repondu]

    def _percentiles(self):
        xs = sorted(self.delais())
        if not xs:
            return {}
        def pct(p):
            k = max(0, min(len(xs) - 1, int(round(p / 100.0 * (len(xs) - 1)))))
            return round(xs[k], 4)
        return {"min": round(xs[0], 4), "median": pct(50), "p95": pct(95),
                "p99": pct(99), "max": round(xs[-1], 4),
                "apres_delai": sum(1 for d in xs if d >= self.delai), "n": len(xs)}

    def taux_sans_reponse(self, source=None, maintenant=None):
        """Part des transactions échues (sans_reponse+abandonnee). None si aucune à échéance (P1-14)."""
        now = self._now if maintenant is None else maintenant
        echu = sr = 0
        for tx in self.txs:
            if source is not None and tx.src != source:
                continue
            etat, _ = self._etat(tx, now)
            if etat == "en_attente":
                continue
            echu += 1
            if etat in ("sans_reponse", "abandonnee"):
                sr += 1
        return (100.0 * sr / echu) if echu else None

    def indicateurs(self, maintenant=None):
        now = self._now if maintenant is None else maintenant
        c = Counter()
        for tx in self.txs:
            etat, tardive = self._etat(tx, now)
            c[etat] += 1
            if tardive:
                c["tardives"] += 1
        apparies = c["acceptee"] + c["rejetee"] + c["non_interpretable"]
        transactions = len(self.txs)
        echeance = transactions - c["en_attente"]       # P1-13 : dénominateur du taux d'appariement
        tsr = self.taux_sans_reponse(maintenant=now)
        return {
            "transactions": transactions,
            "a_echeance": echeance,
            "reemissions": self.extra["reemissions"],
            "dupliquees": self.extra["dupliquees"],
            "apparies": apparies,
            "acceptees": c["acceptee"], "rejetees": c["rejetee"],
            "non_interpretables": c["non_interpretable"],
            "sans_reponse": c["sans_reponse"], "abandonnees": c["abandonnee"],
            "en_attente": c["en_attente"], "tardives": c["tardives"],
            "ambigues": self.extra["ambigues"], "orphelines": self.extra["orphelines"],
            "cles_reutilisees": self.extra["cles_reutilisees"], "evincees": self.extra["evincees"],
            "closes_evinces": self.extra["closes_evinces"],
            "correlation_degradee": self.degradee,
            # P1-13 : taux calculé hors en_attente ; None si pas d'échéance
            "taux_appariement": round(100.0 * apparies / echeance, 2) if echeance else None,
            "taux_appariement_denominateur": echeance,
            # P1-14 : None -> N/A
            "taux_sans_reponse": (round(tsr, 2) if tsr is not None else None),
            "delais": self._percentiles(),
            "trames": {"csr": self.extra["trame_csr"], "resp": self.extra["trame_resp"],
                       "reemissions": self.extra["reemissions"],
                       "resp_dupliquees": self.extra["dupliquees"],
                       "piggyback": self.extra["piggyback_non_traitees"]},
            "piggyback_non_traitees": self.extra["piggyback_non_traitees"],
        }


# ---------------------------------------------------------------------------
# Outil autonome (non utilisé par le moteur) :
#   sudo python3 correlation.py --iface br-xxxx --duree 30
#   python3 correlation.py --pcap capture.pcap
# ---------------------------------------------------------------------------
def _verifier_tshark():
    import shutil
    if shutil.which("tshark") is None:
        raise SystemExit("ERREUR: tshark introuvable (installer wireshark/tshark).")


CHAMPS = ["frame.time_epoch", "ip.src", "ip.dst", "udp.srcport", "udp.dstport",
          "gtpv2.message_type", "gtpv2.seq", "gtpv2.cause"]


def _cmd_tshark(args):
    """Construit la commande tshark. PCAP : -r + filtre d'AFFICHAGE -Y. Direct : -i + filtre -f (P0-1)."""
    champs = []
    for c in CHAMPS:
        champs += ["-e", c]
    sortie = ["-T", "fields", "-E", "separator=\t", "-E", "occurrence=a"]
    if args.pcap:
        return ["tshark", "-r", args.pcap, "-Y", "udp.port == 2123"] + sortie + champs
    return ["tshark", "-i", args.iface, "-a", "duration:%d" % args.duree,
            "-f", "udp port 2123", "-l"] + sortie + champs


def _lignes_tshark(args):
    import os, subprocess
    if args.pcap and not os.path.isfile(args.pcap):
        raise SystemExit("ERREUR: capture introuvable : %s" % args.pcap)
    p = subprocess.run(_cmd_tshark(args), capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit("ERREUR tshark (code %d) : %s" % (p.returncode, p.stderr.strip()[:500]))
    return p.stdout.splitlines()


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface"); ap.add_argument("--duree", type=int, default=30); ap.add_argument("--pcap")
    ap.add_argument("--delai", type=float, default=3.0); ap.add_argument("--ttl", type=float, default=10.0)
    ap.add_argument("--fin", type=float, default=None,
                    help="horodatage epoch de FIN REELLE de capture (sinon dernier paquet). P1-2")
    a = ap.parse_args()
    if not a.pcap and not a.iface:
        raise SystemExit("Préciser --iface <interface> ou --pcap <fichier>.")
    _verifier_tshark()

    cor = Correlateur(delai=a.delai, ttl=a.ttl)
    lues = malformees = piggyback = 0
    for ligne in _lignes_tshark(a):
        ch = ligne.split("\t")
        if len(ch) < 8:
            ch += [""] * (8 - len(ch))
        t, src, dst, sport, dport, mt, seq, cause = ch[:8]
        try:
            t = float(t)
        except ValueError:
            malformees += 1
            continue
        lues += 1
        if "," in mt:
            piggyback += 1; cor.piggyback(1); continue
        if mt == "32":
            cor.note_csr(src, dst, sport, dport, seq, t)
        elif mt == "33":
            cor.note_reponse(src, dst, sport, dport, seq, cause, t)
    # P1-2 : on evalue les echeances a la FIN REELLE de capture (si fournie), pas au dernier paquet.
    fin = a.fin if a.fin is not None else cor._now
    cor.expirer(fin)
    ind = cor.indicateurs(fin); tr = ind["trames"]; d = ind["delais"]

    def pc(v):
        return "N/A" if v is None else ("%.2f %%" % v)

    print("=" * 72)
    print("CORRÉLATION CSR <-> Create Session Response")
    if lues == 0:
        print("  (capture LUE mais AUCUNE trame GTPv2-C exploitable — PAS une preuve d'absence de")
        print("   trafic : vérifier l'interface, le filtre et le sens de capture.)")
        print("=" * 72); return
    print("=" * 72)
    print("  [TRAMES]  CSR=%d  Réponses=%d  réémissions=%d  dupliquées=%d  piggyback=%d"
          % (tr["csr"], tr["resp"], tr["reemissions"], tr["resp_dupliquees"], tr["piggyback"]))
    if tr["piggyback"]:
        print("            /!\\ %d trame(s) piggyback NON corrélée(s) (limite déclarée)." % tr["piggyback"])
    print("-" * 72)
    print("  [TRANSACTIONS] total=%d  à échéance=%d  en attente=%d"
          % (ind["transactions"], ind["a_echeance"], ind["en_attente"]))
    print("    appariées : %d  (taux appariement %s sur %d à échéance)"
          % (ind["apparies"], pc(ind["taux_appariement"]), ind["taux_appariement_denominateur"]))
    print("      acceptées (16-63) : %d | rejetées (64-239) : %d | non interprétables : %d"
          % (ind["acceptees"], ind["rejetees"], ind["non_interpretables"]))
    print("    sans réponse (>=%.0fs) : %d | abandonnées (>=%.0fs) : %d | tardives : %d"
          % (a.delai, ind["sans_reponse"], a.ttl, ind["abandonnees"], ind["tardives"]))
    print("    ambiguës : %d | clés réutilisées : %d | orphelines : %d | évincées : %d"
          % (ind["ambigues"], ind["cles_reutilisees"], ind["orphelines"], ind["evincees"]))
    print("-" * 72)
    print("  Taux de transactions échues (sans rép.+abandonnées) : %s" % pc(ind["taux_sans_reponse"]))
    if d:
        print("  Délais CSR->réponse (s) : min %.4f | médiane %.4f | p95 %.4f | p99 %.4f | max %.4f"
              % (d["min"], d["median"], d["p95"], d["p99"], d["max"]))
        print("  Réponses reçues après %.0fs : %d / %d" % (a.delai, d["apres_delai"], d["n"]))
    print("=" * 72)


if __name__ == "__main__":
    main()
