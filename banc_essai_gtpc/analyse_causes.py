#!/usr/bin/env python3
"""
GTPC Secure — Journal diagnostique des causes GTPv2-C (Create Session Response). Revue 5 (§7).

Classification via la TABLE PARTAGEE causes_gtp (plus d'intervalle code en dur). Categories fines :
conformite / identite / autorisation / ressources / memoire / paging / systeme / service /
contexte_absent / autre_rejet / non_interpretable. DIAGNOSTIC SEULEMENT (hors scoring).

NB : la cause 73 (ressources) n'est PAS une mesure directe de l'occupation du SGW-C. On prend la
PREMIERE IE Cause (cause du MESSAGE) ; les causes de bearer eventuelles ne sont pas fusionnees avec
la cause principale (limite declaree ; a verifier sur de vrais paquets GTPv2-C).

  sudo python3 analyse_causes.py --iface br-xxxx --duree 30
  python3 analyse_causes.py --pcap capture.pcap
"""
import argparse, subprocess, sys
from collections import Counter
import causes_gtp as cz


def _verifier_tshark():
    import shutil
    if shutil.which("tshark") is None:
        sys.exit("ERREUR: tshark introuvable (installer wireshark/tshark).")


def _cmd_tshark(args):
    """PCAP : -r + filtre d'AFFICHAGE -Y. Direct : -i + filtre de capture -f."""
    champs = []
    for c in ["ip.src", "ip.dst", "gtpv2.message_type", "gtpv2.cause"]:
        champs += ["-e", c]
    sortie = ["-T", "fields", "-E", "separator=\t", "-E", "occurrence=a"]
    if args.pcap:
        return ["tshark", "-r", args.pcap, "-Y", "udp.port == 2123"] + sortie + champs
    return ["tshark", "-i", args.iface, "-a", "duration:%d" % args.duree,
            "-f", "udp port 2123", "-l"] + sortie + champs


def flux(args):
    """Rend la liste des lignes tshark ; remonte explicitement les erreurs."""
    import os
    if args.pcap and not os.path.isfile(args.pcap):
        sys.exit("ERREUR: capture introuvable : %s" % args.pcap)
    p = subprocess.run(_cmd_tshark(args), capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit("ERREUR tshark (code %d) : %s" % (p.returncode, p.stderr.strip()[:500]))
    return p.stdout.splitlines()


CATS = [("acceptation", "Acceptation"),
        ("contexte_absent", "Rejet CONTEXTE absent"),
        ("conformite", "Rejet CONFORMITE message/IE"),
        ("service", "Rejet SERVICE non supporte"),
        ("identite", "Rejet IDENTITE (IMSI/IMEI)"),
        ("autorisation", "Rejet AUTORISATION/abonnement"),
        ("ressources", "Rejet RESSOURCES"),
        ("memoire", "Rejet MEMOIRE"),
        ("paging", "Rejet PAGING"),
        ("systeme", "Rejet SYSTEME"),
        ("non_repertoriee", "Cause NON repertoriee (ni accept ni rejet)"),
        ("non_interpretable", "Non interpretable (absente/illisible)")]
# rejets EXPLICITES : categories de rejet reconnues uniquement (ni acceptation, ni non_repertoriee,
# ni non_interpretable -> une valeur inconnue n'est JAMAIS qualifiee de rejet, P1-1)
REJETS_EXPL = [k for k, _ in CATS if k not in ("acceptation", "non_repertoriee", "non_interpretable")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface"); ap.add_argument("--duree", type=int, default=30); ap.add_argument("--pcap")
    a = ap.parse_args()
    if not a.pcap and not a.iface:
        sys.exit("Préciser --iface ou --pcap.")
    _verifier_tshark()
    lignes = flux(a)
    n_csr = lues = piggyback = n_resp = 0
    causes = Counter(); cats = Counter(); par_source = {}
    for ligne in lignes:
        ch = ligne.split("\t")
        if len(ch) < 4:
            ch += [""] * (4 - len(ch))
        src, dst, mt, cause = ch[:4]
        if not mt:
            continue
        lues += 1
        if "," in mt:
            piggyback += 1; continue
        if mt == "32":
            n_csr += 1; continue
        if mt != "33":
            continue
        cv = cause.split(",")[0] if cause else ""      # PREMIERE IE Cause = cause du message
        try:
            cc = int(cv) if cv != "" else None
        except ValueError:
            cc = None
        cat = cz.categorie_diagnostic(cc, message="csr")
        n_resp += 1; causes[cc if cc is not None else -1] += 1; cats[cat] += 1
        par_source.setdefault(dst, Counter())[cat] += 1

    print("=" * 76)
    print("JOURNAL DIAGNOSTIQUE DES CAUSES (Create Session Response)")
    print("=" * 76)
    print("  Trames GTPv2-C lues       : %d  (piggyback non attribuees : %d)" % (lues, piggyback))
    print("  CSR (type 32) observees   : %d" % n_csr)
    print("  Reponses (type 33)        : %d" % n_resp)
    if lues == 0:
        print("  Capture LUE mais AUCUNE trame GTPv2-C (verifier interface/filtre/sens)."); return
    if not n_resp:
        print("  Trafic GTPv2-C present mais AUCUNE reponse (type 33)."); return
    print("-" * 76)
    print("  %-6s %-40s %-18s %8s %6s" % ("cause", "signification", "categorie", "nombre", "part"))
    for cc, n in causes.most_common():
        cv = cc if cc >= 0 else None
        print("  %-6s %-40s %-18s %8d %5.1f%%" % (cc if cc >= 0 else "?", cz.nom_cause(cv)[:40],
              cz.categorie_diagnostic(cv, message="csr"), n, 100.0 * n / n_resp))
    print("-" * 76)
    for cle, lib in CATS:
        v = cats[cle]
        if v:
            print("  %-36s : %d (%.1f%%)" % (lib, v, 100.0 * v / n_resp))
    rejets = sum(cats[k] for k in REJETS_EXPL)
    print("  %-36s : %d (%.1f%%)" % ("TAUX DE REJET (rejets EXPLICITES)", rejets, 100.0 * rejets / n_resp))
    print("  %-36s : %d (%.1f%%)  [ni accept ni rejet]" % ("Non interpretables", cats["non_interpretable"],
          100.0 * cats["non_interpretable"] / n_resp))
    print("-" * 76)
    print("  Par source (6 premieres, triees par rejets explicites) :")
    classe = sorted(par_source.items(), key=lambda kv: -sum(kv[1][k] for k in REJETS_EXPL))
    for src, cnt in classe[:6]:
        tot = sum(cnt.values()); rej = sum(cnt[k] for k in REJETS_EXPL)
        print("    %-16s %4d rep. | rejet_expl %5.1f%% | ni %d | accept %d | ressources %d | autoris %d"
              % (src, tot, 100.0 * rej / tot if tot else 0.0, cnt["non_interpretable"],
                 cnt["acceptation"], cnt["ressources"], cnt["autorisation"]))
    print("=" * 76)


if __name__ == "__main__":
    main()
