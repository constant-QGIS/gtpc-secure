#!/usr/bin/env python3
"""
GTPC Secure — Validation de la correlation CSR <-> Create Session Response (Etape 2).
Observe et compte, ne modifie rien. Champ correct : gtpv2.seq (en-tete, 24 bits).
"""
import argparse
import subprocess
import sys

CSR = "32"
CSR_RESP = "33"
DELAI = 3.0
CAUSE_ACCEPTE = "16"

CHAMPS = ["frame.time_epoch", "ip.src", "ip.dst", "udp.srcport", "udp.dstport",
          "gtpv2.message_type", "gtpv2.seq", "gtpv2.cause"]


def lignes_tshark(args):
    cmd = ["tshark", "-f", "udp port 2123", "-T", "fields",
           "-E", "separator=\t", "-E", "occurrence=a"]
    for c in CHAMPS:
        cmd += ["-e", c]
    if args.pcap:
        cmd = cmd[:1] + ["-r", args.pcap] + cmd[1:]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        yield from proc.stdout.splitlines()
    else:
        cmd = cmd[:1] + ["-i", args.iface, "-a", "duration:%d" % args.duree, "-l"] + cmd[1:]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        for ligne in proc.stdout:
            yield ligne.rstrip("\n")
        proc.wait()


def au_rang(valeurs, idx):
    return valeurs[idx] if idx < len(valeurs) else (valeurs[0] if valeurs else "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface")
    ap.add_argument("--duree", type=int, default=30)
    ap.add_argument("--pcap")
    args = ap.parse_args()
    if not args.pcap and not args.iface:
        sys.exit("Preciser --iface <interface> ou --pcap <fichier>.")

    requetes = {}
    n_csr = n_resp = 0
    positives = negatives = tardives = 0
    piggyback = 0
    appariees = 0
    derniere = 0.0

    for ligne in lignes_tshark(args):
        ch = ligne.split("\t")
        if len(ch) < len(CHAMPS):
            ch += [""] * (len(CHAMPS) - len(ch))
        t, src, dst, sport, dport, mtypes, seqs, causes = ch[:8]
        try:
            t = float(t)
        except ValueError:
            continue
        derniere = t
        types = mtypes.split(",") if mtypes else []
        seqv = seqs.split(",") if seqs else []
        causev = causes.split(",") if causes else []
        if len(types) > 1:
            piggyback += 1

        if CSR in types:
            i = types.index(CSR)
            seq = au_rang(seqv, i)
            cle = (src, dst, sport, dport, seq)
            requetes.setdefault(cle, []).append(t)
            n_csr += 1

        if CSR_RESP in types:
            i = types.index(CSR_RESP)
            seq = au_rang(seqv, i)
            cause = au_rang(causev, i)
            n_resp += 1
            cle = (dst, src, dport, sport, seq)
            en_attente = requetes.get(cle)
            if en_attente:
                t_req = en_attente.pop(0)
                appariees += 1
                if cause == CAUSE_ACCEPTE:
                    positives += 1
                else:
                    negatives += 1
                if t - t_req >= DELAI:
                    tardives += 1

    sans_reponse = 0
    for cle, horos in requetes.items():
        for t_req in horos:
            if derniere - t_req >= DELAI:
                sans_reponse += 1

    csr_expirees = appariees + sans_reponse
    taux_sans_reponse = (100.0 * sans_reponse / csr_expirees) if csr_expirees else 0.0
    taux_match = (100.0 * appariees / n_csr) if n_csr else 0.0

    print("=" * 68)
    print("VALIDATION CORRELATION CSR <-> Create Session Response")
    print("=" * 68)
    print("  CSR observes (type 32)              : %d" % n_csr)
    print("  Reponses observees (type 33)        : %d" % n_resp)
    print("  Trames avec piggyback (multi-msg)   : %d" % piggyback)
    print("-" * 68)
    print("  CSR apparies a une reponse          : %d  (%.1f %% des CSR)" % (appariees, taux_match))
    print("    dont reponses positives (cause 16): %d" % positives)
    print("    dont reponses negatives (rejet)   : %d" % negatives)
    print("    dont reponses TARDIVES (>= %ds)    : %d" % (DELAI, tardives))
    print("  CSR sans reponse (delai expire)     : %d" % sans_reponse)
    print("-" * 68)
    print("  Taux de CSR sans reponse (signal)   : %.1f %%" % taux_sans_reponse)
    print("=" * 68)
    if n_resp == 0:
        print("  /!\\ Aucune reponse captee : verifier l'interface et le sens de capture.")
    elif taux_match < 90 and piggyback > 0:
        print("  /!\\ Taux faible AVEC piggyback : correlation peu fiable -> signal reste retire.")
    else:
        print("  OK : correlation exploitable. Renvoie ce rapport pour l'Etape 2b.")


if __name__ == "__main__":
    main()
