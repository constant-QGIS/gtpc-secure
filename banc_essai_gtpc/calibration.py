#!/usr/bin/env python3
"""
GTPC Secure - calibration des seuils et des poids a partir des captures reelles.

  Seuil par signal :   theta = mu + 3*sigma   (regle des 3-sigma), mesure sur
                        le TRAFIC LEGITIME.
  Classement signaux : d = (moyenne_attaque - mu) / sigma  (taille d'effet) ;
                        d classe les signaux, ne sert pas de poids direct.

Usage : python3 calibration.py  trafic_legitime.pcap  trafic_attaque.pcap
"""
import math, statistics, sys
from collections import defaultdict
from scapy.utils import PcapReader
from scapy.contrib.gtp_v2 import GTPHeader, GTPV2CreateSessionRequest, IE_IMSI

FENETRE = 2.0
K_SIGMA = 3
CSR, DEL = 32, 36


def lire(pcap):
    evts = []
    try:
        with PcapReader(pcap) as r:
            for p in r:
                if GTPHeader not in p:
                    continue
                try:
                    t = float(p.time)
                    typ = int(p[GTPHeader].gtp_type)
                    src = p['IP'].src if p.haslayer('IP') else '?'
                    imsi = None
                    if typ == CSR and GTPV2CreateSessionRequest in p:
                        for ie in p[GTPV2CreateSessionRequest].IE_list:
                            if isinstance(ie, IE_IMSI):
                                imsi = str(getattr(ie, 'IMSI', '') or '')
                                break
                    if typ in (CSR, DEL):
                        evts.append((t, src, typ, imsi))
                except Exception:
                    continue
    except FileNotFoundError:
        sys.exit(f"Capture introuvable : {pcap}")
    if not evts:
        sys.exit(f"Aucun message GTP-C (CSR/Delete) trouve dans {pcap}.")
    evts.sort(key=lambda e: e[0])
    return evts, evts[0][0]


def par_fenetre(evts, t0):
    seaux = defaultdict(list)
    for t, src, typ, imsi in evts:
        if typ == CSR:
            widx = int((t - t0) // FENETRE)
            seaux[(src, widx)].append(imsi)
    return seaux


def debit_echantillons(seaux):
    return [len(imsis) / FENETRE for imsis in seaux.values()]


def entropie(imsis):
    vals = [i for i in imsis if i]
    if len(vals) < 2:
        return 0.0
    n = len(vals)
    freq = defaultdict(int)
    for v in vals:
        freq[v] += 1
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def entropie_echantillons(seaux):
    return [entropie(imsis) for imsis in seaux.values() if len(imsis) >= 2]


def occupation_nette(evts, t0):
    net, courbe = 0, []
    for t, src, typ, imsi in evts:
        net += 1 if typ == CSR else -1
        courbe.append((round(t - t0, 2), net))
    return courbe


def stats(ech):
    if not ech:
        return 0.0, 0.0, 0.0
    mu = statistics.fmean(ech)
    sigma = statistics.pstdev(ech) if len(ech) > 1 else 0.0
    return mu, sigma, max(ech)


def ligne_signal(nom, ech_leg, ech_atk):
    mu, sigma, _ = stats(ech_leg)
    moy_atk = statistics.fmean(ech_atk) if ech_atk else 0.0
    theta = mu + K_SIGMA * sigma
    d = (moy_atk - mu) / sigma if sigma > 0 else 0.0
    tpr = (sum(1 for v in ech_atk if v > theta) / len(ech_atk)) if ech_atk else 0.0
    return {"nom": nom, "mu": mu, "sigma": sigma, "moy_atk": moy_atk,
            "theta": theta, "d": d, "tpr": tpr}


POIDS = {"debit": 35, "entropie_imsi": 30, "occupation_coeur": 25,
         "sessions_incompletes": 15, "usurpation_coeur": 10, "nouveaute": 10}
SEUIL_ACTION, SEUIL_SUSPECT, SEUIL_CRITIQUE = 60, 30, 85


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage : python3 calibration.py  legitime.pcap  attaque.pcap")
    f_leg, f_atk = sys.argv[1], sys.argv[2]

    print("== Lecture des captures ==")
    e_leg, t0l = lire(f_leg)
    e_atk, t0a = lire(f_atk)
    s_leg, s_atk = par_fenetre(e_leg, t0l), par_fenetre(e_atk, t0a)
    print(f"  Legitime : {len(e_leg):5d} messages, {len(s_leg)} fenetres-source")
    print(f"  Attaque  : {len(e_atk):5d} messages, {len(s_atk)} fenetres-source\n")

    sig = []
    sig.append(ligne_signal("debit",
                            debit_echantillons(s_leg), debit_echantillons(s_atk)))
    sig.append(ligne_signal("entropie_imsi",
                            entropie_echantillons(s_leg), entropie_echantillons(s_atk)))

    print("== Signaux mesures (mu, sigma sur le legitime ; moyenne sur l'attaque) ==")
    print(f"  {'signal':16s} {'mu':>8s} {'sigma':>8s} {'moy.atk':>9s} "
          f"{'theta=mu+3s':>12s} {'d (effet)':>10s} {'TPR':>7s}")
    for s in sorted(sig, key=lambda x: -x['d']):
        print(f"  {s['nom']:16s} {s['mu']:8.2f} {s['sigma']:8.2f} {s['moy_atk']:9.2f} "
              f"{s['theta']:12.2f} {s['d']:10.1f} {s['tpr']*100:6.0f}%")
    print("  theta = seuil derive (mu+3sigma). d = taille d'effet (classement),")
    print("  pas un poids direct (d est enorme car l'attaque est extreme).")

    ncsr_l = sum(1 for e in e_leg if e[2] == CSR); ndel_l = sum(1 for e in e_leg if e[2] == DEL)
    ncsr_a = sum(1 for e in e_atk if e[2] == CSR); ndel_a = sum(1 for e in e_atk if e[2] == DEL)
    inc_l = max(0.0, (ncsr_l - ndel_l) / ncsr_l) if ncsr_l else 0.0
    inc_a = max(0.0, (ncsr_a - ndel_a) / ncsr_a) if ncsr_a else 0.0
    print("\n== Sessions incompletes (part des CSR sans Delete) ==")
    print(f"  Legitime : {inc_l*100:5.1f} %   Attaque : {inc_a*100:5.1f} %")

    courbe_l = occupation_nette(e_leg, t0l); courbe_a = occupation_nette(e_atk, t0a)
    pic_l = max((n for _, n in courbe_l), default=0)
    pic_a = max((n for _, n in courbe_a), default=0)
    with open("occupation_legitime.csv", "w") as f:
        f.write("t_s,sessions_nettes\n"); [f.write(f"{t},{n}\n") for t, n in courbe_l]
    with open("occupation_attaque.csv", "w") as f:
        f.write("t_s,sessions_nettes\n"); [f.write(f"{t},{n}\n") for t, n in courbe_a]
    print("\n== Occupation nette (sessions ouvertes) ==")
    print(f"  Pic legitime : {pic_l}   Pic attaque : {pic_a}")
    print("  Courbes exportees -> occupation_legitime.csv, occupation_attaque.csv")

    th_debit = next(s['theta'] for s in sig if s['nom'] == 'debit')
    d_rank = [s['nom'] for s in sorted(sig, key=lambda x: -x['d'])]
    print("\n== Seuils derives de la mesure ==")
    print(f"  SEUIL_CSR_PAR_SOURCE = {th_debit:.0f} CSR/s      (= mu + 3*sigma mesure)")
    print(f"  Classement mesure des signaux : {' > '.join(d_rank)}")

    print("\n== Poids de conception et verification de l'invariant ==")
    w = POIDS
    top2 = sorted(w.values(), reverse=True)[:2]
    print("  POIDS =", w)
    print(f"  Somme des poids ............. {sum(w.values())}  (score plafonne a 100)")
    print(f"  Poids max ({max(w.values())}) < action ({SEUIL_ACTION}) ...... "
          f"{'OK  -> aucun blocage sur un seul signal' if max(w.values()) < SEUIL_ACTION else 'NON'}")
    print(f"  2 plus forts ({top2[0]}+{top2[1]}={sum(top2)}) >= action ({SEUIL_ACTION}) ... "
          f"{'OK  -> le flood canonique agit' if sum(top2) >= SEUIL_ACTION else 'NON'}")

    print("\n== Budget de faux positifs (paliers) ==")
    fpr = (1 - 0.9987)
    print(f"  Un signal au seuil 3-sigma ... P(faux) ~ {fpr:.4f}  -> SUSPECT ({SEUIL_SUSPECT})")
    print(f"  Deux signaux simultanes ...... P(faux) ~ {fpr**2:.2e}  -> ACTION ({SEUIL_ACTION})")
    print(f"  Maintenu sur 3 cycles ........ P(faux) ~ {fpr**3:.2e}")
    print(f"  CRITIQUE ({SEUIL_CRITIQUE}) aligne sur la saturation d'occupation (85%).")


if __name__ == "__main__":
    main()
