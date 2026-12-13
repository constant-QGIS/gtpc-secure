#!/usr/bin/env python3
"""Banc hors-ligne des corrections de la revue 7 (sans Open5GS).
Les tests appellent le VRAI code. Le faux SGW-C et le faux tshark NE prouvent PAS la compatibilite
Open5GS : ils valident la logique (TEID Delete present/nul/absent, F-TEID sur octets, parametres)."""
import os, time, subprocess, tempfile, stat as _stat, textwrap, threading, signal, re, math
import socket as _s
os.environ.setdefault("GEN_IP", "127.0.0.2"); os.environ.setdefault("CIBLE", "127.0.0.1")
from scapy.contrib.gtp_v2 import (GTPHeader, GTPV2CreateSessionResponse,
                                  GTPV2DeleteSessionResponse, IE_Cause, IE_FTEID)
import causes_gtp as cz
import generateur_source as g
import correlation as co

ok = 0; ko = 0
def check(nom, cond):
    global ok, ko
    if cond: ok += 1; print("  OK   %s" % nom)
    else: ko += 1; print("  ECHEC %s" % nom)

CAMP = os.path.dirname(os.path.abspath(__file__)); CIBLE = g.CIBLE; PORT = g.PORT
def fteid(teid=0xABCD, interface=11, ipv4="1.2.3.4", instance=0, longueur_ok=True, ipv4_present=1):
    return {"teid": teid, "interface": interface, "ipv4_present": ipv4_present, "ipv6_present": 0,
            "instance": instance, "ipv4": ipv4, "longueur_ok": longueur_ok}

def resp_create(seq, cause=None, teid=None, hdr_teid=0, interface=11):
    ies = []
    if cause is not None: ies.append(IE_Cause(Cause=cause))
    if teid is not None:
        ies.append(IE_FTEID(ietype=87, instance=0, ipv4_present=1, InterfaceType=interface,
                            GRE_Key=teid, ipv4="172.22.0.5"))
    return bytes(GTPHeader(gtp_type=33, teid=hdr_teid, seq=seq) / GTPV2CreateSessionResponse(IE_list=ies))

def resp_delete(seq, cause, hdr_teid=0, present=True):
    h = GTPHeader(gtp_type=37, seq=seq, teid=hdr_teid) if present else GTPHeader(gtp_type=37, seq=seq, T=0)
    return bytes(h / GTPV2DeleteSessionResponse(IE_list=[IE_Cause(Cause=cause)]))

print("== causes_gtp : tables par message (P1-2), reponse sans cause ==")
check("csr 16 acceptation", cz.classer_cause_csr(16) == "acceptation")
check("csr 200 non repertoriee", cz.classer_cause_csr(200) == "cause_non_repertoriee")
check("suppr 64 deja_absent", cz.classer_suppression(64) == "contexte_deja_absent")
check("suppr None -> reponse_sans_cause (pas timeout)", cz.classer_suppression(None) == "reponse_sans_cause")
check("diag csr 73 ressources", cz.categorie_diagnostic(73, "csr") == "ressources")
check("diag csr 200 non_repertoriee", cz.categorie_diagnostic(200, "csr") == "non_repertoriee")
check("diag delete 64 contexte_absent", cz.categorie_diagnostic(64, "delete") == "contexte_absent")
check("diag message inconnu signale", cz.categorie_diagnostic(16, "autre") == "message_inconnu")

print("== generateur : F-TEID valide sur octets (P1 §3.2) ==")
check("F-TEID valide", g.valider_fteid(fteid()) is True)
check("teid=0 invalide", g.valider_fteid(fteid(teid=0)) is False)
check("teid booleen invalide", g.valider_fteid(fteid(teid=True)) is False)
check("interface!=11 invalide", g.valider_fteid(fteid(interface=7)) is False)
check("ipv4 absente invalide", g.valider_fteid(fteid(ipv4=None)) is False)
check("longueur incompatible invalide", g.valider_fteid(fteid(longueur_ok=False)) is False)
check("None invalide", g.valider_fteid(None) is False)
# F-TEID tronque dans les OCTETS (drapeau IPv4 mais longueur insuffisante)
raw = bytes([87, 0, 5, 0, 0x8b, 0, 0, 0xAB, 0xCD])    # type 87, len=5, flags v4+iface11, teid, PAS d'IPv4
d = g.extraire_fteid(raw)
check("F-TEID tronque: longueur_ok False, ipv4 None", d is not None and d["longueur_ok"] is False and d["ipv4"] is None)
check("F-TEID tronque: rejete par valider_fteid", g.valider_fteid(d) is False)

print("== generateur : machine a etats verrouillee + retours verifies (P1 §3.7) ==")
def neuf(etat=g.CREATION_EN_ATTENTE):
    t = g.creer_transaction_test(); t["etat"] = etat; return t
from collections import Counter as _C
comp = _C()
check("CREATION->ACTIF autorisee", g.transitionner(neuf(), g.ACTIF_CONFIRME, "x") is True)
check("ACTIF->SUPPRESSION_EN_ATTENTE autorisee", g.transitionner(neuf(g.ACTIF_CONFIRME), g.SUPPRESSION_EN_ATTENTE, "x") is True)
check("CREATION->LIBRE interdite", g.transitionner(neuf(), g.LIBRE, "x", comp) is False)
check("ACTIF->CREATION interdite", g.transitionner(neuf(g.ACTIF_CONFIRME), g.CREATION_EN_ATTENTE, "x", comp) is False)
check("SUPPRESSION_CONFIRMEE->ACTIF interdite", g.transitionner(neuf(g.SUPPRESSION_CONFIRMEE), g.ACTIF_CONFIRME, "x", comp) is False)
check("INCERTAIN->LIBRE interdite", g.transitionner(neuf(g.INCERTAIN), g.LIBRE, "x", comp) is False)
check("transitions illegales comptees", comp["transition_illegale"] == 4)
# donnees metier non ecrites si transition refusee (depuis un etat terminal)
t = neuf(g.REJET_RECONNU); g.traiter_reponse_csr(t, 16, t["teid_mme"], fteid())
check("pas d'ecriture sgw_teid si transition refusee", t["etat"] == g.REJET_RECONNU and t["sgw_teid"] is None)

print("== generateur : traiter_reponse_csr REELLE ==")
t = g.creer_transaction_test(); g.appliquer_timeout(t, t["t"] + 100.0)
check("timeout -> INCERTAIN non reservable", t["etat"] == g.INCERTAIN and t["imsi_reservable"] is False)
t = g.creer_transaction_test(0, 0x111); g.traiter_reponse_csr(t, 16, 0, fteid())
check("hdr TEID nul -> REPONSE_INCOHERENTE", t["etat"] == g.REPONSE_INCOHERENTE)
t = g.creer_transaction_test(0, 0x111); g.traiter_reponse_csr(t, 16, 0x111, None, hdr_present=False)
check("hdr TEID absent -> REPONSE_INCOHERENTE", t["etat"] == g.REPONSE_INCOHERENTE)
t = g.creer_transaction_test(0, 0x111); g.traiter_reponse_csr(t, 16, 0x111, fteid(teid=0xABCD))
check("accept + F-TEID valide -> ACTIF_CONFIRME", t["etat"] == g.ACTIF_CONFIRME and t["sgw_teid"] == 0xABCD)
t = g.creer_transaction_test(0, 0x111); g.traiter_reponse_csr(t, 16, 0x111, fteid(teid=0))
check("accept + F-TEID nul -> ACCEPTE_SANS_TEID", t["etat"] == g.ACCEPTE_SANS_TEID)
t = g.creer_transaction_test(0, 0x111); g.traiter_reponse_csr(t, 73, 0x111, None)
check("rejet reconnu -> REJET_RECONNU reservable", t["etat"] == g.REJET_RECONNU and t["imsi_reservable"] is True)

print("== generateur : allocation bornee (P1 §3.6) ==")
check("saute les valeurs en usage", g.prochaine_valeur(0, 0xFFFFFF, {1, 2}) == 3)
check("jamais zero au rebouclage", g.prochaine_valeur(0xFFFFFF, 0xFFFFFF, set()) == 1)
try:
    g.prochaine_valeur(0, 0x7, {1, 2, 3, 4, 5, 6, 7}); check("espace quasi plein -> exception", False)
except RuntimeError:
    check("espace quasi plein -> exception", True)

print("== generateur : validation des parametres durcie (P1 §3.5) ==")
base = {"OCC_CENTRE": 10, "POOL": 60, "IMSI_ALLOC": 500, "IMSI_OFFSET": 0, "TEID_BASE": 0x100000,
        "DEBIT_CSR": 0.0, "PENDING_TIMEOUT": 4.0, "RECUP_SECONDES": 8.0, "MAX_PAR_PAS": 20,
        "GEN_IP": "127.0.0.2", "CIBLE": "127.0.0.1", "erreurs_env": []}
def kop(mod):
    p = dict(base); p.update(mod); return g.valider_parametres(p)[0] is False
check("parametres valides", g.valider_parametres(dict(base))[0] is True)
check("MAX_PAR_PAS<=0 refuse", kop({"MAX_PAR_PAS": 0}))
check("IMSI_ALLOC<=0 refuse (pas de defaut silencieux)", kop({"IMSI_ALLOC": 0}))
check("plage IMSI debordante refuse", kop({"IMSI_OFFSET": 99999999}))
check("DEBIT NaN refuse", kop({"DEBIT_CSR": float("nan")}))
check("PENDING Inf refuse", kop({"PENDING_TIMEOUT": float("inf")}))
check("GEN_IP invalide refuse", kop({"GEN_IP": "999.1"}))
check("erreurs_env refuse", kop({"erreurs_env": ["POOL"]}))

print("== generateur : primitives + extraction F-TEID + reponse tronquee ==")
check("CSR gtp_type=32 + F-TEID patche", g.octets_create("001010010000001", 0x111, 7, "172.22.0.200")[1] == 32)
g.creations_recues.clear(); g.err.clear()
g.on_message(resp_create(21, 16, 0xABCD, hdr_teid=0x111), (CIBLE, PORT))
fd = g.creations_recues[21][0]
check("on_message extrait F-TEID valide + hdr_present", g.valider_fteid(fd) and g.creations_recues[21][3] is True)
g.err.clear(); g.on_message(resp_create(41, 16, 1, hdr_teid=1), ("10.0.0.9", PORT))
check("reponse hors pair ignoree", 41 not in g.creations_recues and g.err["hors_pair"] == 1)

print("== planifier_envois : debit negatif refuse (P1 §3.5) ==")
check("debit negatif -> 0 envoi", g.planifier_envois(0.0, -1.0, 0.5, 100, 20)[0] == 0)
check("debit 0 -> libre (max)", g.planifier_envois(0.0, 0.0, 0.5, 100, 20)[0] == 20)
cr = 0.0; e = []
for _ in range(4):
    n, cr = g.planifier_envois(cr, 1.0, 0.5, 100, 20); e.append(n)
check("debit 1/s fractionnaire (2 sur 4 pas)", sum(e) == 2)

print("== correlation (inchangee) : ambiguite bornee, N/A, closes ==")
c = co.Correlateur(3.0, 10.0); c.note_csr("1","2","100","2123","9", 0.0); c.note_reponse("2","1","2123","100","9", 16, 5.0)
check("tardive appariee+tardive", c.indicateurs(5.1)["apparies"] == 1 and c.indicateurs(5.1)["tardives"] == 1)
c = co.Correlateur(3.0, 10.0); c.note_csr("1","2","100","2123","9", 0.0); c.expirer(11.0)
c.note_csr("1","2","100","2123","9", 11.0); c.note_reponse("2","1","2123","100","9", 16, 12.0)
check("reuse apres abandon: ambigue", c.indicateurs(12.0)["ambigues"] >= 1 and c.indicateurs(12.0)["apparies"] == 0)
c = co.Correlateur(3.0, 10.0); c.note_csr("1","2","100","2123","7", 0.0)
check("taux_sans_reponse N/A", c.indicateurs(0.1)["taux_sans_reponse"] is None)

print("== lecture PCAP via FAUX tshark (prouve -r + -Y ; NON representatif d'Open5GS) ==")
d = tempfile.mkdtemp(); fake = os.path.join(d, "tshark")
with open(fake, "w") as fh:
    fh.write(textwrap.dedent('''\
        #!/usr/bin/env python3
        import sys
        a=sys.argv[1:]
        if "-r" in a and "-f" in a: sys.stderr.write("tshark: -f with -r\\n"); sys.exit(2)
        fields=[a[i+1] for i in range(len(a)) if a[i]=="-e"]
        rows=[
          {"frame.time_epoch":"1.0","ip.src":"10.0.0.1","ip.dst":"10.0.0.5","udp.srcport":"5000","udp.dstport":"2123","gtpv2.message_type":"32","gtpv2.seq":"100","gtpv2.cause":""},
          {"frame.time_epoch":"1.1","ip.src":"10.0.0.5","ip.dst":"10.0.0.1","udp.srcport":"2123","udp.dstport":"5000","gtpv2.message_type":"33","gtpv2.seq":"100","gtpv2.cause":"16"},
          {"frame.time_epoch":"2.1","ip.src":"10.0.0.5","ip.dst":"10.0.0.1","udp.srcport":"2123","udp.dstport":"5000","gtpv2.message_type":"33","gtpv2.seq":"101","gtpv2.cause":"73"},
        ]
        for r in rows: sys.stdout.write("\\t".join(r.get(f,"") for f in fields)+"\\n")
    '''))
os.chmod(fake, os.stat(fake).st_mode | _stat.S_IEXEC)
open(os.path.join(d, "x.pcap"), "wb").write(b"\\xd4\\xc3\\xb2\\xa1")
envp = dict(os.environ); envp["PATH"] = d + ":" + envp["PATH"]
r1 = subprocess.run(["python3", os.path.join(CAMP, "correlation.py"), "--pcap", os.path.join(d, "x.pcap")], env=envp, capture_output=True, text=True)
check("[simule] correlation.py --pcap OK", r1.returncode == 0 and "acceptées" in r1.stdout)
r2 = subprocess.run(["python3", os.path.join(CAMP, "analyse_causes.py"), "--pcap", os.path.join(d, "x.pcap")], env=envp, capture_output=True, text=True)
check("[simule] analyse_causes.py --pcap OK (ressources)", r2.returncode == 0 and "RESSOURCES" in r2.stdout.upper())

print("== controles REELS de lancer_campagne.sh ==")
def lc(*a):
    return subprocess.run(["bash", os.path.join(CAMP, "lancer_campagne.sh")] + list(a), capture_output=True, text=True)
check("N invalide refuse", lc("start","10","0").returncode != 0)
check("pool/source > PAR_SOURCE refuse", "> 500" in lc("start","500","1").stdout)

print("== fonctionnels : faux SGW-C (NON representatif d'Open5GS) ==")
def req_teid(data):
    p = GTPHeader(data); raw = bytes(p.payload)
    for t, off, ln in g.walk(raw):
        if t == 87:
            return int.from_bytes(raw[off+1:off+5], "big")
    return 0
def faux_sgwc(stop, delay=0.0, mode="echo", fteid_mode="valide", del_cause=16, del_teid="mme", seconde=None):
    # mp : TEID SGW-C (du F-TEID de la reponse) -> TEID MME (du Sender F-TEID de la requete).
    # La Delete Session Response (SGW-C -> MME) doit porter le TEID MME dans son en-tete.
    srv = _s.socket(_s.AF_INET, _s.SOCK_DGRAM); srv.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 2123)); srv.settimeout(0.3); tc = [0xABCD0000]; mp = {}
    def boucle():
        while not stop.is_set():
            try: data, addr = srv.recvfrom(65535)
            except _s.timeout: continue
            except OSError: break
            try: p = GTPHeader(data)
            except Exception: continue
            if p.gtp_type == 32:
                tc[0] += 1; seq = p.seq; rt = req_teid(data); sgw = tc[0]; mp[sgw] = rt
                h = rt if mode == "echo" else (0xDEADBEEF if mode == "wrong" else 0)
                ft = sgw if fteid_mode == "valide" else None
                if seconde == "rejet_puis_accept":
                    try: srv.sendto(resp_create(seq, 73, None, hdr_teid=h), addr)
                    except OSError: pass
                    def rep2(seq=seq, teid=sgw, h=h):
                        time.sleep(1.2)
                        try: srv.sendto(resp_create(seq, 16, teid, hdr_teid=h), addr)
                        except OSError: pass
                    threading.Thread(target=rep2, daemon=True).start()
                else:
                    def rep(seq=seq, teid=ft, h=h):
                        time.sleep(delay)
                        try: srv.sendto(resp_create(seq, 16, teid, hdr_teid=h), addr)
                        except OSError: pass
                    threading.Thread(target=rep, daemon=True).start()
            elif p.gtp_type == 36:
                teid_mme = mp.get(p.teid, 0)                   # TEID MME associe au contexte supprime
                if del_teid == "mme": ht, pres = teid_mme, True      # correct (S11)
                elif del_teid == "sgw": ht, pres = p.teid, True      # erreur : TEID SGW-C -> incoherent
                elif del_teid == "nul": ht, pres = 0, True
                elif del_teid == "absent": ht, pres = 0, False
                else: ht, pres = 0xBADBAD, True
                try: srv.sendto(resp_delete(p.seq, del_cause, hdr_teid=ht, present=pres), addr)
                except OSError: pass
        srv.close()
    threading.Thread(target=boucle, daemon=True).start()

def run_gen(extra, sigterm_apres, timeout=40):
    e = dict(os.environ); e.update({"GEN_IP":"127.0.0.2","CIBLE":"127.0.0.1","IMSI_OFFSET":"0","IMSI_ALLOC":"10","POOL":"10","TEID_BASE":"0x200000"}); e.update(extra)
    p = subprocess.Popen(["python3", os.path.join(CAMP, "generateur_source.py")], env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(sigterm_apres); p.send_signal(signal.SIGTERM)
    out, _ = p.communicate(timeout=timeout); return out
def getn(out, label):
    m = re.search(re.escape(label) + r"\s*[:=]\s*(\d+)", out); return int(m.group(1)) if m else -1
def nett(out):
    m = re.search(r"Nettoyage complet\s*:\s*(OUI|NON)", out); return m.group(1) if m else "?"

st = threading.Event(); faux_sgwc(st, 0.0, "echo", "valide")
o = run_gen({"OCC_CENTRE":"3"}, 3.0); st.set(); time.sleep(0.3)
check("echo: suppressions confirmees=3, nettoyage OUI", getn(o, "Suppressions confirmees") == 3 and nett(o) == "OUI")
st = threading.Event(); faux_sgwc(st, 0.0, "wrong", "valide")
o = run_gen({"OCC_CENTRE":"2"}, 3.0); st.set(); time.sleep(0.3)
check("hdr TEID faux: residuels>0, NON", getn(o, "Suppressions confirmees") == 0 and nett(o) == "NON")
st = threading.Event(); faux_sgwc(st, 0.0, "echo", "sans")
o = run_gen({"OCC_CENTRE":"2"}, 3.0); st.set(); time.sleep(0.3)
check("F-TEID absent: ACCEPTE_SANS_TEID residuel, NON", getn(o, "Contextes residuels") >= 1 and nett(o) == "NON")
# P1 §3.1 : Delete Cause 64 + TEID present-et-nul -> deja absent (OUI)
st = threading.Event(); faux_sgwc(st, 0.0, "echo", "valide", del_cause=64, del_teid="nul")
o = run_gen({"OCC_CENTRE":"2"}, 3.0); st.set(); time.sleep(0.3)
check("Delete 64 + TEID nul: deja absents>=1, OUI", getn(o, "Contextes deja absents") >= 1 and nett(o) == "OUI")
# negatif : Delete Cause 64 + TEID ABSENT -> non acceptable -> residuel, NON
st = threading.Event(); faux_sgwc(st, 0.0, "echo", "valide", del_cause=64, del_teid="absent")
o = run_gen({"OCC_CENTRE":"2","RECUP_SECONDES":"3"}, 3.0); st.set(); time.sleep(0.3)
check("Delete 64 + TEID ABSENT: non confirme, residuels>0, NON", getn(o, "Contextes deja absents") == 0 and getn(o, "Contextes residuels") >= 1 and nett(o) == "NON")
# negatif : Delete Cause 16 + TEID nul inattendu -> mismatch -> residuel, NON
st = threading.Event(); faux_sgwc(st, 0.0, "echo", "valide", del_cause=16, del_teid="nul")
o = run_gen({"OCC_CENTRE":"2","RECUP_SECONDES":"3"}, 3.0); st.set(); time.sleep(0.3)
check("Delete 16 + TEID nul inattendu: 0 confirmee, NON", getn(o, "Suppressions confirmees") == 0 and nett(o) == "NON")
# P0 revue : Delete Cause 16 avec le TEID du SGW-C (au lieu du TEID MME) -> incoherent, non confirme
st = threading.Event(); faux_sgwc(st, 0.0, "echo", "valide", del_cause=16, del_teid="sgw")
o = run_gen({"OCC_CENTRE":"2","RECUP_SECONDES":"3"}, 3.0); st.set(); time.sleep(0.3)
check("Delete 16 + TEID SGW-C: incoherent, 0 confirmee, NON", getn(o, "Suppressions confirmees") == 0 and nett(o) == "NON")
# reponse tardive apres INCERTAIN
st = threading.Event(); faux_sgwc(st, 2.5, "echo", "valide")
o = run_gen({"OCC_CENTRE":"2","PENDING_TIMEOUT":"0.5","RECUP_SECONDES":"8"}, 1.5); st.set(); time.sleep(0.3)
check("tardive apres INCERTAIN: OUI", nett(o) == "OUI" and getn(o, "Suppressions confirmees") >= 1)
# contradiction apres cloture
st = threading.Event(); faux_sgwc(st, 0.0, "echo", "valide", seconde="rejet_puis_accept")
o = run_gen({"OCC_CENTRE":"1"}, 4.0); st.set(); time.sleep(0.3)
check("contradiction apres cloture comptee", getn(o, "reponse_apres_cloture") >= 1 and getn(o, "reponse_contradictoire") >= 1)

print("== revue 8 : verifier_teid_reponse strict (types) ==")
check("TEID entier egal", g.verifier_teid_reponse(0x111, 0x111) is True)
check("hdr TEID nul != attendu", g.verifier_teid_reponse(0, 0x111) is False)
check("TEID booleen refuse", g.verifier_teid_reponse(True, 0x111) is False)
check("TEID flottant refuse", g.verifier_teid_reponse(1.0, 0x111) is False)
check("TEID chaine refuse", g.verifier_teid_reponse("273", 0x111) is False)
check("hdr > 32 bits refuse", g.verifier_teid_reponse(0x1_0000_0000, 0x111) is False)
check("attendu nul refuse", g.verifier_teid_reponse(0x111, 0) is False)

print("== revue 8 : F-TEID (types, IPv4, longueur exacte, IPv6-seul) ==")
check("F-TEID valide", g.valider_fteid(fteid()) is True)
check("IPv4 invalide (forme) refusee", g.valider_fteid(fteid(ipv4="999.1")) is False)
check("IPv4 None refusee", g.valider_fteid(fteid(ipv4=None)) is False)
check("teid booleen refuse", g.valider_fteid(fteid(teid=True)) is False)
check("interface != 11 refusee", g.valider_fteid(fteid(interface=7)) is False)
check("IPv6-seul (ipv4_present=0) refuse", g.valider_fteid(fteid(ipv4_present=0)) is False)
raw_court = bytes([87, 0, 5, 0, 0x8b, 0, 0, 0xAB, 0xCD])                      # v4 annonce, pas d'IPv4
dc = g.extraire_fteid(raw_court)
check("longueur trop courte: longueur_ok False, rejete", dc["longueur_ok"] is False and g.valider_fteid(dc) is False)
raw_long = bytes([87, 0, 10, 0, 0x8b, 0, 0, 0xAB, 0xCD, 1, 2, 3, 4, 0xFF])    # 1 octet de trop
dl = g.extraire_fteid(raw_long)
check("longueur > besoin: longueur_ok False, rejete", dl["longueur_ok"] is False and g.valider_fteid(dl) is False)

print("== revue 8 : parametres (types entiers/reels) ==")
check("OCC entier remplace par float refuse", kop({"OCC_CENTRE": 10.0}))
check("OCC booleen refuse", kop({"OCC_CENTRE": True}))
check("DEBIT chaine refuse", kop({"DEBIT_CSR": "0"}))

print("== revue 8 : walk() octets residuels + on_message doublons ==")
g.err.clear()
g.walk(bytes([2, 0, 1, 0, 16, 0xFF]))        # un IE Cause complet (len=1) + 1 octet residuel
check("octets residuels comptes", g.err["ie_residuelle"] == 1)
g.creations_recues.clear(); g.suppressions_recues.clear(); g.err.clear()
g.on_message(resp_create(300, 16, 0xABCD, hdr_teid=0x111), (CIBLE, PORT))
g.on_message(resp_create(300, 16, 0x1234, hdr_teid=0x111), (CIBLE, PORT))   # meme seq -> doublon
check("CSR dupliquee: 1ere conservee, doublon compte", g.creations_recues[300][0]["teid"] == 0xABCD and g.err["csr_reponse_dupliquee"] == 1)
g.on_message(resp_delete(300, 16, hdr_teid=0x111), (CIBLE, PORT))
g.on_message(resp_delete(300, 16, hdr_teid=0x111), (CIBLE, PORT))
check("Delete dupliquee comptee", g.err["delete_reponse_dupliquee"] == 1)

print("== revue 8 : fonctionnels supplementaires (faux SGW-C) ==")
# CSR dupliquee PENDANT suppression : serveur envoie une 2e CSR acceptee apres le 1er accept
def faux_sgwc_csr_dup(stop):
    srv = _s.socket(_s.AF_INET, _s.SOCK_DGRAM); srv.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 2123)); srv.settimeout(0.3); tc = [0xABCD0000]; mp = {}
    def boucle():
        while not stop.is_set():
            try: data, addr = srv.recvfrom(65535)
            except _s.timeout: continue
            except OSError: break
            try: p = GTPHeader(data)
            except Exception: continue
            if p.gtp_type == 32:
                tc[0] += 1; seq = p.seq; rt = req_teid(data); teid = tc[0]; mp[teid] = rt
                try: srv.sendto(resp_create(seq, 16, teid, hdr_teid=rt), addr)
                except OSError: pass
                def rep2(seq=seq, teid=teid, rt=rt):
                    time.sleep(1.0)                                   # CSR repetee pendant la suppression
                    try: srv.sendto(resp_create(seq, 16, teid, hdr_teid=rt), addr)
                    except OSError: pass
                threading.Thread(target=rep2, daemon=True).start()
            elif p.gtp_type == 36:
                def repd(seq=p.seq, ht=mp.get(p.teid, 0)):          # Delete Response -> TEID MME
                    time.sleep(1.5)                                   # retarde le Delete Response
                    try: srv.sendto(resp_delete(seq, 16, hdr_teid=ht), addr)
                    except OSError: pass
                threading.Thread(target=repd, daemon=True).start()
        srv.close()
    threading.Thread(target=boucle, daemon=True).start()
st = threading.Event(); faux_sgwc_csr_dup(st)
o = run_gen({"OCC_CENTRE": "1"}, 3.0); st.set(); time.sleep(0.3)
check("CSR pendant suppression journalisee (non rattachee)", getn(o, "csr_reponse_pendant_suppression") >= 1 and nett(o) == "OUI")

print("\nRESULTAT : %d OK / %d ECHEC" % (ok, ko))
raise SystemExit(0 if ko == 0 else 1)
