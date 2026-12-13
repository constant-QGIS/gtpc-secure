#!/usr/bin/env bash
# GTPC Secure — collecte des mesures d'une fenetre. v2 (corrections revue).
# Fenetre commune (meme debut/fin) pour capture et journaux ; mesures manquantes signalees
# explicitement (un fichier vide != occupation nulle) ; horodatages sur les echantillons.
# Lecture seule ; aucune action sur le coeur.
#   ./collecte.sh <duree_s> <etiquette>
set -euo pipefail
GUARD="$HOME/docker_open5gs/gtpc_guard"; BANC="$HOME/banc_essai_gtpc"
IFACE="$(cd "$GUARD" && python3 -c 'import config;print(config.INTERFACE)')"
[ -n "$IFACE" ] || { echo "ERREUR: interface de capture indeterminee (config.INTERFACE vide)"; exit 1; }
D="${1:-30}"; TAG="${2:-mesure}"; OUT="$HOME/mesures/${TAG}_$(date +%F_%H%M%S)"; mkdir -p "$OUT"
echo "Mesure '$TAG' | interface=$IFACE | duree=${D}s -> $OUT"

T_DEBUT="$(date +%s)"
echo "debut_epoch=$T_DEBUT duree=$D interface=$IFACE" > "$OUT/fenetre.txt"

# CPU/RAM horodates (toutes les 5 s) en tache de fond, bornes a la fenetre
( fin=$(( $(date +%s) + D )); while [ "$(date +%s)" -lt "$fin" ]; do
    echo "== $(date +%H:%M:%S) =="; docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' \
      mongo hss mme sgwc sgwu pcrf smf upf; sleep 5; done ) > "$OUT/cpu_ram.txt" 2>&1 &
STATS_PID=$!

# capture sur EXACTEMENT la fenetre D (tshark borne lui-meme la duree -> code retour exploitable)
# P1-17 : horodatages EFFECTIFS de la capture (distincts du debut de fenetre/journaux).
T_CAP_DEBUT="$(date +%s)"
RC=0
sudo tshark -i "$IFACE" -f "udp port 2123" -a "duration:$D" -w "$OUT/capture.pcap" 2>"$OUT/capture.stderr" || RC=$?
T_CAP_FIN="$(date +%s)"
wait "$STATS_PID" 2>/dev/null || true
T_FIN="$(date +%s)"
{ echo "fin_epoch=$T_FIN"; echo "capture_debut_epoch=$T_CAP_DEBUT"; echo "capture_fin_epoch=$T_CAP_FIN";
  echo "decalage_debut_capture_vs_fenetre_s=$((T_CAP_DEBUT - T_DEBUT))"; } >> "$OUT/fenetre.txt"

# P1-16 : lecture tshark avec son PROPRE code retour -> distinguer ECHOUEE / ILLISIBLE / VIDE.
# Une erreur de lecture n'est JAMAIS transformee en capture vide.
TAILLE=$(stat -c%s "$OUT/capture.pcap" 2>/dev/null || echo 0)
LRC=0
sudo tshark -r "$OUT/capture.pcap" -c 1 >/dev/null 2>"$OUT/read.stderr" || LRC=$?
NB=0
[ "$LRC" -eq 0 ] && NB=$(sudo tshark -r "$OUT/capture.pcap" 2>/dev/null | wc -l || true)
if [ "$RC" -ne 0 ]; then ETAT_CAP="ECHOUEE"
elif [ "$LRC" -ne 0 ]; then ETAT_CAP="ILLISIBLE"
elif [ "$TAILLE" -le 24 ] || [ "$NB" -eq 0 ]; then ETAT_CAP="VIDE"
else ETAT_CAP="EXPLOITABLE"; fi
{ echo "code_retour_capture=$RC"; echo "code_retour_lecture=$LRC"; echo "taille_octets=$TAILLE";
  echo "trames=$NB"; echo "etat=$ETAT_CAP"; } > "$OUT/capture_etat.txt"
echo "Capture : etat=$ETAT_CAP (capture_rc=$RC, lecture_rc=$LRC, ${TAILLE} o, ${NB} trames)"
[ -s "$OUT/capture.stderr" ] && { echo "  stderr capture :"; sed 's/^/    /' "$OUT/capture.stderr"; }

# P1-18 : occupation sur la MEME fenetre (bornes absolues). C'est un MAXIMUM OBSERVE dans les
# evenements de journalisation, PAS une mesure garantie de l'occupation maximale reelle.
occ="$(docker logs --since "$T_DEBUT" --until "$T_FIN" sgwc 2>&1 | grep -oE "SGWC-Sessions is now [0-9]+" | awk '{print $NF}' | sort -n | tail -1 || true)"
if [ -n "$occ" ]; then
  echo "contextes_max_journaux=$occ  (MAX OBSERVE dans les evenements 'SGWC-Sessions is now', non" > "$OUT/occ_max.txt"
  echo "  garanti : a comparer a une mesure independante ; semantique a valider sur Open5GS v2.8.0)" >> "$OUT/occ_max.txt"
else
  echo "contextes_max_journaux=INDISPONIBLE (aucun evenement SGWC-Sessions sur [$T_DEBUT,$T_FIN] ;" > "$OUT/occ_max.txt"
  echo "  l'absence d'evenement n'implique PAS une occupation nulle)" >> "$OUT/occ_max.txt"
fi
cat "$OUT/occ_max.txt"

# analyses hors-ligne sur la capture (lecture seule), seulement si EXPLOITABLE
if [ "$ETAT_CAP" = "EXPLOITABLE" ]; then
  # P1-10 : bornes temporelles des TRAMES reellement presentes dans le PCAP (vs fenetre/capture)
  FT_PREM="$(sudo tshark -r "$OUT/capture.pcap" -T fields -e frame.time_epoch 2>/dev/null | head -1 || true)"
  FT_DERN="$(sudo tshark -r "$OUT/capture.pcap" -T fields -e frame.time_epoch 2>/dev/null | tail -1 || true)"
  { echo "premiere_trame_epoch=${FT_PREM:-NA}"; echo "derniere_trame_epoch=${FT_DERN:-NA}";
    echo "ecart_fenetre_vs_capture_s=$((T_CAP_DEBUT - T_DEBUT))"; } >> "$OUT/fenetre.txt"
  # P1-2 : on transmet la FIN REELLE de capture au correlateur (echeances calculees sur cette borne)
  sudo python3 "$GUARD/correlation.py" --pcap "$OUT/capture.pcap" --fin "$T_CAP_FIN" | tee "$OUT/correlation.txt"
  sudo python3 "$BANC/analyse_causes.py" --pcap "$OUT/capture.pcap" | tee "$OUT/causes.txt"
elif [ "$ETAT_CAP" = "VIDE" ]; then
  echo "ATTENTION: capture VIDE (0 trame) -> verifier interface ($IFACE), filtre et sens de capture." \
       "Ne PAS conclure a une absence de trafic." | tee "$OUT/correlation.txt"
else
  echo "ERREUR: capture $ETAT_CAP (capture_rc=$RC, lecture_rc=$LRC) -> voir capture.stderr / read.stderr." \
       "Aucune analyse produite (une erreur de lecture n'est pas une capture vide)." | tee "$OUT/correlation.txt"
fi
echo "----"; echo "Mesures dans $OUT :"; ls -1 "$OUT"
