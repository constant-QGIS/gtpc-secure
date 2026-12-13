#!/bin/bash
# attaquer.sh — Lance une attaque GTP-C depuis un conteneur séparé (machine attaquante)
# Usage   : ./attaquer.sh <script> <duree_s> <debit_csr_s>
# Exemple : ./attaquer.sh attack_no_spoof.py 30 60
set -e

SCRIPT="${1:-attack_no_spoof.py}"
DUREE="${2:-30}"
DEBIT="${3:-60}"

IP_ATTAQUANT="172.22.0.200"
IP_SGWC="172.22.0.5"
SCRIPTS_HOTE="$HOME/banc_essai_gtpc"

RESEAU=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' sgwc 2>/dev/null)
if [ -z "$RESEAU" ]; then
  echo "Réseau du cœur introuvable. Le conteneur sgwc tourne-t-il ?"
  exit 1
fi

echo "Réseau du cœur     : $RESEAU"
echo "Machine attaquante : $IP_ATTAQUANT  ->  SGW-C $IP_SGWC"
echo "Scénario           : $SCRIPT (${DUREE}s, ${DEBIT} CSR/s)"
echo "-----------------------------------------------------"

docker run --rm -it \
  --name gtpc_attaquant \
  --network "$RESEAU" --ip "$IP_ATTAQUANT" \
  --cap-add NET_RAW \
  -e GTPC_ATTACK_SOURCE="$IP_ATTAQUANT" \
  -e GTPC_SGWC_IP="$IP_SGWC" \
  -v "$SCRIPTS_HOTE":/attaquant \
  gtpc_attaquant \
  python3 "/attaquant/$SCRIPT" "$DUREE" "$DEBIT"
