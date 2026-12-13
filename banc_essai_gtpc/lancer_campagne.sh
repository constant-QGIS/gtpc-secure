#!/usr/bin/env bash
# GTPC Secure — lance N sources pour un palier de contextes simultanes. v3 (revue 3).
# - Repartit EXACTEMENT le palier (quotient+reste) ; plages IMSI DISJOINTES et dans la plage
#   provisionnee (0-based cote generateur) ; refuse si une source deborderait sa plage (P1-2).
# - Alias verifies sur le BRIDGE du SGW-C (P1-7) ; adresse du SGW-C resolue sur ce reseau.
# - Verifie le DEMARRAGE REEL de chaque source (P1-8) ; identite de processus renforcee (P1-9).
# - Debit agrege configurable, reparti entre les sources (P1-12).
#   ./lancer_campagne.sh start <palier> <N> [debit_agrege_CSR_par_s]
#   ./lancer_campagne.sh stop
#   ./lancer_campagne.sh etat
set -euo pipefail
GEN="$(cd "$(dirname "$0")" && pwd)/generateur_source.py"
SOUS="172.22.0"; BASE_HOTE=200; IFACE_ALIAS_MAX=20
IMSI_POOL=5000; IMSI_BASE0=10000000; PAR_SOURCE=500; MARGE_POOL=50   # plages IMSI disjointes par source
SGWC_CONT="sgwc"
RUNDIR="$HOME/campagne_run"; PIDDIR="$RUNDIR/pids"; CAMPFILE="$RUNDIR/camp_id"
IFACE_BRIDGE=""   # resolu dans start()

# --- resolution reseau (le bon bridge du SGW-C, pas une concat multi-reseaux) ---
reseaux_sgwc(){ docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "$SGWC_CONT" 2>/dev/null; }
net_subnet(){ docker network inspect "$1" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null; }
net_iface(){ local id; id="$(docker network inspect "$1" --format '{{.Id}}' 2>/dev/null)"; echo "br-${id:0:12}"; }
reseau_campagne(){ local n s; while read -r n; do [ -n "$n" ] || continue
    s="$(net_subnet "$n")"; case "$s" in "${SOUS}."*) echo "$n"; return 0;; esac; done < <(reseaux_sgwc); return 1; }
sgwc_ip(){ docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$v.IPAddress}}{{"\n"}}{{end}}' "$SGWC_CONT" 2>/dev/null \
  | grep -E "^${SOUS}\." | head -1; }
alias_present(){ [ -n "$IFACE_BRIDGE" ] && ip -o -4 addr show dev "$IFACE_BRIDGE" 2>/dev/null | grep -q " ${1}/"; }

# --- identite de processus (P1-9) : chemin absolu du script ET identifiant de campagne ---
est_notre(){ local pid="$1"; [ -r "/proc/$pid/cmdline" ] || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q -- "$GEN" || return 1
  if [ -f "$CAMPFILE" ] && [ -r "/proc/$pid/environ" ]; then
    grep -qz "GTPC_CAMP=$(cat "$CAMPFILE")" "/proc/$pid/environ" 2>/dev/null; return $?
  fi; return 0; }
campagne_active(){ [ -d "$PIDDIR" ] || return 1
  for f in "$PIDDIR"/*.pid; do [ -e "$f" ] || continue; local pid; pid="$(cat "$f" 2>/dev/null)"
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && est_notre "$pid" && return 0; done; return 1; }
purger_morts(){ [ -d "$PIDDIR" ] || return 0
  for f in "$PIDDIR"/*.pid; do [ -e "$f" ] || continue; local pid; pid="$(cat "$f" 2>/dev/null)"
    { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && est_notre "$pid"; } || rm -f "$f"; done; }

start(){ local palier="$1" n="$2" debit_ag="${3:-0}"
  [[ "$palier" =~ ^[0-9]+$ && "$n" =~ ^[0-9]+$ ]] || { echo "ERREUR: palier et N numeriques"; exit 1; }
  [ "$n" -ge 1 ] && [ "$n" -le "$IFACE_ALIAS_MAX" ] || { echo "ERREUR: N entre 1 et $IFACE_ALIAS_MAX"; exit 1; }
  [ "$((n*PAR_SOURCE))" -le "$IMSI_POOL" ] || { echo "ERREUR: $n x $PAR_SOURCE IMSI > pool provisionne $IMSI_POOL"; exit 1; }
  # P1-2 : la plage utilisee par CHAQUE source (occ max + marge) doit tenir dans PAR_SOURCE
  local q=$((palier / n)) r=$((palier % n)); local occ_max=$q; [ "$r" -gt 0 ] && occ_max=$((q+1))
  local pool_src=$((occ_max + MARGE_POOL))
  [ "$pool_src" -le "$PAR_SOURCE" ] || { echo "ERREUR: pool/source=$pool_src > $PAR_SOURCE alloues. Augmenter N."; exit 1; }

  mkdir -p "$PIDDIR"
  campagne_active && { echo "ERREUR: campagne deja active (voir '$0 etat'). Faire '$0 stop' d'abord."; exit 1; }
  purger_morts

  local net; net="$(reseau_campagne)" || { echo "ERREUR: reseau ${SOUS}.0/24 du SGW-C introuvable"; exit 1; }
  IFACE_BRIDGE="$(net_iface "$net")"
  ip link show "$IFACE_BRIDGE" >/dev/null 2>&1 || { echo "ERREUR: bridge $IFACE_BRIDGE absent"; exit 1; }
  local cible; cible="$(sgwc_ip)"
  [ -n "$cible" ] || { echo "ERREUR: IP du SGW-C sur ${SOUS}.0/24 introuvable"; exit 1; }
  echo "Reseau $net | bridge $IFACE_BRIDGE | SGW-C (cible) $cible"

  # identifiant unique de campagne (identite forte des processus)
  local camp; camp="camp_$(date +%s)_$$"; echo "$camp" > "$CAMPFILE"
  # debit par source (reparti) ; 0 = montee libre
  local debit_src; debit_src="$(LC_ALL=C awk "BEGIN{printf \"%.3f\", ($debit_ag+0)/$n}")"

  local somme=0 i
  for i in $(seq 0 $((n-1))); do
    local ip="${SOUS}.$((BASE_HOTE+i))"
    alias_present "$ip" || { echo "ERREUR: alias $ip absent sur $IFACE_BRIDGE (lancer alias_ip.sh add $n)"; stop; exit 1; }
    local occ=$q; [ "$i" -lt "$r" ] && occ=$((q+1)); somme=$((somme+occ))
    local off=$((IMSI_BASE0 + i*PAR_SOURCE))            # premier IMSI (0-based cote generateur)
    local teid=$((0x100000 + i*0x100000))
    GTPC_CAMP="$camp" CIBLE="$cible" GEN_IP="$ip" IMSI_OFFSET="$off" IMSI_ALLOC="$PAR_SOURCE" \
      TEID_BASE="$teid" OCC_CENTRE="$occ" POOL=$((occ+MARGE_POOL)) DEBIT_CSR="$debit_src" \
      python3 "$GEN" >"/tmp/src_${i}.log" 2>&1 &
    echo $! > "$PIDDIR/src_${i}.pid"
    printf "  source %-14s OCC=%-3d IMSI=%d..%d TEID=0x%x PID=%d\n" "$ip" "$occ" "$off" "$((off+PAR_SOURCE-1))" "$teid" "$!"
  done
  echo "Somme des objectifs = $somme (= palier $palier) | debit/source ~ ${debit_src} CSR/s (agrege ${debit_ag})."

  # P1-8 : verifier le DEMARRAGE REEL de chaque source (processus vivant + pas d'erreur initiale).
  sleep 6
  local echec=0
  for i in $(seq 0 $((n-1))); do
    local pid; pid="$(cat "$PIDDIR/src_${i}.pid" 2>/dev/null)"
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then echo "ECHEC src $i : processus mort au demarrage"; echec=1; continue; fi
    if grep -Eq "Traceback|SystemExit|Impossible de lier|Error" "/tmp/src_${i}.log" 2>/dev/null; then
      echo "ECHEC src $i : erreur initiale (voir /tmp/src_${i}.log)"; echec=1; continue; fi
    grep -q "PHASE 1" "/tmp/src_${i}.log" 2>/dev/null || { echo "ATTENTION src $i : demarrage non confirme (pas de PHASE 1)"; echec=1; }
  done
  if [ "$echec" -ne 0 ]; then echo "-> Au moins une source n'est pas operationnelle : arret de la campagne."; stop; exit 1; fi
  echo "Toutes les sources sont operationnelles. Logs : /tmp/src_*.log ('ok=' doit monter)."
}

stop(){ [ -d "$PIDDIR" ] || { echo "aucune campagne active"; return 0; }
  for f in "$PIDDIR"/*.pid; do [ -e "$f" ] || continue; local pid; pid="$(cat "$f" 2>/dev/null)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && est_notre "$pid"; then
      kill -TERM "$pid" 2>/dev/null && echo "SIGTERM -> PID $pid ($(basename "$f"))"; fi
  done
  echo "Attente de la terminaison (phase 3 nettoyage de chaque source)..."
  for f in "$PIDDIR"/*.pid; do [ -e "$f" ] || continue; local pid; pid="$(cat "$f" 2>/dev/null)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && ! est_notre "$pid"; then
      echo "  PID $pid vivant mais pas une de nos sources (PID reutilise) -> source terminee, .pid retire"
      rm -f "$f"; continue; fi
    for _ in $(seq 1 40); do { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && est_notre "$pid"; } || break; sleep 1; done
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && est_notre "$pid"; then
      echo "  /!\\ PID $pid ENCORE ACTIF apres 40s -> .pid CONSERVE. Arret a confirmer : kill -TERM $pid"
    else rm -f "$f"; echo "  PID $pid termine (.pid retire)"; fi
  done
  if campagne_active; then echo "ATTENTION: des sources sont ENCORE actives -> nouvelle campagne INTERDITE ('$0 etat')."
  else echo "Toutes les sources sont arretees."; fi
  echo "Bilans en fin de /tmp/src_*.log (verifier RESIDUELS~0 avant toute repetition)."
}

etat(){ if [ -d "$PIDDIR" ] && [ -n "$(ls -A "$PIDDIR" 2>/dev/null)" ]; then
    for f in "$PIDDIR"/*.pid; do [ -e "$f" ] || continue; local pid; pid="$(cat "$f" 2>/dev/null)"
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && est_notre "$pid"; then echo "actif    PID $pid ($(basename "$f"))"
      elif [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then echo "etranger PID $pid ($(basename "$f")) : PID reutilise"
      else echo "mort     PID $pid ($(basename "$f"))"; fi; done
  else echo "aucune campagne active"; fi; }

case "${1:-}" in
  start) start "${2:?palier}" "${3:?N}" "${4:-0}" ;;
  stop) stop ;;
  etat) etat ;;
  *) echo "usage: $0 {start <palier> <N> [debit_agrege]|stop|etat}"; exit 1 ;;
esac
