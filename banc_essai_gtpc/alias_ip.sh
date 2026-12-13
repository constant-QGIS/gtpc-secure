#!/usr/bin/env bash
# GTPC Secure — alias d'adresses IP sur le pont Docker du SGW-C. v2 (corrections revue).
# Verifie que le reseau est bien celui du SGW-C, controle l'IPAM (chevauchement IPRange),
# sonde le reseau (ARP) en plus des tables locales, refuse si non concluant, annule un ajout
# partiel. Configuration RESEAU du labo uniquement ; aucune modification du coeur.
#   ./alias_ip.sh infos          # pont du SGW-C, IPAM, IP conteneurs, adresses presentes
#   ./alias_ip.sh check <N>      # controle explicite des N adresses (1..MAX)
#   ./alias_ip.sh add <N>        # ajoute apres check ; rollback si echec partiel
#   ./alias_ip.sh status
#   ./alias_ip.sh del <N>
set -euo pipefail
SOUS="172.22.0"; BASE_HOTE=200; PREFIXE=24; MAX=20
SGWC_CONT="sgwc"

# §4.3 : chaque config IPAM sur sa ligne ; on retient la config IPv4 (pas de concatenation).
net_subnets(){ docker network inspect "$1" --format '{{range .IPAM.Config}}{{.Subnet}}{{"\n"}}{{end}}' 2>/dev/null; }
net_ranges(){  docker network inspect "$1" --format '{{range .IPAM.Config}}{{.IPRange}}{{"\n"}}{{end}}' 2>/dev/null; }
net_subnet(){ net_subnets "$1" | grep -E '^[0-9]+\.[0-9]' | head -1 || true; }
net_range(){  net_ranges "$1"  | grep -E '^[0-9]+\.[0-9]' | head -1 || true; }
net_gw(){     docker network inspect "$1" --format '{{range .IPAM.Config}}{{.Gateway}}{{"\n"}}{{end}}' 2>/dev/null | grep -E '^[0-9]+\.[0-9]' | head -1 || true; }
net_driver(){ docker network inspect "$1" --format '{{.Driver}}' 2>/dev/null; }
net_iface(){  local id; id="$(docker network inspect "$1" --format '{{.Id}}' 2>/dev/null)"; echo "br-${id:0:12}"; }
# §4.3 : selectionner le reseau du SGW-C dont le sous-reseau IPv4 est celui de la campagne ;
# REFUSER explicitement s'il y a plusieurs reseaux candidats (ne pas en choisir un arbitrairement).
reseau_sgwc(){ local n s matches=()
  while read -r n; do [ -n "$n" ] || continue
    s="$(net_subnet "$n")"; case "$s" in "${SOUS}."*) matches+=("$n");; esac
  done < <(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' "$SGWC_CONT" 2>/dev/null)
  if [ "${#matches[@]}" -eq 1 ]; then echo "${matches[0]}"; return 0
  elif [ "${#matches[@]}" -gt 1 ]; then echo "AMBIGU:${matches[*]}"; return 2
  else return 1; fi; }

NET="$(reseau_sgwc)" || true
case "$NET" in
  AMBIGU:*) echo "ERREUR: plusieurs reseaux Docker candidats (${NET#AMBIGU:}) -> lever l'ambiguite avant d'ajouter des alias"; exit 1;;
  "")       echo "ERREUR: reseau Docker du SGW-C introuvable (conteneur $SGWC_CONT actif ? sous-reseau ${SOUS}.0 ?)"; exit 1;;
esac
IFACE="$(net_iface "$NET")"
ip link show "$IFACE" >/dev/null 2>&1 || { echo "ERREUR: interface $IFACE absente pour le reseau $NET"; exit 1; }
# P1-7 : le prefixe des alias = masque REEL du sous-reseau Docker (pas un /24 code en dur).
SUBNET_NET="$(net_subnet "$NET")"; PREFIXE="${SUBNET_NET#*/}"; case "$PREFIXE" in ''|*[!0-9]*) PREFIXE=24;; esac

ip_vers_int(){ IFS=. read -r a b c d <<<"$1"; echo $(( (a<<24)+(b<<16)+(c<<8)+d )); }
dans_range(){  # $1 ip, $2 range CIDR (vide = pas de range) -> 0 si dans la plage
  [ -z "$2" ] && return 1
  local base masque; base="${2%/*}"; masque="${2#*/}"
  local ipi bi; ipi=$(ip_vers_int "$1"); bi=$(ip_vers_int "$base")
  local m=$(( 0xFFFFFFFF << (32-masque) & 0xFFFFFFFF ))
  [ $(( ipi & m )) -eq $(( bi & m )) ]; }

# §4.4 : examiner les ENDPOINTS du reseau Docker (tous les conteneurs connectes, pas une liste fixe)
conteneur_ip(){ docker network inspect "$NET" --format '{{range .Containers}}{{.IPv4Address}}{{"\n"}}{{end}}' 2>/dev/null | sed 's@/.*@@'; }

# conflit() : retourne 0 = CONFLIT (raison sur stdout), 1 = libre, 2 = sonde INDETERMINEE (raison).
# On distingue une absence de reponse (libre) d'une ERREUR de sonde (indetermine). §4.2 : la sonde
# de secours (ping) est liee a l'interface du pont.
conflit(){ local a="$1" rc
  ip -o -4 addr show | grep -q " ${a}/" && { echo "presente sur une interface locale"; return 0; }
  conteneur_ip | grep -qx "$a" && { echo "attribuee a un conteneur (endpoint du reseau)"; return 0; }
  if command -v arping >/dev/null 2>&1; then
    arping -q -c1 -w1 -I "$IFACE" "$a" >/dev/null 2>&1; rc=$?
  else
    ping -c1 -W1 -I "$IFACE" "$a" >/dev/null 2>&1; rc=$?
  fi
  case "$rc" in
    0) echo "repond a la sonde (hote tiers)"; return 0 ;;   # conflit
    1) return 1 ;;                                           # silence = libre
    *) echo "sonde en erreur (code $rc), disponibilite non prouvee"; return 2 ;;  # indetermine
  esac; }

infos(){
  echo "Conteneur cible  : $SGWC_CONT"
  echo "Reseau Docker    : $NET"
  echo "Interface pont   : $IFACE"
  echo "IPAM Subnet=$(net_subnet "$NET")  Gateway=$(net_gw "$NET")  IPRange=$(net_range "$NET")"
  [ -z "$(net_range "$NET")" ] && echo "  (IPRange vide : Docker peut attribuer toute IP libre -> alias HAUTS + surveillance.)"
  echo "IP des conteneurs:"; for c in mongo webui hss mme sgwc sgwu pcrf smf upf; do
    ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$c" 2>/dev/null)
    [ -n "$ip" ] && printf "  %-6s %s\n" "$c" "$ip"; done
  echo "Adresses presentes sur $IFACE :"; ip -o -4 addr show dev "$IFACE" | awk '{print "  "$4}'
}

borne_n(){ local n="$1"; [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -ge 1 ] && [ "$n" -le "$MAX" ] \
  || { echo "ERREUR: N doit etre entre 1 et $MAX"; exit 1; }; }

check(){ local n="$1"; borne_n "$n"
  local subnet range driver; subnet="$(net_subnet "$NET")"; range="$(net_range "$NET")"; driver="$(net_driver "$NET")"; local ok=1
  [ -n "$subnet" ] || { echo "ERREUR: sous-reseau IPAM du reseau $NET introuvable"; return 1; }
  [ "$driver" = "bridge" ] || { echo "REFUS: pilote reseau '$driver' != bridge (config d'alias d'interface non garantie)"; return 1; }
  # P1-6 : sans IPRange IPAM, Docker peut attribuer toute IP du sous-reseau -> reservation NON
  # verifiable. On refuse, sauf override explicite et assume (risque de collision declare).
  if [ -z "$range" ]; then
    if [ "${ALIAS_SANS_IPRANGE:-0}" = "1" ]; then
      echo "AVERTISSEMENT: IPRange IPAM non defini -> reservation NON garantie (force par ALIAS_SANS_IPRANGE=1)."
    else
      echo "REFUS: IPRange IPAM non defini. Docker peut attribuer toute IP de $subnet : la reservation"
      echo "  des alias n'est pas verifiable (une absence de reponse ARP ne prouve rien). Definir un"
      echo "  IPRange IPAM cote Docker, ou forcer en connaissance de cause : ALIAS_SANS_IPRANGE=1."
      return 1
    fi
  fi
  for i in $(seq 0 $((n-1))); do local a="${SOUS}.$((BASE_HOTE+i))" raison crc
    if ! dans_range "$a" "$subnet"; then echo "HORS-RESEAU $a : hors du sous-reseau IPAM $subnet"; ok=0; continue; fi
    # §4.1 : capture du code retour SANS declencher set -e (conflit() retourne 1 pour 'libre').
    raison="$(conflit "$a")" && crc=0 || crc=$?
    if [ "$crc" -eq 0 ]; then echo "CONFLIT $a : $raison"; ok=0
    elif [ "$crc" -eq 2 ]; then echo "INDETERMINE $a : $raison -> refus par prudence"; ok=0
    elif dans_range "$a" "$range"; then echo "RISQUE  $a : dans l'IPRange IPAM (Docker pourrait l'attribuer)"; ok=0
    else echo "libre   $a (dans $subnet, prefixe /$PREFIXE)"; fi
  done
  [ $ok -eq 1 ] && { echo "=> aucun conflit pour $n alias"; return 0; } || { echo "=> controle NON concluant : ne pas ajouter"; return 1; }
}

add(){ local n="$1"; borne_n "$n"
  check "$n" || { echo "Abandon (check non concluant)."; exit 1; }
  local ajoutes=()
  for i in $(seq 0 $((n-1))); do local a="${SOUS}.$((BASE_HOTE+i))"
    if sudo ip addr add "${a}/${PREFIXE}" dev "$IFACE"; then ajoutes+=("$a"); echo "ajoute $a"
    else echo "ECHEC sur $a -> annulation des alias deja ajoutes"
      for x in "${ajoutes[@]}"; do sudo ip addr del "${x}/${PREFIXE}" dev "$IFACE" 2>/dev/null && echo "  retire $x"; done
      exit 1; fi
  done
  # verification finale : les N adresses sont bien presentes ; sinon ROLLBACK (P1-7)
  local manquantes=0
  for i in $(seq 0 $((n-1))); do local a="${SOUS}.$((BASE_HOTE+i))"
    ip -o -4 addr show dev "$IFACE" | grep -q " ${a}/" || { echo "ABSENTE apres ajout : $a"; manquantes=1; }; done
  if [ $manquantes -ne 0 ]; then
    echo "ERREUR: verification finale echouee -> rollback des alias ajoutes"
    for x in "${ajoutes[@]}"; do sudo ip addr del "${x}/${PREFIXE}" dev "$IFACE" 2>/dev/null && echo "  retire $x"; done
    exit 1
  fi
  echo "=> $n alias presents sur $IFACE (prefixe /$PREFIXE)"
}

# §4.5 : filtrer sur la plage d'alias exacte (SOUS.BASE_HOTE .. SOUS.BASE_HOTE+MAX-1).
status(){ local lo=$BASE_HOTE hi=$((BASE_HOTE+MAX-1)) found=0 cidr ipa h
  while read -r cidr; do ipa="${cidr%/*}"; h="${ipa##*.}"
    case "$ipa" in "${SOUS}."*) if [ "$h" -ge "$lo" ] && [ "$h" -le "$hi" ]; then echo "  $cidr"; found=1; fi;; esac
  done < <(ip -o -4 addr show dev "$IFACE" | awk '{print $4}')
  [ "$found" -eq 1 ] || echo "  (aucun alias dans ${SOUS}.${lo}..${hi})"; }
# §4.5 : bilan des adresses effectivement retirees et de celles qui restent presentes.
del(){ local n="$1"; borne_n "$n"; local retires=0 restants=0
  for i in $(seq 0 $((n-1))); do local a="${SOUS}.$((BASE_HOTE+i))"
    if sudo ip addr del "${a}/${PREFIXE}" dev "$IFACE" 2>/dev/null; then echo "retire $a"; retires=$((retires+1))
    elif ip -o -4 addr show dev "$IFACE" | grep -q " ${a}/"; then echo "/!\\ $a toujours present"; restants=$((restants+1)); fi
  done
  echo "=> retires=$retires restants=$restants"; }

case "${1:-}" in
  infos) infos ;;
  check) check "${2:?N}" ;;
  add) add "${2:?N}" ;;
  status) status ;;
  del) del "${2:?N}" ;;
  *) echo "usage: $0 {infos|check <N>|add <N>|status|del <N>}"; exit 1 ;;
esac
