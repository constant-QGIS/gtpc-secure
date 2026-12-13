#!/usr/bin/env bash
# GTPC Secure — provisionnement d'abonnés de test. v2 (corrections revue).
# Impose une sauvegarde identifiee AVANT toute insertion, controle chaque operation,
# exige un test concluant avant les 5000, et conserve l'identifiant de sauvegarde.
#   ./provisionner.sh backup     # sauvegarde Mongo (OBLIGATOIRE avant test/provision)
#   ./provisionner.sh test       # 5 abonnes de test (plage dediee) ; exige une sauvegarde
#   ./provisionner.sh provision  # 5000 abonnes ; exige sauvegarde + test concluant
#   ./provisionner.sh verifier
#   ./provisionner.sh restore <archive>   # RETOUR ARRIERE COMPLET (destructif, confirmation OUI)
set -euo pipefail
JS="$(cd "$(dirname "$0")" && pwd)/provisionner_abonnes.js"
MONGO="mongo"; DIR="$HOME/backups_mongo"; MARK="$DIR/.derniere_sauvegarde"; TESTMARK="$DIR/.test_ok"
PREFIX="0010100"
TEST_BASE=99990000; TEST_N=5
PROV_BASE=10000000; PROV_N=5000

# Signature des scripts : un changement du JS ou de ce script invalide un test precedent.
sig(){ cat "$JS" "$0" | sha1sum | cut -c1-12; }
imsi(){ printf "%s%08d" "$PREFIX" "$1"; }   # imsi(base) -> 15 chiffres

need_mongo(){ docker exec "$MONGO" sh -c 'command -v mongosh >/dev/null' \
  || { echo "ERREUR: mongosh absent du conteneur $MONGO"; exit 1; }; }
verifier(){ echo -n "abonnes open5gs : "; docker exec "$MONGO" mongosh --quiet open5gs --eval 'db.subscribers.countDocuments({})'; }
compter(){ docker exec "$MONGO" mongosh --quiet open5gs --eval "db.subscribers.countDocuments({})" | tr -d '\r'; }
compter_plage(){ local lo hi; lo="$(imsi "$1")"; hi="$(imsi "$(($1 + $2 - 1))")"
  docker exec "$MONGO" mongosh --quiet open5gs --eval "db.subscribers.countDocuments({imsi:{\$gte:'$lo',\$lte:'$hi'}})" | tr -d '\r'; }

suppr_plage(){ docker exec "$MONGO" mongosh --quiet open5gs \
  --eval "db.subscribers.deleteMany({imsi:{\$gte:'$(imsi "$1")',\$lte:'$(imsi "$(($1 + $2 - 1))")'}}).deletedCount" | tr -d '\r'; }

backup(){ need_mongo; mkdir -p "$DIR"; local f="$DIR/open5gs_$(date +%F_%H%M%S).archive"
  docker exec "$MONGO" sh -c 'mongodump --db open5gs --archive' > "$f"
  [ -s "$f" ] || { echo "ERREUR: sauvegarde vide"; rm -f "$f"; exit 1; }
  local ref; ref="$(compter)"; echo "$ref" > "$f.count"     # P1-4 : nombre de reference pour restore_test
  echo "$f" > "$MARK"
  rm -f "$TESTMARK"     # une nouvelle sauvegarde INVALIDE tout test precedent
  echo "Sauvegarde OK : $f ($(du -h "$f" | cut -f1)) | abonnes de reference : $ref"
  echo "(Tout marqueur de test precedent a ete invalide : relancer '$0 test'.)"; }

exige_sauvegarde(){ [ -f "$MARK" ] && [ -s "$(cat "$MARK" 2>/dev/null)" ] \
  || { echo "ERREUR: aucune sauvegarde identifiee. Lance d'abord : $0 backup"; exit 1; }
  echo "Sauvegarde de reference : $(cat "$MARK")"; }

test_prov(){ need_mongo; exige_sauvegarde
  local lo hi; lo="$(imsi "$TEST_BASE")"; hi="$(imsi "$((TEST_BASE+TEST_N-1))")"
  # P1-6 : nettoyage GARANTI meme si mongosh echoue en cours (set -e / interruption).
  trap 'echo "[nettoyage d urgence de la plage de test]"; suppr_plage "$TEST_BASE" "$TEST_N" >/dev/null 2>&1 || true' ERR
  echo "Nettoyage prealable de la plage de test $lo..$hi : $(suppr_plage "$TEST_BASE" "$TEST_N") supprime(s)"
  echo "Abonnes AVANT :"; verifier
  local out; out="$(cat "$JS" | docker exec -i -e N=$TEST_N -e IMSI_BASE=$TEST_BASE "$MONGO" mongosh --quiet open5gs)"
  echo "$out"
  if ! echo "$out" | grep -q "crees=$TEST_N "; then
    echo "ERREUR: test non concluant (crees != $TEST_N) -> nettoyage : $(suppr_plage "$TEST_BASE" "$TEST_N") supprime(s)"; trap - ERR; exit 1; fi
  local vus; vus="$(compter_plage "$TEST_BASE" "$TEST_N")"
  [ "$vus" = "$TEST_N" ] || { echo "ERREUR: $vus abonnes de test (attendu $TEST_N) -> nettoyage : $(suppr_plage "$TEST_BASE" "$TEST_N")"; trap - ERR; exit 1; }
  local modele_champs; modele_champs="$(echo "$out" | grep -o 'modele_champs=[^ ]*' | head -1)"
  echo "Structure clonee du modele reel : $modele_champs"
  # P1-5 : afficher la STRUCTURE sans les valeurs sensibles (K / OPc / OP masques)
  echo "Document de test (valeurs de securite masquees) :"
  docker exec "$MONGO" mongosh --quiet open5gs --eval \
    "var d=db.subscribers.findOne({imsi:'$lo'}); if(d&&d.security){d.security.k='***';d.security.opc='***';d.security.op='***';} print(JSON.stringify(d));"
  # P1-3 : suppression AUTOMATIQUE des abonnes temporaires + verification du retour a zero
  local sup; sup="$(suppr_plage "$TEST_BASE" "$TEST_N")"
  local reste; reste="$(compter_plage "$TEST_BASE" "$TEST_N")"
  [ "$reste" = "0" ] || { echo "ERREUR: $reste abonne(s) de test subsistent apres suppression"; trap - ERR; exit 1; }
  echo "Abonnes de test supprimes ($sup) ; plage de test revenue a 0."
  trap - ERR
  # Marqueur (le rapport conserve les infos du test APRES suppression des documents) : lie a la
  # sauvegarde ET a la version des scripts.
  { echo "backup=$(cat "$MARK")"; echo "sig=$(sig)"; echo "date=$(date -Iseconds)";
    echo "test_range=${lo}..${hi}"; echo "test_crees=$TEST_N"; echo "modele=$modele_champs";
    echo "prov_autorise=$(imsi "$PROV_BASE")..$(imsi "$((PROV_BASE+PROV_N-1))")";
  } > "$TESTMARK"
  echo "TEST OK (clone valide, $TEST_N abonnes crees puis supprimes). Marqueur lie a la sauvegarde et a la version."
}

provision(){ need_mongo; exige_sauvegarde
  # Le test doit exister ET correspondre a LA sauvegarde actuelle ET a LA version actuelle des scripts.
  [ -f "$TESTMARK" ] || { echo "ERREUR: lance d'abord un test concluant : $0 test"; exit 1; }
  local mb ms; mb="$(grep '^backup=' "$TESTMARK" | cut -d= -f2-)"; ms="$(grep '^sig=' "$TESTMARK" | cut -d= -f2-)"
  [ "$mb" = "$(cat "$MARK")" ] || { echo "ERREUR: le test ne correspond pas a la sauvegarde actuelle. Relance '$0 test'."; exit 1; }
  [ "$ms" = "$(sig)" ] || { echo "ERREUR: les scripts ont change depuis le test. Relance '$0 test'."; exit 1; }
  local lo hi; lo="$(imsi "$PROV_BASE")"; hi="$(imsi "$((PROV_BASE+PROV_N-1))")"
  local avant; avant="$(compter)"; echo "Abonnes AVANT : $avant"
  local out; out="$(cat "$JS" | docker exec -i -e N=$PROV_N -e IMSI_BASE=$PROV_BASE "$MONGO" mongosh --quiet open5gs)"
  echo "$out"
  # Lecture stricte du bilan du script JS
  local ligne crees ignores erreurs
  ligne="$(echo "$out" | grep -o 'crees=[0-9]* ignores=[0-9]* erreurs=[0-9]*' | tail -1)"
  [ -n "$ligne" ] || { echo "ERREUR: bilan de provisionnement illisible (JS)"; exit 1; }
  crees="$(echo "$ligne" | sed -n 's/.*crees=\([0-9]*\).*/\1/p')"
  ignores="$(echo "$ligne" | sed -n 's/.*ignores=\([0-9]*\).*/\1/p')"
  erreurs="$(echo "$ligne" | sed -n 's/.*erreurs=\([0-9]*\).*/\1/p')"
  local apres; apres="$(compter)"
  echo "Abonnes APRES : $apres | crees=$crees ignores=$ignores erreurs=$erreurs"
  # Controles stricts : aucune erreur, cohérence du total, et PRESENCE REELLE des $PROV_N IMSI en base.
  [ "$erreurs" = "0" ] || { echo "ECHEC: $erreurs erreur(s) d'insertion"; exit 1; }
  [ $((crees + ignores)) -eq "$PROV_N" ] || { echo "ECHEC: crees+ignores=$((crees+ignores)) != $PROV_N attendu"; exit 1; }
  [ $((avant + crees)) -eq "$apres" ] || { echo "ECHEC: total incoherent (avant+crees=$((avant+crees)) != apres=$apres)"; exit 1; }
  local presents; presents="$(compter_plage "$PROV_BASE" "$PROV_N")"
  [ "$presents" = "$PROV_N" ] || { echo "ECHEC: $presents IMSI presents dans $lo..$hi (attendu $PROV_N)"; exit 1; }
  echo "PROVISIONNEMENT VERIFIE : $PROV_N IMSI presents dans $lo..$hi."
}

# Test de restauration NON DESTRUCTIF : restaure la sauvegarde dans une base SCRATCH, compte, puis la supprime.
# Prouve que l'archive est restaurable SANS toucher a la base open5gs de production.
restore_test(){ need_mongo; exige_sauvegarde; local f; f="$(cat "$MARK")"
  [ -s "$f" ] || { echo "ERREUR: archive de reference absente/vide : $f"; exit 1; }
  local ref; ref="$(cat "$f.count" 2>/dev/null || echo "")"
  [ -n "$ref" ] || { echo "ERREUR: nombre de reference absent ($f.count) -> refaire '$0 backup'"; exit 1; }
  echo "Test de restauration de $f vers la base scratch 'open5gs_restauretest' (non destructif)..."
  # P1-6 : en cas d'echec (meme partiel) de restauration, supprimer la base scratch avant de sortir.
  if ! cat "$f" | docker exec -i "$MONGO" sh -c 'mongorestore --drop --archive --nsFrom="open5gs.*" --nsTo="open5gs_restauretest.*"'; then
    echo "ECHEC: mongorestore a echoue -> suppression de la base scratch"
    docker exec "$MONGO" mongosh --quiet open5gs_restauretest --eval 'db.dropDatabase()' >/dev/null 2>&1 || true
    exit 1
  fi
  local n; n="$(docker exec "$MONGO" mongosh --quiet open5gs_restauretest --eval 'db.subscribers.countDocuments({})' | tr -d '\r')"
  echo "Abonnes restaures : $n | reference (au moment du backup) : $ref"
  # P1-4 : comparaison au nombre de reference ; zero ou ecart => NON concluant
  [ "$n" = "$ref" ] || { echo "ECHEC: comptage restaure ($n) != reference ($ref)";
    docker exec "$MONGO" mongosh --quiet open5gs_restauretest --eval 'db.dropDatabase()' >/dev/null 2>&1 || true; exit 1; }
  docker exec "$MONGO" mongosh --quiet open5gs_restauretest --eval 'db.dropDatabase()' >/dev/null
  # verifier que la base scratch a bien ete supprimee
  local existe; existe="$(docker exec "$MONGO" mongosh --quiet --eval "db.getMongo().getDBNames().indexOf('open5gs_restauretest')>=0" | tr -d '\r')"
  [ "$existe" = "false" ] || { echo "ERREUR: la base scratch n'a pas ete supprimee"; exit 1; }
  echo "RESTAURATION CONFIRMEE : $n abonnes (= reference), base scratch supprimee."; }

restore(){ local f="$1"; [ -f "$f" ] || { echo "ERREUR: fichier introuvable : $f"; exit 1; }
  echo "ATTENTION : restauration COMPLETE et DESTRUCTIVE de open5gs depuis $f."
  echo "Tout ce qui a ete ajoute APRES cette sauvegarde sera EFFACE."
  read -r -p "Taper OUI pour confirmer : " rep; [ "$rep" = "OUI" ] || { echo "Annule."; exit 1; }
  cat "$f" | docker exec -i "$MONGO" sh -c 'mongorestore --drop --archive --nsInclude="open5gs.*"'
  echo "Restauration OK"; verifier; }

case "${1:-}" in
  backup) backup ;;
  test) test_prov ;;
  restore_test) restore_test ;;
  provision) provision ;;
  verifier) verifier ;;
  restore) restore "${2:?usage: restore <archive>}" ;;
  *) echo "usage: $0 {backup|test|restore_test|provision|verifier|restore <archive>}"; exit 1 ;;
esac
