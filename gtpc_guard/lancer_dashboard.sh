#!/usr/bin/env bash
# GTPC Secure — Lancement du tableau de bord en HTTPS (production).
cd "$(dirname "$0")" || exit 1

if [ ! -f cert_tls.pem ] || [ ! -f cle_tls.pem ]; then
    echo "Certificat TLS absent. Générez-le une fois avec openssl (voir guide)."
    exit 1
fi

IP=$(hostname -I | awk '{print $1}')
echo "========================================================"
echo " Tableau de bord GTPC Secure — HTTPS"
echo " Ouvre dans le navigateur :  https://${IP}:5000"
echo " Ctrl+C pour arrêter."
echo "========================================================"

exec python3 -m gunicorn \
    --certfile cert_tls.pem \
    --keyfile cle_tls.pem \
    --bind 0.0.0.0:5000 \
    --workers 2 \
    dashboard:app
