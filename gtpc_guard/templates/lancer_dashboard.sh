#!/usr/bin/env bash
# ------------------------------------------------------------------
# GTPC Secure — Lancement du tableau de bord en HTTPS (production).
#
# Remplace « python3 dashboard.py » (serveur de développement, en clair).
# Utilise gunicorn, un serveur de production, avec un certificat TLS.
# À lancer depuis le dossier gtpc_guard, sans sudo.
# ------------------------------------------------------------------
cd "$(dirname "$0")" || exit 1

if [ ! -f cert_tls.pem ] || [ ! -f cle_tls.pem ]; then
    echo "Certificat TLS absent. Générez-le une fois avec :"
    echo "  openssl req -x509 -newkey rsa:2048 -nodes \\"
    echo "    -keyout cle_tls.pem -out cert_tls.pem -days 365 \\"
    echo "    -subj \"/C=BF/O=Orange Burkina/CN=gtpc-secure\""
    exit 1
fi

echo "Tableau de bord GTPC Secure — HTTPS sur le port 5000"
echo "Accès : https://192.168.11.119:5000"
echo "Ctrl+C pour arrêter."

exec python3 -m gunicorn \
    --certfile cert_tls.pem \
    --keyfile cle_tls.pem \
    --bind 0.0.0.0:5000 \
    --workers 2 \
    dashboard:app
