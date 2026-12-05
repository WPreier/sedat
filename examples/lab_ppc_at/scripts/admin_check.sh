#!/usr/bin/env bash
# Role A – Admin checks (manual DNS lab)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOST="${LAB_HOST:-sedat-lab.ppc.at}"
cd "$ROOT"

echo "== compose =="
docker compose ps

echo "== challenge file =="
if [[ -f state/acme-dns-challenge.txt ]]; then
  cat state/acme-dns-challenge.txt
else
  echo "(noch keine Challenge-Datei — Stack gestartet? logs -f sedat)"
fi

echo "== public TXT (8.8.8.8) =="
dig +short TXT "_acme-challenge.${HOST}" @8.8.8.8 || true

echo "== sedat logs =="
docker compose logs --tail=60 sedat

HTTPS_PORT="${LAB_HTTPS_PORT:-8443}"
echo "== local TLS :$HTTPS_PORT (Hosts→127.0.0.1 empfohlen) =="
echo | openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername "$HOST" 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates 2>/dev/null || true
