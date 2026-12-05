#!/usr/bin/env bash
# Role B – visitor smoke (use hosts file if no public IP)
set -euo pipefail
HOST="${LAB_HOST:-sedat-lab.ppc.at}"
HTTP_PORT="${LAB_HTTP_PORT:-8080}"
HTTPS_PORT="${LAB_HTTPS_PORT:-8443}"
# Staging: -k; Production: curl ohne -k
CURL=(curl -sS -k --max-time 20)

echo "== DNS (lokal) =="
getent hosts "$HOST" 2>/dev/null || true
dig +short A "$HOST" || true

echo "== HTTP redirect (:$HTTP_PORT) =="
"${CURL[@]}" -I "http://${HOST}:${HTTP_PORT}/" | head -n 12 || true

echo "== HTTPS hello (:$HTTPS_PORT) =="
"${CURL[@]}" -I "https://${HOST}:${HTTPS_PORT}/hello/" | head -n 15
"${CURL[@]}" "https://${HOST}:${HTTPS_PORT}/hello/" | head -n 25

echo "== docs / 404 =="
"${CURL[@]}" -o /dev/null -w "sedat=%{http_code}\n" "https://${HOST}:${HTTPS_PORT}/sedat"
"${CURL[@]}" -o /dev/null -w "seda=%{http_code}\n" "https://${HOST}:${HTTPS_PORT}/seda"
"${CURL[@]}" -o /dev/null -w "missing=%{http_code}\n" "https://${HOST}:${HTTPS_PORT}/no-such-page"

echo "OK – user smoke finished"
