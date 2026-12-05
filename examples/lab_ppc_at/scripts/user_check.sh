#!/usr/bin/env bash
# Role B – visitor smoke (use hosts file if no public IP)
set -euo pipefail
HOST="${LAB_HOST:-sedat-lab.ppc.at}"
# Staging: -k; Production: curl ohne -k
CURL=(curl -sS -k --max-time 20)

echo "== DNS (lokal) =="
getent hosts "$HOST" 2>/dev/null || true
dig +short A "$HOST" || true

echo "== HTTP redirect =="
"${CURL[@]}" -I "http://${HOST}/" | head -n 12 || true

echo "== HTTPS hello =="
"${CURL[@]}" -I "https://${HOST}/hello/" | head -n 15
"${CURL[@]}" "https://${HOST}/hello/" | head -n 25

echo "== docs / 404 =="
"${CURL[@]}" -o /dev/null -w "sedat=%{http_code}\n" "https://${HOST}/sedat"
"${CURL[@]}" -o /dev/null -w "seda=%{http_code}\n" "https://${HOST}/seda"
"${CURL[@]}" -o /dev/null -w "missing=%{http_code}\n" "https://${HOST}/no-such-page"

echo "OK – user smoke finished"
