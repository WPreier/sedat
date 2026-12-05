#!/usr/bin/env bash
# Role B – Internet user: exercise the public site like a visitor.
set -euo pipefail
HOST="${LAB_HOST:-sedat-lab.ppc.at}"

echo "== DNS =="
dig +short A "$HOST" || nslookup "$HOST" || true
dig +short AAAA "$HOST" || true

echo "== HTTP redirect =="
curl -sS -I --max-time 15 "http://${HOST}/" | head -n 15

echo "== HTTPS hello =="
curl -sS -I --max-time 20 "https://${HOST}/hello/" | head -n 20
curl -sS --max-time 20 "https://${HOST}/hello/" | head -n 30

echo "== embedded docs =="
curl -sS -o /dev/null -w "sedat=%{http_code}\n" --max-time 20 "https://${HOST}/sedat"
curl -sS -o /dev/null -w "seda=%{http_code}\n" --max-time 20 "https://${HOST}/seda"

echo "== missing path =="
curl -sS -o /dev/null -w "missing=%{http_code}\n" --max-time 20 "https://${HOST}/no-such-page"

echo "== TLS group (OpenSSL 3.5+; optional) =="
if openssl s_client -help 2>&1 | grep -q groups; then
  echo | openssl s_client -connect "${HOST}:443" -servername "$HOST" \
    -groups X25519MLKEM768:X25519 2>/dev/null | grep -iE 'group|protocol|cipher' || true
fi

echo "OK – user smoke finished"
