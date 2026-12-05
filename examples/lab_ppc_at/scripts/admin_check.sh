#!/usr/bin/env bash
# Role A – Admin: validate stack from the host after compose is up.
set -euo pipefail
HOST="${LAB_HOST:-sedat-lab.ppc.at}"

echo "== compose =="
docker compose -f "$(dirname "$0")/../docker-compose.yml" ps

echo "== seda direct (inside network) =="
docker compose -f "$(dirname "$0")/../docker-compose.yml" exec -T seda \
  sh -c 'command -v wget >/dev/null && wget -qO- http://127.0.0.1:9080/hello/ || true' || true

echo "== sedat logs (ACME) =="
docker compose -f "$(dirname "$0")/../docker-compose.yml" logs --tail=80 sedat

echo "== openssl leaf =="
echo | openssl s_client -connect "${HOST}:443" -servername "$HOST" 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName || true

echo "== selftest via docker exec =="
docker compose -f "$(dirname "$0")/../docker-compose.yml" exec -T sedat \
  sh -c 'printf "selftest\n" | socat - UNIX-CONNECT:/run/sedat/admin.sock' || \
docker compose -f "$(dirname "$0")/../docker-compose.yml" logs --tail=40 sedat
