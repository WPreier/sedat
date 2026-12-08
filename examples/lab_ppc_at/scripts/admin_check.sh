# Copyright 2026 Wolfgang Preier
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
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
