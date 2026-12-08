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
set -euo pipefail
BASE="${SEDAT_URL:-http://127.0.0.1:8080}"

echo "[e2e] proxy known host"
code=$(curl -sS -o /tmp/sedat_e2e_body -w '%{http_code}' -H 'Host: localhost' "$BASE/")
test "$code" = "200"
grep -qi 'Mock-Seda\|upstream\|client_ip' /tmp/sedat_e2e_body

echo "[e2e] unknown host -> 404"
code=$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: evil.test' "$BASE/")
test "$code" = "404"

echo "[e2e] embedded docs"
curl -sS -H 'Host: localhost' "$BASE/sedat" | grep -qi SeDat

echo "[e2e] OK"
