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
BASE="${1:-http://127.0.0.1:8080}"
echo "== known host =="
curl -sS -H 'Host: localhost' "$BASE/" | head -n 5
echo
echo "== unknown host (expect 404) =="
curl -sS -o /dev/null -w 'status=%{http_code}\n' -H 'Host: evil.test' "$BASE/"
echo "== docs =="
curl -sS -H 'Host: localhost' "$BASE/sedat" | head -n 3
