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
# Entrypoint for compose service `pebble-issue` (profile acme).
# Avoids Compose `$`-interpolation pitfalls in inline YAML scripts.
set -euo pipefail
command -v cargo
mkdir -p /src/state/pebble-ci
for i in $(seq 1 60); do
  if curl -skf https://pebble:14000/dir >/dev/null; then
    echo "pebble ready after ${i}s"
    break
  fi
  sleep 1
done
curl -skf https://pebble:14000/dir
cargo test --test pebble_issue -- --ignored --nocapture
test -f /src/state/pebble-ci/cert.pem
echo OK pebble-issue
