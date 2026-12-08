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
# Scrape SeDat Prometheus metrics from the admin Unix socket (no public HTTP).
# Usage: scripts/prometheus_admin_scrape.sh [/path/to/admin.sock]
# If SEDAT_ADMIN_TOKEN is set, AUTH is sent first (P10.4).
# For the HTTP sidecar (server.metrics_listen), use Bearer instead (P12.1):
#   curl -sH "Authorization: Bearer $SEDAT_ADMIN_TOKEN" http://127.0.0.1:9090/metrics
set -euo pipefail
SOCK="${1:-./state/admin.sock}"
if [[ ! -S "$SOCK" ]]; then
  echo "admin socket not found: $SOCK" >&2
  exit 1
fi
if [[ -n "${SEDAT_ADMIN_TOKEN:-}" ]]; then
  CMD=$(printf 'AUTH %s\nmetrics\n' "$SEDAT_ADMIN_TOKEN")
else
  CMD=$(printf 'metrics\n')
fi
# Strip the "OK metrics" first line for Prometheus text parsers.
# Also drop a leading "OK auth" line when token auth is used.
if command -v socat >/dev/null 2>&1; then
  printf '%s' "$CMD" | socat - "UNIX-CONNECT:${SOCK}" | sed '/^OK auth$/d;/^OK metrics$/d'
elif command -v nc >/dev/null 2>&1; then
  printf '%s' "$CMD" | nc -U "$SOCK" | sed '/^OK auth$/d;/^OK metrics$/d'
else
  echo "need socat or nc -U to scrape admin socket" >&2
  exit 1
fi
