<!--
Copyright 2026 Wolfgang Preier

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->
# Phase 5 – HTTP/2 + PROXY v2

*SeDat — Sovereign European Application Platform*

## 1. Ziel / Nicht-Ziele

**Ziel:** Frontend HTTP/2 (ALPN), outbound PROXY v2, inbound allowlist default off.

**Nicht-Ziele:** Blind X-Forwarded-For trust.

## 2. Defaults

- `proxy_protocol.outbound = "v2"`
- `inbound_enabled = false` (fail-closed if enabled without CIDRs)
- Accept path probes PROXY v1/v2; untrusted/disabled → connection drop (`accept_with_inbound_proxy`)

## 3. Testmatrix

| Art | Test |
|-----|------|
| Unit | PROXY v1/v2 byte layout |
| Integration | Mock-Seda trust check (Compose) |
| Negativ | spoof from untrusted IP → 403 at Mock-Seda |

## 4. Beispiel

Compose SeDat → mock-seda; see `deploy/mock-seda/server.py`.

## 5. Spec-Diff

`CONNECTION.md` trust boundary tests.

## 6. Risiken

Inbound PROXY parser on SeDat edge not fully wired (policy documented; default deny).
