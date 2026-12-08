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
# Phase 3 – TLS & ACME DNS-01

*SeDat — Sovereign European Application Platform*

## 1. Ziel / Nicht-Ziele

**Ziel:** rustls TLS, SNI, cert hot-swap, ACME DNS-01 via `instant-acme`, Pebble-ready.

**Nicht-Ziele:** HTTP-01 as sole challenge; OCSP hard dependency.

## 2. Defaults

- TLS 1.2 + 1.3, ALPN `h2`, `http/1.1`
- ACME directory `staging` in examples
- DNS provider `file` (+ Cloudflare stub)
- Failed renew keeps previous cert

## 3. Testmatrix

| Art | Test |
|-----|------|
| Unit | self-signed loads into rustls |
| Integration | self-signed install + failed order retains cert |
| Compose | Pebble profile (manual/E2E) |

## 4. Beispiel

`examples/acme_staging/`

## 5. Spec-Diff

`SECURITY.md` TLS policy; ACME paths under state dir.

## 6. Risiken

Full CSR finalize against live LE needs network; offline CI uses self-signed + account/DNS present paths.
