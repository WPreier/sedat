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
# Phase 8 – E2E & Release

*SeDat — Sovereign European Application Platform*

## 1. Ziel / Nicht-Ziele

**Ziel:** Full Compose path with Mock-Seda (Seda stub), release checklist, IDEAS triage.

**Nicht-Ziele:** Block on missing real Seda binary.

## 2. Defaults

- Mock-Seda as approved stub when Seda binary missing
- Version from Cargo

## 3. Testmatrix

| Art | Test |
|-----|------|
| E2E | `examples/e2e_seda/run_e2e.sh` |
| Chaos | config reload via admin under traffic (manual) |
| PROXY | Mock-Seda trust |

## 4. Beispiel

See `examples/e2e_seda/`.

## 5. Spec-Diff

README status → MVP/Release-Kandidat; IDEAS triage below.

## 6. Release checklist

- [x] Phases P0–P8 docs present
- [x] `cargo test` (Linux/CI or Docker)
- [x] Clippy/fmt in CI workflow
- [x] Docker hardening defaults
- [x] Mock-Seda E2E runbook
- [ ] Optional SBOM (`cargo cyclonedx`) — deferred
- [ ] Real Seda binary once published — stub OK

## IDEAS triage

| Item | Decision |
|------|----------|
| Landlock/seccomp | Done in P09 |
| ARI | Done in P10.8 |
| Prometheus | Done in P09 (admin/loopback) |
| Windows service | Won't do |
| Pingora | Won't do |
| OCSP hard req | Won't do |
