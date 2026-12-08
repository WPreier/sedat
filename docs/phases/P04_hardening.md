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
# Phase 4 – Hardening & Limits

*SeDat — Sovereign European Application Platform*

## 1. Ziel / Nicht-Ziele

**Ziel:** Privilege drop, limits, rate-limit, non-blocking logs, systemd/Docker harden.

**Nicht-Ziele:** Landlock/seccomp (IDEAS).

## 2. Defaults

- Token bucket per IP; connection cap; header/body caps
- Drop after bind when `server.user` set (Linux)
- Docker: `cap_drop: [ALL]`, `no-new-privileges`, read-only

## 3. Testmatrix

| Art | Test |
|-----|------|
| Unit | rate burst, connection guard, drop skip/unsupported |
| Example | `examples/hardening/*.py` |
| Platform | privilege drop skipped on Windows |

## 4. Beispiel

See `examples/hardening/README.md`.

## 5. Spec-Diff

Full threat model in `docs/THREAT_MODEL.md`; checklist in `SECURITY.md`; `OPERATIONS.md` systemd/Docker. Attack tests: `tests/attack_hygiene.rs`.

## 6. Risiken

systemd notify is best-effort without libsystemd.
