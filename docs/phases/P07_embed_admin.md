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
# Phase 7 – Embedded Docs & Admin

*SeDat — Sovereign European Application Platform*

## 1. Ziel / Nicht-Ziele

**Ziel:** `/sedat` `/seda` embed; Unix admin socket (status/health/metrics/reload/cert).

**Nicht-Ziele:** Public HTTP admin or public `/metrics`/`/health` control plane.

## 2. Defaults

- `embedded_docs.enabled = true`
- Admin socket mode `0600`

## 3. Testmatrix

| Art | Test |
|-----|------|
| Unit | docs on/off |
| Manual | socat status/reload (Linux) |

## 4. Beispiel

```bash
curl -H 'Host: localhost' http://127.0.0.1:8080/sedat
echo status | socat - UNIX-CONNECT:./state/admin.sock
```

## 5. Spec-Diff

REQUIREMENTS embed items; OPERATIONS admin section.

## 6. Risiken

Admin socket unavailable on native Windows (documented).
