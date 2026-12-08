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
# Phase 2 – HTTP/1.1 Proxy Core

*SeDat — Sovereign European Application Platform*

## 1. Ziel / Nicht-Ziele

**Ziel:** Listener, routing, forward to mock upstream, embedded 404.

**Nicht-Ziele:** TLS, PROXY (still optional `off` for tests).

## 2. Defaults

- Unknown Host → 404 (embedded page)
- Header/body caps from `[limits]`
- Path traversal → 400

## 3. Testmatrix

| Art | Test |
|-----|------|
| Unit | router longest-prefix, unknown host |
| Integration | `tests/proxy_h1.rs` mock upstream |
| Negativ | traversal / absolute-URI mismatch |

## 4. Beispiel

See `examples/proxy_h1/`.

## 5. Spec-Diff

`ARCHITECTURE.md` module map; `CONNECTION.md` mock-seda note.

## 6. Risiken

Manual HTTP/1.1 upstream writer (MVP); upgrade to hyper client later if needed.
