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
# Phase 0 – Specs & Fundament

*SeDat — Sovereign European Application Platform*

## 1. Ziel und Nicht-Ziele

**Ziel:** Entscheidungsfähige Specs, Cargo-Skelett, CI, Dev-Setup (Linux/WSL/Docker).

**Nicht-Ziele:** Proxy-Logik, TLS, ACME (kommen in späteren Phasen).

## 2. Defaults + Begründung

Siehe [DECISIONS.md](../DECISIONS.md): hyper/tokio/rustls, DNS-01, PROXY v2, TOML fail-closed, Linux-primär.

## 3. Testmatrix

| Art | Was | Plattform |
|-----|-----|-----------|
| Unit | `version` / smoke | alle |
| Tooling | `cargo fmt`, `clippy -D warnings` | CI Linux |
| Example | `hello_listen` starts | alle |

## 4. Praktisches Beispiel

```bash
cargo test
cargo run --example hello_listen
# erwartet: Listening on 127.0.0.1:18080 — placeholder 503
```

## 5. Spec-Diff

- Neu: ARCHITECTURE, SECURITY, OPERATIONS, IDEAS, DECISIONS, DEV_SETUP
- Ausbau: REQUIREMENTS, CONFIG, CONNECTION
- Neu: CI, docker-compose.dev.yml, Cargo.toml

## 6. Risiken / nächste Schritte

- Windows ohne WSL: nur best-effort → Phase 1+ mit Docker absichern
- Specs noch ohne Laufzeitbeweis → Phase 1 Config-Lifecycle
