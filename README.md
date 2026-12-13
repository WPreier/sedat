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
# SeDat — Sovereign European Application Platform

**SeDat** (türkisch: „der Rechtschaffene“) ist die Edge-Komponente der
**Sovereign European Application Platform**: ein minimaler, sicherheitsgehärteter
Reverse-Proxy in Rust.

**Hersteller:** Ing. Wolfgang Preier · Penguin Power Communication ·
Sportplatzgasse 3, 7441 Pilgersdorf, Austria · Tel. +43 664 8585826 ·
<a href="mailto:preier@ppc.at">preier@ppc.at</a> · <https://ppc.at>  

**Co-Autor:** Cursor (Auto / Composer)  

**License:** [Apache License 2.0](LICENSE) (SPDX: `Apache-2.0`) · [NOTICE](NOTICE) ·
[AUTHORS.md](AUTHORS.md) · [docs/IMPRESSUM.md](docs/IMPRESSUM.md) ·
[docs/LICENSE.md](docs/LICENSE.md)

Companion-Projekt: **[Seda](https://github.com/WPreier/seda)** (Static Memory Client).

```text
Internet → SeDat (TLS 1.2/1.3 + PQ KEX, h1/h2/h3*, ACME DNS-01, Limits)
        → PROXY Protocol v2 → Seda / Mock-Seda
```

\* HTTP/3 hinter Feature-Flag `http3` und `experimental.h3 = true`.

## Status

**0.3.1** — Vollständiger Reverse-Proxy mit immer aktivem TLS (`rustls` +
`aws-lc-rs`, hybrider Post-Quantum KEX `X25519MLKEM768`), ACME DNS-01 + ARI
(Default aus; Primärweg TXT/Zone-File), Upstream-Pools/Health/Retry, PROXY v2,
Rate-Limits & IP-Bans (inkl. Ban-Share), Linux Landlock + Seccomp-BPF und
gehärtetem Admin-Socket.  
Offene Freigabe- und bewusst ausgelassene Punkte: [docs/STATUS.md](docs/STATUS.md).  
Primärplattform: **Linux**. Windows-Entwicklung über **WSL2** oder **Docker**.

## Quick start

```bash
# Tests & Beispiel-Konfiguration starten
cargo test
cargo run -- --config examples/config/good.toml --listen 127.0.0.1:8080
```

Docker:

```bash
docker compose -f docker-compose.dev.yml up --build mock-seda
docker build -f deploy/Dockerfile -t sedat:0.3.1 .
```

Siehe [docs/DEV_SETUP.md](docs/DEV_SETUP.md).

## Dokumentation

| Thema | Link |
|-------|------|
| **Installation** | [docs/INSTALL.md](docs/INSTALL.md) |
| **Update, Migration & Rollback** | [docs/UPDATE.md](docs/UPDATE.md) |
| **Deploy kmbhelp** | [docs/DEPLOY_KMBHELP.md](docs/DEPLOY_KMBHELP.md) |
| **Fehlersuche / Troubleshooting** | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |
| **Betrieb (Admin, Metriken, Audit)** | [docs/OPERATIONS.md](docs/OPERATIONS.md) |
| **Konfiguration & Lifecycle** | [docs/CONFIG.md](docs/CONFIG.md) |
| **Beispiel-TOML (vollständig)** | [examples/config/full.example.toml](examples/config/full.example.toml) |
| **Mehrere Instanzen (Multi-Instance)** | [docs/MULTI_INSTANCE.md](docs/MULTI_INSTANCE.md) |
| **ACME DNS-01 (Site & Wildcard)** | [docs/ACME_DNS01.md](docs/ACME_DNS01.md) · [ausführlich](docs/ACME_DNS01_AUSFUEHRLICH.md) |
| **Post-Quantum (PQC)** | [docs/PQC.md](docs/PQC.md) · [ausführlich](docs/PQC_AUSFUEHRLICH.md) |
| **Sicherheit & Threat Model** | [docs/SECURITY.md](docs/SECURITY.md) · [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| **Architektur & Entscheidungen (ADR)** | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/DECISIONS.md](docs/DECISIONS.md) |
| **Verbindung zu Seda** | [docs/CONNECTION.md](docs/CONNECTION.md) |
| **Dev-Setup (Linux / WSL2 / Docker)** | [docs/DEV_SETUP.md](docs/DEV_SETUP.md) |
| **Anforderungen & Stand** | [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) · [docs/STATUS.md](docs/STATUS.md) |
| **Changelog & Historie** | [CHANGELOG.md](CHANGELOG.md) · [docs/IDEAS.md](docs/IDEAS.md) · [docs/phases/](docs/phases/) |
| **Impressum / Hersteller** | [docs/IMPRESSUM.md](docs/IMPRESSUM.md) · [AUTHORS.md](AUTHORS.md) |

**Einstieg Produktion:** [INSTALL.md](docs/INSTALL.md) → [CONFIG.md](docs/CONFIG.md) → [OPERATIONS.md](docs/OPERATIONS.md).  
**Bestehende Installation:** [UPDATE.md](docs/UPDATE.md) · **Bei Problemen:** [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).  
**Lokales Voll-Lab mit Seda + DNS-01:** [examples/lab_ppc_at/](examples/lab_ppc_at/).

## CLI

```text
sedat [--config PATH] [--listen ADDR] [--resetconfig] [--validate] [--migrate-config] [--version]
```
