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
# P17.6 – Install / Update / Beispiel-Config Docs

*SeDat — Sovereign European Application Platform*

| | |
|--|--|
| **Status** | **done** (v0.1.43) |
| **Scope** | Dokumentation only (kein Runtime-Verhalten) |

## Deliverables

- [docs/INSTALL.md](../INSTALL.md) – Linux-primär: Build, systemd, Privilege-Drop,
  State-Dirs, Firewall TCP/UDP 443, ACME staging, Verify (`selftest`/`health`/`ready`)
- [docs/UPDATE.md](../UPDATE.md) – git/binary Update, `--migrate-config`,
  Reload vs Restart / `restart_required`, Rollback
- [examples/config/full.example.toml](../../examples/config/full.example.toml) –
  annotiertes Schema-v1-Vollbeispiel (server, limits, logging/audit, routes, TLS/ACME
  DNS providers, proxy, embedded_docs, hardening, ban_share, experimental.h3)
- Cross-Links: README, CONFIG, OPERATIONS, DEV_SETUP, `examples/config/README.md`

## Notes

- Schema muss `src/config/schema.rs` entsprechen; keine erfundenen Keys.
- Nested `sedat/` / `.cursor/` nicht committen.
