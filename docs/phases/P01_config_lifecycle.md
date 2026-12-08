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
# Phase 1 – Config Lifecycle

*SeDat — Sovereign European Application Platform*

## 1. Ziel / Nicht-Ziele

**Ziel:** TOML laden/validieren/aktivieren, Fail-Closed, `--resetconfig`.

**Nicht-Ziele:** Netzlogik.

## 2. Defaults

- Active copy: `.sedat.active.toml`, mode `0600` (Unix)
- `schema_version = 1` + fail-closed `migrate_toml` / `--migrate-config`
- Regex on hosts/paths/upstreams/listen/CIDRs

## 3. Testmatrix

| Art | Test |
|-----|------|
| Unit | `parse_default_config`, syntax line, validation host/path |
| Integration | reload keeps old on failure |
| Example | `cargo run --example config_demo` |

## 4. Beispiel

```bash
cargo run --example config_demo
# == good.toml: OK
# == bad_line_12.toml: FAIL: validation error at line … invalid host
```

## 5. Spec-Diff

`CONFIG.md` expanded to match schema; default asset `assets/default_config.toml`.

## 6. Risiken

Line numbers are best-effort from TOML span / needle search.
