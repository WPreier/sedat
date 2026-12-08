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
# P10.2 – E5 JSONL-Audit-Log

*SeDat — Sovereign European Application Platform*

## Summary

Optional append-only **JSONL** audit sink for SIEM / ops. Disabled by default
(fail-closed: no file until explicitly configured). Complements P09.7
`sedat::audit` tracing lines and includes **`request_id`** on proxy denials
when request-id generation is enabled (P10.1).

## Config

```toml
[logging]
# empty = off (default)
audit_jsonl = "./state/audit.jsonl"
audit_jsonl_max_bytes = 10485760   # size rotate to *.jsonl.1; 0 = never
audit_jsonl_max_age_secs = 0       # age rotate (P12.4); 0 = off
```

## Event shapes (`v: 1`)

Common fields: `ts` (RFC3339), `v`, `event`, `request_id` (string or null), `peer` (string or null).

| `event` | When | Notes |
|---------|------|--------|
| `startup` | Process start (sink enabled) | `version` |
| `config_reload` | Admin `reload` success | `summary`, `changes[]`; `request_id` null |
| `proxy_deny` | Edge rejection / upstream error | `reason`, `status`, `host`, `path`; **`request_id` when available** |
| `proxy_reject` | Inbound PROXY framing rejected pre-HTTP (P11.3) | `reason`, `stage`; `request_id` null |
| `ip_ban` / `ip_ban_extend` / `ip_unban` | Temporary ban lifecycle (P10.3 / P12.2) | `duration_secs` / `strikes` on ban; `previous_remaining_secs` on extend; **`request_id` when available** |
| `admin_auth_fail` | Admin token rejected / missing (P10.4) | `reason` only — never the secret |
| `admin_selftest` | Admin `selftest` completed (P10.5) | `ok`, `failed[]` |

`proxy_deny` reasons include: `rate_limit`, `smuggling`, `header_bomb`,
`absolute_uri_host_mismatch`, `path_traversal`, `missing_host`,
`sni_host_mismatch`, `unknown_host_or_path`, `upstream_error`.

## Safety

- Request path uses `try_lock`; contended / I/O failure → drop + counter (never blocks).
- Counter exposed as Prometheus `sedat_audit_dropped_total` (P11.4).
- Path validation rejects URLs / NUL; empty path disables.
- Reload reconfigures the sink when `audit_jsonl` changes.

## Tests

- Unit: `src/audit.rs`
- Integration: `tests/audit_jsonl.rs`

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest cargo test audit
```
