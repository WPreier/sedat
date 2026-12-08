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
# P14.1 – Broaden hot-reload (limits + static TLS + SIGHUP)

*SeDat — Sovereign European Application Platform*

## Summary

Config `reload` already swapped routes via `ArcSwap` and refreshed audit/token
gates. This step closes the main remaining live gaps called out in IDEAS
(“Hot-reload … partial”):

| On reload | Behavior |
|-----------|----------|
| `limits.*` knobs used by `Limiter` (conn/header/body/timeouts/H3 caps) | **`Limiter::reconfigure`** |
| Static `tls.cert_path` / `tls.key_path` | **Hot-swap** into `TlsState` when wired; load errors keep previous cert |
| Unix **SIGHUP** | Same path as admin `reload` |

## Still requires process restart

Originally: listen, Landlock/seccomp, metrics bind, ACME enable/loop, ban-share.
**P14.6** hot-reloads ban-share + live ACME knobs; remaining restart-only list is
in [P14_06_hot_reload_remaining.md](P14_06_hot_reload_remaining.md).

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib -- reconfigure_updates_connection_cap live_reload_updates_limits --nocapture"
```
