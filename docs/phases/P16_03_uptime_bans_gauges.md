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
# P16.3 – Prometheus uptime + bans_active

*SeDat — Sovereign European Application Platform*

## Summary

Ops dashboards already scrape connections, audit drops, and restart-required
drift. Missing: process uptime and how many temporary IP bans are active.

**Fix:** Emit two gauges on admin `metrics` / loopback `/metrics`:

```text
# HELP sedat_uptime_seconds Seconds since process/admin start.
# TYPE sedat_uptime_seconds gauge
sedat_uptime_seconds 42
# HELP sedat_bans_active Active temporary IP bans.
# TYPE sedat_bans_active gauge
sedat_bans_active 0
```

| Change | Detail |
|--------|--------|
| `src/limits/mod.rs` | `Limiter::bans_active()` |
| `src/admin/mod.rs` | Append gauges in `prometheus_text` |

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib -- metrics_expose_uptime_and_bans status_format --nocapture"
```
