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
# P17.4 – Prometheus rate_limit / ban hit counters

*SeDat — Sovereign European Application Platform*

## Summary

Token-bucket rate limits and temporary IP bans (T13) were visible via JSONL /
admin `bans`, but not as scrapable counters.

**Fix:** `Limiter` increments process-lifetime counters; admin/metrics expose:

```text
# TYPE sedat_rate_limited_total counter
sedat_rate_limited_total 0
# TYPE sedat_ban_hits_total counter
sedat_ban_hits_total 0
```

| Metric | When incremented |
|--------|------------------|
| `sedat_rate_limited_total` | `RateOutcome::RateLimited` |
| `sedat_ban_hits_total` | `RateOutcome::Banned` (active ban hit or newly applied) |

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib -- rate_and_ban_hit metrics_expose_rate_and_ban --nocapture"
```
