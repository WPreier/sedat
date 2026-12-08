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
# P17.1 – Split `health` / `ready` (restart_required gate)

*SeDat — Sovereign European Application Platform*

## Summary

After P15.3/P16, restart-only drift is visible on `status`, `reload`, selftest,
Prometheus, and JSONL — but admin `health`/`ready` were aliases that always
returned `OK healthy`. Operators (and scripts) that only probe readiness missed
boot-bound drift.

**Fix:**

| Command | Role | Behavior |
|---------|------|----------|
| `health` | Liveness | Always `OK healthy`; appends ` restart_required=…` when drifted |
| `ready` | Readiness | `OK ready` when clean; `ERR not_ready restart_required=…` when drifted |

Same key set as P15.3 (`RestartOnlySnapshot`).

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib -- ready_fails_on_restart no_token_allows_commands --nocapture"
```
