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
# P15.3 – Restart-required drift reporting

*SeDat — Sovereign European Application Platform*

## Summary

After P14.6, live reload still cannot apply listen binds, Landlock/seccomp,
metrics sidecar bind, or ACME enable-from-cold. Operators could successfully
`reload` and miss that those knobs still need a process restart.

**Fix:** Capture a `RestartOnlySnapshot` at process boot. Compare against the
active config on admin `status` / `reload` (suffix ` restart_required=…`) and
fail selftest check `restart_required` when drift is present.

| Change | Detail |
|--------|--------|
| `src/config/diff.rs` | `RestartOnlySnapshot`, `restart_required_keys`, note formatter |
| `src/admin/mod.rs` | `AdminState.boot`; status/reload annotate drift |
| `src/admin/selftest.rs` | Check `restart_required` (PASS only when empty) |
| `src/main.rs` | Snapshot at admin start (`acme_started` flag) |

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib -- restart_required status_reports_restart selftest_fails_restart --nocapture"
```
