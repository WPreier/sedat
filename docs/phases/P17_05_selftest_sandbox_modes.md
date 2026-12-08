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
# P17.5 – Selftest Landlock/seccomp mode

*SeDat — Sovereign European Application Platform*

## Summary

Threat model T10 relies on Landlock + seccomp after drop. Operators had no
selftest signal for the configured modes beyond reading TOML.

**Fix:** Selftest checks `hardening_landlock` and `hardening_seccomp`:

| Result | When |
|--------|------|
| PASS `mode=auto\|off\|required` | Valid enum (informational) |
| FAIL `invalid mode=…` | Anything else |

Does not probe kernel enforcement — only config clarity.

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib -- selftest_fails_invalid_sandbox selftest_passes_defaults --nocapture"
```
