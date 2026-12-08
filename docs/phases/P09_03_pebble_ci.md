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
# P09.3 – Automated Pebble issuance in CI

*SeDat — Sovereign European Application Platform*

See [ROADMAP_P09.md](../ROADMAP_P09.md).

**Code:** completed ACME `order_once` DNS-01 path; `scripts/ci_pebble_issue.sh`; CI job + Compose profile.
**Exit:** Cert material under state dir without LE staging network (`PEBBLE_VA_ALWAYS_VALID=1`).
