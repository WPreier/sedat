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
# P09.1 – Landlock / seccomp after privilege drop

*SeDat — Sovereign European Application Platform*

See [ROADMAP_P09.md](../ROADMAP_P09.md).

**Code:** `src/hardening/mod.rs` (`apply_sandbox`), config `[hardening]`.
**Exit:** `auto` skips gracefully; `required` fails closed; docs note Linux-only.

**Follow-up (P10.9):** real seccomp-BPF allowlist beyond NO_NEW_PRIVS —
see [P10_09_seccomp_bpf.md](P10_09_seccomp_bpf.md).
