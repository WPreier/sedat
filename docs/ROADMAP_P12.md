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
# SeDat — Sovereign European Application Platform

## Roadmap P12 (post-P11 backlog)

Follow-ups from [IDEAS.md](IDEAS.md) after **P11 complete** (v0.1.16).
**E8** moved to [ROADMAP_P13.md](ROADMAP_P13.md); **E9** stays rejected.

Implement as **separate steps**; after each: Zwischenfazit, verify, patch bump,
commit + push/PR, wait for review.

## Suggested order

```text
P12.1 Metrics-sidecar token     ← reuse admin token; Bearer on /metrics
P12.2 Sliding / extending bans  ← TTL refresh on strike while banned
P12.3 Token rotation w/o reload ← hot-swap admin (and metrics) token
P12.4 Time-based audit rotate   ← age rotate beside size rotate
P12.5 Upstream pin re-resolve   ← hostname literal + periodic DNS refresh
P12.6 Shared ban state (replicas) ← multi-instance (larger)
→ continued in [ROADMAP_P13.md](ROADMAP_P13.md)
```

## Step breakdown

### P12.1 – Metrics sidecar token

| | |
|--|--|
| **Status** | **done** (v0.1.17) |
| **Behavior** | When admin token is configured, loopback `GET /metrics` requires `Authorization: Bearer <token>` (fail-closed). Empty token → unchanged loopback-only. Admin Unix socket AUTH unchanged. |
| **Phase note** | [phases/P12_01_metrics_sidecar_token.md](phases/P12_01_metrics_sidecar_token.md) |

### P12.2 – Sliding / extending bans

| | |
|--|--|
| **Status** | **done** (v0.1.18) |
| **Behavior** | Extend ban TTL when abuse continues while already banned (`ban_extend_while_banned`, JSONL `ip_ban_extend`) |
| **Phase note** | [phases/P12_02_sliding_bans.md](phases/P12_02_sliding_bans.md) |

### P12.3 – Token rotation without reload

| | |
|--|--|
| **Status** | **done** (v0.1.19) |
| **Behavior** | Admin `reload-token` re-reads env/file/config into live gate; dual-token overlap; fail-closed if sources empty |
| **Phase note** | [phases/P12_03_token_rotation.md](phases/P12_03_token_rotation.md) |

### P12.4 – Time-based audit log rotation

| | |
|--|--|
| **Status** | **done** (v0.1.20) |
| **Behavior** | Age-based rotate via `audit_jsonl_max_age_secs` (default 0) beside size rotate |
| **Phase note** | [phases/P12_04_audit_age_rotate.md](phases/P12_04_audit_age_rotate.md) |

### P12.5 – Upstream pin hostname + re-resolve

| | |
|--|--|
| **Status** | **done** (v0.1.21) |
| **Behavior** | Hostname literals in pin + cached DNS refresh (`upstream_dns_refresh_secs`); fail-closed if expanded pin empty / peer leaves set |
| **Phase note** | [phases/P12_05_upstream_pin_reresolve.md](phases/P12_05_upstream_pin_reresolve.md) |

### P12.6 – Shared ban state across replicas

| | |
|--|--|
| **Status** | **done** (v0.1.22) |
| **Behavior** | File-backed HMAC JSON ban map (`ban_share_path`); max expiry wins; unban tombstones; secret required when enabled |
| **Phase note** | [phases/P12_06_shared_ban_state.md](phases/P12_06_shared_ban_state.md) |

## Status board

| Step | Item | Status |
|------|------|--------|
| 1 | Metrics-sidecar token | **done** (v0.1.17) |
| 2 | Sliding / extending bans | **done** (v0.1.18) |
| 3 | Token rotation w/o reload | **done** (v0.1.19) |
| 4 | Time-based audit rotate | **done** (v0.1.20) |
| 5 | Upstream pin re-resolve | **done** (v0.1.21) |
| 6 | Shared ban state | **done** (v0.1.22) |

## P12 complete

All planned P12 steps are shipped (v0.1.17–v0.1.22). Later backlog remains in
[ROADMAP_P13.md](ROADMAP_P13.md) / [IDEAS.md](IDEAS.md).
