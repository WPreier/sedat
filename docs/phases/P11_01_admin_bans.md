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
# P11.1 – Admin `bans` / `unban <ip>`

*SeDat — Sovereign European Application Platform*

## Summary

Operators can list and clear **temporary IP bans** via the admin Unix socket
(same AUTH gate as other commands when a token is configured). Manual clears
emit JSONL `admin_unban` (distinct from TTL-driven `ip_unban`).

## Commands

| Command | Reply |
|---------|--------|
| `bans` | `OK bans n=N` plus one line per active ban: `<ip> remaining_secs=T` |
| `unban <ip>` | `OK unban <ip>` or `ERR unban: …` (usage / invalid / not banned) |
| `help` | Lists `bans` and `unban <ip>` |

Aliases: `ban-list` / `ban_list` → same as `bans`.

## Auth

When `SEDAT_ADMIN_TOKEN` / `admin_token_file` / `admin_token` is set, send
`AUTH <token>` first (unchanged P10.4 behavior). `bans` / `unban` require auth.

## Audit

| Event | When |
|-------|------|
| `admin_unban` | Successful admin `unban` (`peer`, `source=admin`) |

TTL expiry still uses `ip_unban` from the proxy path (P10.3).

## Tests

- Unit: `src/limits` `list_and_unban`
- Unit: `src/admin` `bans_and_unban_commands`, `help_lists_bans_unban`

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest cargo test --lib limits::tests::list_and_unban
docker run --rm -v "%CD%":/src -w /src rust:latest cargo test --lib admin::tests::bans_and_unban
```
