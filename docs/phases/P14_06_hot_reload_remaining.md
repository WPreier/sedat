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
# P14.6 – Hot-reload remaining knobs (ban-share + ACME)

*SeDat — Sovereign European Application Platform*

## Summary

P14.1 live-reloaded limits and static TLS. This step extends admin/`SIGHUP`
`reload` for the remaining **safe** knobs without weakening fail-closed:

| On reload | Behavior |
|-----------|----------|
| Ban-share path / secret / poll | Rebuild `BanShareStore`; invalid config **keeps previous** store |
| ACME knobs (domains, directory, renew window, DNS, `enabled=false`) | `AcmeManager::replace_config` when the renewal loop was started at boot; idle when disabled |
| ACME enable from cold (`enabled=false` → `true` without a boot-time manager) | **Restart required** (reply `acme=restart_required_to_enable`) |

## Still requires process restart

| Knob | Why |
|------|-----|
| `server.listen` / TLS listen / QUIC bind | Sockets already bound; rebinding mid-flight is unsafe |
| Landlock / seccomp | Sandbox applied once at startup; cannot widen/reapply safely |
| `server.metrics_listen` | Metrics sidecar bind address fixed at boot |
| ACME enable when loop never started | No `AcmeManager` task to attach; fail-closed note on reload |

Listen / sandbox / metrics-bind remain restart-only **by design**.

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest sh -c \
  "cargo test --lib -- reconfigure_ban_share replace_config_updates --nocapture"
```
