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
# P10.6 – E3 Upstream-IP-Pin

*SeDat — Sovereign European Application Platform*

## Summary

Per-route **upstream IP allowlist**. When non-empty, SeDat resolves the upstream
host, keeps only addresses matching the pin, connects to a matching address, and
re-checks the connected peer. Empty allowlist = no pin (backward compatible).

## Config

```toml
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://backend.internal:9080"
upstream_allowlist = ["10.0.0.5", "10.0.0.0/8"]  # empty = unrestricted
# hostname literals + DNS refresh: see P12.5
```

| Behavior | Result |
|----------|--------|
| Allowlist empty | DNS + connect as before |
| Resolved IPs none in allowlist | **Fail-closed** → 502 (`upstream_ip_pin`) |
| Connect succeeds but peer leaves pin | Fail-closed |

## Security

Mitigates DNS rebinding / unexpected upstream IPs after resolver compromise or
hostile DNS updates when an explicit pin is configured.

## Tests

- Unit: `src/proxy/upstream_pin.rs`
- Integration: `tests/upstream_pin.rs`

## Verify

```bash
docker run --rm -v "%CD%":/src -w /src rust:latest cargo test upstream_pin
```
