<!--
Copyright 2026 Wolfgang Preier

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

    (the rest of the Apache header is identical to the other roadmaps)
-->
# SeDat — Roadmap P18 (SNI passthrough)

TLS passthrough for names that must terminate TLS themselves (client
certificates and WebSocket), starting with Tesla fleet-telemetry.
Shipped in **0.3.2**. `schema_version` stays **1**: `[[passthrough]]` is
optional and empty by default, so existing files load unchanged.

An empty table does not read the ClientHello. The public `:443` listener
stays in this process; a second TCP service cannot share that socket.

## Steps

| Step | Status | What |
|------|--------|------|
| P18.1 | done (0.3.2) | `[[passthrough]]` schema, validation, diff, hot reload |
| P18.2 | done (0.3.2) | ClientHello peek and raw splice in `serve_https` |
| P18.3 | done (0.3.2) | Bans, client nets, rate limit, connection cap, PQ warning |
| P18.4 | done (0.3.2) | Audit, Prometheus, selftest TCP probe |
| P18.5 | done (0.3.2) | `tests/passthrough.rs` |
| P18.6 | done (0.3.2) | Docs, example, threat-model note |

Phase note: [phases/P18_01_sni_passthrough.md](phases/P18_01_sni_passthrough.md).

## Not in this phase

Checking client certificates inside sedat, or speaking WebSocket after sedat
terminates TLS ("Weg B"). Noted in [IDEAS.md](IDEAS.md).
