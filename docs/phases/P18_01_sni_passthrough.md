<!--
Copyright 2026 Wolfgang Preier

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
-->
# P18 — SNI passthrough (v0.3.2)

## Behavior

`[[passthrough]]` names an exact lowercase SNI. After the plaintext inbound
PROXY header (if any) and before `TlsAcceptor::accept`, sedat reads a
ClientHello with `rustls::server::Acceptor` (at most 16 KiB, 5 seconds).

- Match: connect to `upstream` (`host:port`, loopback unless
  `upstream_allowlist` pins it), optionally write PROXY v2, write the
  buffered hello, then copy both directions until idle, max duration, or EOF.
  A failed connect closes the client. It does not fall back to termination.
- No SNI, a different name, or an unreadable hello: the same bytes are
  replayed into the existing rustls terminator via `PrefixedIo`.
- Too large, too slow, or EOF before a hello: the connection is closed.
- Empty table: the peek is skipped. Terminated names behave as before.

Passthrough names do not get ACME, security headers, HTTP limits, HTTP/3,
or Alt-Svc. IP bans, the global rate bucket, the entry allow/deny lists,
`rate_limit_per_ip`, and `max_connections` still apply. `require_pq_kex`
does not apply; load logs a warning and status/selftest print
`pq: not enforced (passthrough)`.

`proxy_protocol.inbound_placement = after_tls` does not rewrite the client
address for these names, because there is no decrypted stream.

## Operator surfaces

- Audit: `passthrough_open`, `passthrough_close` (peer, sni, upstream,
  bytes, duration, reason).
- Prometheus: `sedat_passthrough_opened_total`,
  `sedat_passthrough_active`, `sedat_passthrough_bytes_in_total`,
  `sedat_passthrough_bytes_out_total`,
  `sedat_passthrough_rejected_total{reason}`.
- Selftest: `passthrough_pq` and a TCP connect to each upstream.
- Hot reload adds and removes entries without a process restart.

## Tests

`tests/passthrough.rs`: mTLS client certificate required by the upstream,
WebSocket upgrade through the splice, other SNI and missing SNI stay
terminated, broken ClientHello closes, PROXY v2 on and off, hot reload.
Unit tests cover a slow and an oversized hello.
