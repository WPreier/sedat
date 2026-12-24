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

## Architecture

## Overview

SeDat is the edge of the **Sovereign European Application Platform**: a minimal
reverse proxy that terminates TLS, obtains certificates via ACME DNS-01, applies
edge limits, and forwards requests to Seda (or other upstreams) with PROXY
Protocol v2.

```text
Client
  │  HTTPS (HTTP/1.1 | HTTP/2 | optional HTTP/3)
  ▼
SeDat
  │  TLS terminate · SNI · rate-limit · route
  │  privilege-dropped & sandboxed process
  ▼
PROXY Protocol v2 (recommended) or plain HTTP
  │
  ▼
Seda / upstream (localhost or private network only)
```

## Process model

1. Parse CLI / load active config (fail-closed, single-threaded).
2. Load initial TLS material (static PEM pair, `state_dir/cert.pem`, or locally generated bootstrap cert).
3. Bind **all** sockets synchronously (HTTP, HTTPS, redirect, optional loopback metrics sidecar, optional HTTP/3 UDP, Admin Unix socket + fail-closed ACL).
4. Hand `state_dir` ownership to `server.user` if configured, then perform **privilege drop** (`setgroups([])`, `setgid`, `setuid`, `PR_SET_DUMPABLE=0`).
5. Apply **Landlock** and **Seccomp-BPF** while still single-threaded so every worker thread inherits the sandbox.
6. Start the multi-threaded Tokio runtime, accept loops (h1/h2 TCP, optional h3 UDP), Admin socket, SIGHUP reload handler, upstream health probes, and optional ACME renewal loop.
7. Send `sd_notify(READY=1)` and periodic `WATCHDOG=1` heartbeats to systemd.

## Module map

| Module | Responsibility |
|--------|----------------|
| `config` | TOML parse, validate, active copy, reload, schema version, security diff & restart-drift tracking |
| `proxy` | Routing, forwarding, upstream pools/health/retry, mTLS/pinning, 404 embed, header hygiene |
| `tls` | rustls + **aws-lc-rs** acceptor, SNI, cert hot-swap, hybrid PQ KEX |
| `acme` | DNS-01 via `instant-acme`, account persist, ARI + expiry renewal |
| `limits` | Connection / header / body / rate / Slowloris caps, IP bans & HMAC ban-share |
| `hardening` | Privilege drop, Landlock, Seccomp-BPF, systemd `sd_notify` / watchdog |
| `admin` | Unix socket control plane, token auth, selftest, loopback Prometheus sidecar |
| `audit` | Non-blocking JSONL audit sink (size & age rotation) + fixed-cardinality deny/reject counters |
| `embed` | `/sedat` / `/seda` documentation routes |
| `http3` | Feature-gated QUIC/h3 listener |

## Stack (defaults)

- **Runtime:** tokio
- **HTTP:** hyper 1.x + h2
- **TLS:** rustls + **aws-lc-rs** (TLS 1.2 + 1.3; hybrid KEX `X25519MLKEM768`)
- **ACME:** instant-acme (DNS-01)
- **HTTP/3:** quinn + h3 behind `experimental.h3` / feature `http3`

Not used: Pingora, OpenSSL as hard dependency, HTTP-01 as sole challenge.

## Trust boundaries

1. **Public listeners** – untrusted clients; strict header/size limits; unknown Host rejected.
2. **Admin socket** – trusted local operators only (filesystem permissions + optional token).
3. **Upstream** – SeDat is the only allowed PROXY source; Seda must not be public.
4. **Inbound PROXY** – disabled by default; only behind explicit CIDR allowlist.

## Routing

Virtual hosts + path-prefix routes from config. Default: reject unknown Host with embedded 404/400. Embedded docs paths (`/sedat`, `/seda`) short-circuit when enabled.

## Config lifecycle (summary)

User edits a visible TOML file. On successful validation SeDat atomically copies it to a hidden **active** config (mode `0600`). Failures report **line + reason** and keep the previous active config. See [CONFIG.md](CONFIG.md).

## Related docs

- [SECURITY.md](SECURITY.md) – security principles and checklist
- [THREAT_MODEL.md](THREAT_MODEL.md) – assets, abuse cases, test mapping
- [OPERATIONS.md](OPERATIONS.md) – deploy, systemd, Docker, metrics
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) – diagnosis & common errors
- [DECISIONS.md](DECISIONS.md) – ADRs
- [CONNECTION.md](CONNECTION.md) – SeDat ↔ Seda
