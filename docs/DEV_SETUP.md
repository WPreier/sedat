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

## Development setup

Same test commands everywhere:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
# Optional HTTP/3 suite:
cargo test --features http3 --lib
cargo test --features http3 --test h3_attack_corpus --test h3_proxy
```

## Native Linux

1. Install Rust (rustup): `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
2. Install build tools (`aws-lc-rs` requires `cmake`): `sudo apt-get install -y build-essential cmake pkg-config`
3. `git clone https://github.com/WPreier/sedat.git && cd sedat`
4. `cargo test`
5. Optional: `docker compose -f docker-compose.dev.yml up mock-seda` for local upstream testing

## WSL2 (Windows)

1. Install WSL2 + Ubuntu.
2. Inside WSL: install `build-essential cmake pkg-config` and `rustup` as on Linux.
3. Clone/mount the repo and run `cargo test`.
4. For Docker-backed services, use Docker Desktop with WSL2 backend.

> Privilege-drop, Landlock, seccomp, and Unix admin-socket tests run under Linux/WSL; they are skipped on native Windows.

## Docker-only (no local Rust)

```bash
docker run --rm --dns 8.8.8.8 \
  -v "$PWD:/src" -w /src rust:bookworm \
  bash -c 'apt-get update && apt-get install -y cmake && cargo test'
```

Or build the release image:

```bash
docker build -f deploy/Dockerfile -t sedat:dev .
```

> If crates.io DNS fails inside Docker Desktop, pass `--dns 8.8.8.8`.

## Windows native (best-effort)

```powershell
winget install Rustlang.Rustup
# restart shell so cargo is on PATH (MSVC build tools + cmake required for aws-lc-rs)
cargo test
```

Not supported for production: privilege drop, Landlock/seccomp, Unix admin socket, systemd.

## Useful examples

| Example | Command |
|---------|---------|
| Placeholder listen | `cargo run --example hello_listen` |
| Config fail-closed | `cargo run --example config_demo` |
| Minimales TOML | `examples/config/good.toml` |
| Vollbeispiel TOML | `examples/config/full.example.toml` |
| H1 proxy demo | `examples/proxy_h1/` |
| ACME staging | `examples/acme_staging/` |
| Hardening scripts | `examples/hardening/` |
| HTTP/3 | `examples/http3/` (feature `http3`) |
| E2E | `examples/e2e_seda/` |

Produktion / Update / Fehlersuche: [INSTALL.md](INSTALL.md) · [UPDATE.md](UPDATE.md) · [CONFIG.md](CONFIG.md) · [OPERATIONS.md](OPERATIONS.md) · [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
