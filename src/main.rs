// Copyright 2026 Wolfgang Preier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! SeDat — Sovereign European Application Platform (binary entrypoint).

use std::net::{SocketAddr, TcpListener as StdTcpListener, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use tokio::net::TcpListener;
use tracing::{info, warn};

use sedat::acme::{self, AcmeManager, AcmePaths};
use sedat::admin::{self, AdminState};
use sedat::audit::AuditSink;
use sedat::config::{self, SedatConfig};
use sedat::hardening;
use sedat::logging;
use sedat::proxy::{self, ProxyState};
use sedat::tls::{self, TlsState};
use sedat::VERSION;

#[derive(Debug, Parser)]
#[command(
    name = "sedat",
    version = VERSION,
    about = "SeDat — Sovereign European Application Platform (high-security reverse proxy)"
)]
struct Cli {
    /// Path to user TOML config.
    #[arg(long, default_value = "sedat.toml")]
    config: PathBuf,

    /// Override plain HTTP listen address.
    #[arg(long)]
    listen: Option<String>,

    /// Write default config and activate it.
    #[arg(long)]
    resetconfig: bool,

    /// Validate config and exit.
    #[arg(long)]
    validate: bool,

    /// Rewrite user config through the schema migration helper (fail-closed), then exit.
    #[arg(long)]
    migrate_config: bool,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    if cli.resetconfig {
        let active = config::reset_config(&cli.config, None)?;
        println!(
            "reset config written to {} (active: {})",
            active.user_path.display(),
            active.active_path.display()
        );
        if !cli.validate && cli.listen.is_none() {
            return Ok(());
        }
    }

    if !cli.config.exists() && !cli.resetconfig {
        anyhow::bail!(
            "config not found: {} (use --resetconfig to create a default)",
            cli.config.display()
        );
    }

    if cli.migrate_config {
        let text = std::fs::read_to_string(&cli.config)?;
        let migrated = config::migrate_toml(&text)?;
        std::fs::write(&cli.config, &migrated)?;
        let ver = config::peek_schema_version(&migrated)?;
        println!(
            "migrated {} to schema_version={} (fail-closed path)",
            cli.config.display(),
            ver
        );
        return Ok(());
    }

    if cli.validate {
        // Read-only validation: never mutate state_dir/.sedat.active.toml.
        let text = std::fs::read_to_string(&cli.config).map_err(|e| {
            anyhow::anyhow!(
                "cannot read configuration file {}: {e}",
                cli.config.display()
            )
        })?;
        let parsed = config::parse_toml(&text)?;
        println!("config OK (schema_version={})", parsed.schema_version);
        return Ok(());
    }

    let mut active = config::load_and_activate(&cli.config, None)?;
    if let Some(listen) = &cli.listen {
        active.config.server.listen = listen.clone();
    }

    logging::init(&active.config.logging.level);
    sedat::tls::configure_crypto_provider(active.config.tls.require_pq_kex)?;

    run(active.config, cli.config)
}

fn resolve_listen_addr(raw: &str, label: &str) -> anyhow::Result<SocketAddr> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    raw.to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("invalid {label} {raw:?}: {e}. SeDat did not start."))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("invalid {label} {raw:?}: no address resolved"))
}

fn bind_std_tcp(addr: SocketAddr, label: &str) -> anyhow::Result<StdTcpListener> {
    let listener = StdTcpListener::bind(addr)
        .map_err(|e| anyhow::anyhow!("cannot bind {label} {addr}: {e}. SeDat did not start."))?;
    listener.set_nonblocking(true).map_err(|e| {
        anyhow::anyhow!("cannot set non-blocking on {label} {addr}: {e}. SeDat did not start.")
    })?;
    Ok(listener)
}

fn collect_sandbox_paths(cfg: &SedatConfig, user_config: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut ro = Vec::new();
    let mut rw = Vec::new();

    // User config file (and its parent directory so atomic-rename reloads stay readable).
    ro.push(user_config.to_path_buf());
    if let Some(parent) = user_config.parent().filter(|p| !p.as_os_str().is_empty()) {
        ro.push(parent.to_path_buf());
    }

    let push_file_and_parent = |list: &mut Vec<PathBuf>, raw: &str| {
        let t = raw.trim();
        if !t.is_empty() {
            let p = PathBuf::from(t);
            list.push(p.clone());
            if let Some(parent) = p.parent().filter(|x| !x.as_os_str().is_empty()) {
                list.push(parent.to_path_buf());
            }
        }
    };

    if let Some(ref cert) = cfg.tls.cert_path {
        push_file_and_parent(&mut ro, cert);
    }
    if let Some(ref key) = cfg.tls.key_path {
        push_file_and_parent(&mut ro, key);
    }
    if let Some(ref ca) = cfg.acme.ca_bundle {
        push_file_and_parent(&mut ro, ca);
    }
    if let Some(ref ca) = cfg.acme.dns_ca_bundle {
        push_file_and_parent(&mut ro, ca);
    }
    push_file_and_parent(&mut ro, &cfg.server.admin_token_file);
    push_file_and_parent(&mut ro, &cfg.limits.ban_share_secret_file);

    for host in &cfg.routes.hosts {
        for path in &host.paths {
            push_file_and_parent(&mut ro, &path.upstream_mtls_ca);
            push_file_and_parent(&mut ro, &path.upstream_mtls_cert);
            push_file_and_parent(&mut ro, &path.upstream_mtls_key);
        }
    }

    let push_parent_rw = |list: &mut Vec<PathBuf>, raw: &str| {
        let t = raw.trim();
        if !t.is_empty() {
            if let Some(parent) = Path::new(t).parent().filter(|x| !x.as_os_str().is_empty()) {
                list.push(parent.to_path_buf());
            }
        }
    };

    push_parent_rw(&mut rw, &cfg.server.admin_socket);
    push_parent_rw(&mut rw, &cfg.limits.ban_share_path);
    push_parent_rw(&mut rw, &cfg.logging.audit_jsonl);
    if cfg.acme.enabled && cfg.acme.dns_provider == "file" {
        push_parent_rw(&mut rw, &cfg.acme.dns_file);
    }

    (ro, rw)
}

fn run(cfg: SedatConfig, user_config: PathBuf) -> anyhow::Result<()> {
    // Phase 1 (single-threaded, privileged): create state dir, load TLS, bind all sockets.
    std::fs::create_dir_all(&cfg.server.state_dir).map_err(|e| {
        anyhow::anyhow!(
            "cannot create state directory {}: {e}. SeDat did not start.",
            cfg.server.state_dir
        )
    })?;

    let http_addr = resolve_listen_addr(&cfg.server.listen, "server.listen")?;
    let std_http_listener = bind_std_tcp(http_addr, "HTTP listener")?;
    info!(%http_addr, "bound HTTP");

    // TLS is always on. An explicit cert/key pair is loaded as given. Otherwise
    // the leaf in state_dir is kept, or the bundled sedat.ppc.at certificate is
    // installed once. ACME, when enabled, renews that leaf.
    let cert_path = cfg
        .tls
        .cert_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let key_path = cfg
        .tls
        .key_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut installed_bundled_cert = false;
    let tls_state = match (cert_path, key_path) {
        (Some(cert), Some(key)) => {
            let sc = tls::load_server_config(Path::new(cert), Path::new(key))
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            TlsState::new(sc)
        }
        (Some(cert), None) => {
            anyhow::bail!(
                "tls.cert_path is set to {cert} but tls.key_path is empty. Set both PEM paths, or omit both so SeDat installs the bundled self-signed certificate for {}. SeDat did not start.",
                tls::BUNDLED_TLS_HOST
            );
        }
        (None, Some(key)) => {
            anyhow::bail!(
                "tls.key_path is set to {key} but tls.cert_path is empty. Set both PEM paths, or omit both so SeDat installs the bundled self-signed certificate for {}. SeDat did not start.",
                tls::BUNDLED_TLS_HOST
            );
        }
        (None, None) => {
            let paths = AcmePaths::new(&cfg.server.state_dir);
            let pair = match acme::load_existing_cert(&paths)? {
                Some(pair) => pair,
                None => {
                    acme::persist_cert(
                        &paths,
                        tls::bundled_certificate_pem(),
                        tls::bundled_private_key_pem(),
                    )?;
                    installed_bundled_cert = true;
                    info!(
                        host = tls::BUNDLED_TLS_HOST,
                        cert = %paths.cert_path.display(),
                        key = %paths.key_path.display(),
                        "installed bundled self-signed certificate"
                    );
                    acme::load_existing_cert(&paths)?.ok_or_else(|| {
                        anyhow::anyhow!(
                            "bundled certificate for {} was written to {} but could not be read back. SeDat did not start.",
                            tls::BUNDLED_TLS_HOST,
                            paths.cert_path.display()
                        )
                    })?
                }
            };
            let sc = tls::server_config_from_pem(&pair.0, &pair.1).map_err(|e| {
                anyhow::anyhow!(
                    "TLS material in {} is not a usable certificate pair: {e}. SeDat did not start.",
                    cfg.server.state_dir
                )
            })?;
            TlsState::new(sc)
        }
    };

    let tls_addr = resolve_listen_addr(&cfg.server.listen_tls, "server.listen_tls")?;
    let std_tls_listener = bind_std_tcp(tls_addr, "TLS listener")?;
    info!(%tls_addr, "bound HTTPS");

    // Pre-bind HTTP→HTTPS redirect listener before privilege drop (supports port 80).
    let std_redirect_listener = match resolve_listen_addr(
        &cfg.server.http_redirect_listen,
        "server.http_redirect_listen",
    ) {
        Ok(addr) => match bind_std_tcp(addr, "HTTP redirect listener") {
            Ok(l) => {
                info!(%addr, "bound HTTP redirect");
                Some((l, addr))
            }
            Err(e) => {
                warn!(%addr, error = %e, "HTTP redirect listener was not started");
                None
            }
        },
        Err(e) => {
            warn!(
                listen = %cfg.server.http_redirect_listen,
                error = %e,
                "HTTP redirect listen address is invalid"
            );
            None
        }
    };

    // Pre-bind loopback metrics listener before privilege drop / seccomp.
    let std_metrics_listener = if let Some(ref listen) = cfg.server.metrics_listen {
        if listen.trim().is_empty() {
            None
        } else {
            match resolve_listen_addr(listen, "server.metrics_listen") {
                Ok(addr) => match bind_std_tcp(addr, "metrics sidecar") {
                    Ok(l) => {
                        info!(%addr, "bound metrics sidecar (loopback)");
                        Some(l)
                    }
                    Err(e) => {
                        warn!(%addr, error = %e, "metrics sidecar was not started");
                        None
                    }
                },
                Err(e) => {
                    warn!(%listen, error = %e, "invalid metrics_listen; sidecar not started");
                    None
                }
            }
        }
    } else {
        None
    };

    // Pre-bind HTTP/3 UDP socket before privilege drop (supports UDP/443).
    #[cfg(feature = "http3")]
    let std_h3_socket = if sedat::http3::h3_enabled(&cfg) {
        let sock = std::net::UdpSocket::bind(tls_addr).map_err(|e| {
            anyhow::anyhow!("cannot bind HTTP/3 UDP socket {tls_addr}: {e}. SeDat did not start.")
        })?;
        sock.set_nonblocking(true)?;
        info!(%tls_addr, "bound HTTP/3 UDP");
        Some(sock)
    } else {
        None
    };
    #[cfg(not(feature = "http3"))]
    if cfg.experimental.h3 {
        warn!("experimental.h3=true but binary built without feature `http3`");
    }

    // Pre-bind admin Unix socket and apply fail-closed ACL before dropping privileges.
    #[cfg(unix)]
    let std_admin_listener = {
        let admin_sock = PathBuf::from(&cfg.server.admin_socket);
        if let Some(parent) = admin_sock.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
            if let Some(ref user) = cfg.server.user {
                if let Err(e) = chown_path_to_user(parent, user, cfg.server.group.as_deref()) {
                    warn!(error = %e, path = %parent.display(), "chown admin socket parent failed");
                }
            }
        }
        let listener = admin::bind_admin_socket(
            &admin_sock,
            cfg.server.admin_group.as_deref(),
            cfg.server.user.as_deref(),
            cfg.server.group.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!("{e}. SeDat did not start."))?;
        info!(path = %admin_sock.display(), "bound admin socket");
        listener
    };

    // systemd StateDirectory= with User=root resets this directory to root:root
    // on every start. Hand only the directory inode (plus any bundled cert/key
    // just created above) to the drop user. Never walk arbitrary children.
    #[cfg(unix)]
    if let Some(ref user) = cfg.server.user {
        let state_dir = Path::new(&cfg.server.state_dir);
        chown_path_to_user(state_dir, user, cfg.server.group.as_deref()).map_err(|e| {
            anyhow::anyhow!(
                "chown state_dir {} to {user} failed: {e}",
                state_dir.display()
            )
        })?;
        if installed_bundled_cert {
            let paths = AcmePaths::new(state_dir);
            let _ = chown_path_to_user(&paths.cert_path, user, cfg.server.group.as_deref());
            let _ = chown_path_to_user(&paths.key_path, user, cfg.server.group.as_deref());
        }
        let active_cfg_path = state_dir.join(config::ACTIVE_CONFIG_NAME);
        if active_cfg_path.exists() {
            let _ = chown_path_to_user(&active_cfg_path, user, cfg.server.group.as_deref());
        }
    }
    #[cfg(not(unix))]
    let _ = installed_bundled_cert;

    // Phase 2 (still single-threaded!): drop privileges, then apply Landlock & seccomp
    // so every Tokio worker thread spawned in Phase 3 inherits the full sandbox.
    match hardening::drop_privileges(&cfg.server)? {
        hardening::DropResult::Dropped { user } => info!(user, "running unprivileged"),
        hardening::DropResult::Skipped => {}
        hardening::DropResult::Unsupported => {
            warn!("privilege drop unsupported on this platform");
        }
    }

    let (owned_ro, owned_rw) = collect_sandbox_paths(&cfg, &user_config);
    let ro_refs: Vec<&Path> = owned_ro.iter().map(PathBuf::as_path).collect();
    let rw_refs: Vec<&Path> = owned_rw.iter().map(PathBuf::as_path).collect();
    let sandbox_result = hardening::apply_sandbox(
        &cfg.hardening,
        Path::new(&cfg.server.state_dir),
        &ro_refs,
        &rw_refs,
    )?;
    match &sandbox_result {
        hardening::SandboxResult::Applied { landlock, seccomp } => {
            info!(%landlock, %seccomp, "sandbox ready")
        }
        hardening::SandboxResult::Disabled => {}
        hardening::SandboxResult::Skipped { reason } => {
            info!(%reason, "sandbox skipped")
        }
    }

    // Phase 3: start multi-threaded Tokio runtime under the dropped UID and active sandbox.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow::anyhow!("cannot build Tokio runtime: {e}. SeDat did not start."))?;

    rt.block_on(async move {
        let http_listener = TcpListener::from_std(std_http_listener)?;
        let tls_listener = TcpListener::from_std(std_tls_listener)?;

        let acme_mgr = if cfg.acme.enabled {
            let paths = AcmePaths::new(&cfg.server.state_dir);
            let mgr = Arc::new(AcmeManager::new(
                cfg.acme.clone(),
                paths,
                Some(tls_state.clone()),
            ));
            tokio::spawn(mgr.clone().renewal_loop());
            Some(mgr)
        } else {
            info!("ACME is disabled; the current TLS certificate will not be renewed");
            None
        };

        let audit = match AuditSink::from_logging(
            &cfg.logging.audit_jsonl,
            cfg.logging.audit_jsonl_max_bytes,
            cfg.logging.audit_jsonl_max_age_secs,
        ) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "audit jsonl open failed; audit disabled");
                AuditSink::disabled()
            }
        };
        if audit.enabled() {
            info!(path = ?audit.path(), "audit jsonl enabled");
            audit.emit_startup(VERSION);
        }

        let state = ProxyState::with_audit(cfg.clone(), audit.clone());
        let acme_status = acme_mgr.as_ref().map(|m| m.status.clone());

        // S-04: background upstream health probes (no-op when all intervals are 0).
        {
            let health_cfg = state.config.clone();
            let health = state.upstream_health.clone();
            tokio::spawn(async move {
                sedat::proxy::run_health_loop(health_cfg, health).await;
            });
        }

        // Admin socket + optional loopback metrics sidecar + SIGHUP reload (P14.1/P14.6).
        {
            let acme_started = acme_mgr.is_some();
            let admin_state = AdminState {
                user_config,
                state_dir: PathBuf::from(&cfg.server.state_dir),
                config: state.config.clone(),
                tokens: admin::LiveAdminTokens::from_config(&cfg),
                limiter: state.limiter.clone(),
                tls: Some(tls_state.clone()),
                acme: acme_mgr,
                acme_status,
                audit,
                started_at: admin::now_start(),
                boot: admin::RestartOnlySnapshot::from_boot(&cfg, acme_started),
                upstream_health: state.upstream_health.clone(),
                sandbox: Some(sandbox_result),
            };
            let admin_for_metrics = admin_state.clone();
            let admin_for_sighup = admin_state.clone();

            #[cfg(unix)]
            tokio::spawn(async move {
                if let Err(e) = admin::serve_admin_listener(std_admin_listener, admin_state).await {
                    warn!(error = %e, "admin socket terminated");
                }
            });
            #[cfg(not(unix))]
            {
                let sock = PathBuf::from(&cfg.server.admin_socket);
                tokio::spawn(async move {
                    if let Err(e) = admin::serve_admin(&sock, admin_state).await {
                        warn!(error = %e, "admin socket terminated");
                    }
                });
            }

            #[cfg(unix)]
            tokio::spawn(async move {
                admin::serve_sighup_reload(admin_for_sighup).await;
            });
            #[cfg(not(unix))]
            let _ = admin_for_sighup;

            if let Some(std_metrics) = std_metrics_listener {
                let metrics_listener = TcpListener::from_std(std_metrics)?;
                tokio::spawn(async move {
                    if let Err(e) =
                        admin::serve_metrics_listener(metrics_listener, admin_for_metrics).await
                    {
                        warn!(error = %e, "metrics sidecar terminated");
                    }
                });
            }
        }

        // Redirect listener follows the always-on TLS port, restricted to configured hosts.
        if let Some((std_redir, addr)) = std_redirect_listener {
            let listener = TcpListener::from_std(std_redir)?;
            let https_port = tls_addr.port();
            let redir_state = state.clone();
            info!(%addr, https_port, "HTTP redirect listener ready");
            tokio::spawn(async move {
                if let Err(e) =
                    tls::serve_redirect_with_state(listener, https_port, redir_state).await
                {
                    warn!(error = %e, %addr, "HTTP redirect listener stopped");
                }
            });
        }

        // HTTP/3 experimental
        #[cfg(feature = "http3")]
        if let Some(h3_sock) = std_h3_socket {
            let st = state.clone();
            let ts = tls_state.clone();
            let lim = state.limiter.clone();
            tokio::spawn(async move {
                if let Err(e) = sedat::http3::serve_http3_socket(h3_sock, st, ts, lim).await {
                    warn!(error = %e, "HTTP/3 listener stopped");
                }
            });
        }

        let http_state = state.clone();
        let mut http_task =
            tokio::spawn(async move { proxy::serve_http(http_listener, http_state).await });

        let https_state = state.clone();
        let mut https_task =
            tokio::spawn(
                async move { tls::serve_https(tls_listener, https_state, tls_state).await },
            );

        // Notify systemd only after all listeners are active and tasks are spawned.
        hardening::sd_notify_ready();
        if let Some(interval) = hardening::watchdog_interval() {
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(interval);
                loop {
                    tick.tick().await;
                    hardening::sd_notify_watchdog();
                }
            });
            info!(?interval, "systemd watchdog pings enabled");
        }

        info!(version = VERSION, "SeDat running");

        tokio::select! {
            res = &mut http_task => {
                res??;
            }
            res = &mut https_task => {
                res??;
            }
            () = shutdown_signal() => {
                info!("shutdown signal received; stopping SeDat cleanly");
            }
        }
        Ok(())
    })
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// `chown` of one inode so the dropped user can create files there.
///
/// Children are left unchanged.
#[cfg(unix)]
fn chown_path_to_user(
    path: &std::path::Path,
    user: &str,
    group: Option<&str>,
) -> std::io::Result<()> {
    use nix::unistd::{chown, Gid, Group, Uid, User};
    let u = User::from_name(user)
        .map_err(std::io::Error::other)?
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("user `{user}` not found"),
            )
        })?;
    let gid = if let Some(gname) = group {
        Group::from_name(gname)
            .map_err(std::io::Error::other)?
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("group `{gname}` not found"),
                )
            })?
            .gid
    } else {
        u.gid
    };
    chown(
        path,
        Some(Uid::from_raw(u.uid.as_raw())),
        Some(Gid::from_raw(gid.as_raw())),
    )
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::chown_path_to_user;
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn chown_unknown_user_fails() {
        let err = chown_path_to_user(std::path::Path::new("."), "sedat-no-such-user", None)
            .expect_err("unknown user");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn chown_directory_leaves_child_owner() {
        if nix::unistd::geteuid().as_raw() != 0 {
            return;
        }
        let Ok(Some(nobody)) = nix::unistd::User::from_name("nobody") else {
            return;
        };
        let root = std::env::temp_dir().join(format!("sedat-chown-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let child = root.join("secret");
        fs::write(&child, b"x").unwrap();
        let before = fs::metadata(&child).unwrap().uid();
        chown_path_to_user(&root, "nobody", None).unwrap();
        let dir_uid = fs::metadata(&root).unwrap().uid();
        let after = fs::metadata(&child).unwrap().uid();
        let _ = fs::remove_dir_all(&root);
        assert_eq!(dir_uid, nobody.uid.as_raw());
        assert_eq!(after, before);
    }
}
