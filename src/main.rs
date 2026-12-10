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

use std::net::SocketAddr;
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    if cli.resetconfig {
        let active = config::reset_config(&cli.config, None)?;
        println!(
            "reset config written to {} (active: {})",
            active.user_path.display(),
            active.active_path.display()
        );
        if cli.validate || cli.listen.is_none() {
            // continue to validate path below if requested; otherwise exit success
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

    let mut active = config::load_and_activate(&cli.config, None)?;
    if let Some(listen) = &cli.listen {
        active.config.server.listen = listen.clone();
    }

    logging::init(&active.config.logging.level);
    sedat::tls::configure_crypto_provider(active.config.tls.require_pq_kex)?;

    if cli.validate {
        println!(
            "config OK (schema_version={})",
            active.config.schema_version
        );
        return Ok(());
    }

    run(active.config, cli.config).await
}

async fn run(cfg: SedatConfig, user_config: PathBuf) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.server.state_dir).map_err(|e| {
        anyhow::anyhow!(
            "cannot create state directory {}: {e}. SeDat did not start.",
            cfg.server.state_dir
        )
    })?;

    let http_addr: SocketAddr = cfg.server.listen.parse().map_err(|e| {
        anyhow::anyhow!(
            "invalid server.listen {:?}: {e}. SeDat did not start.",
            cfg.server.listen
        )
    })?;
    let http_listener = TcpListener::bind(http_addr).await.map_err(|e| {
        anyhow::anyhow!("cannot bind HTTP listener {http_addr}: {e}. SeDat did not start.")
    })?;
    info!(%http_addr, "bound HTTP");

    let mut tls_state: Option<TlsState> = None;
    let mut tls_listener = None;
    let mut acme_mgr: Option<Arc<AcmeManager>> = None;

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
    match (cert_path, key_path) {
        (Some(cert), Some(key)) => {
            let sc = tls::load_server_config(std::path::Path::new(cert), std::path::Path::new(key))
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            tls_state = Some(TlsState::new(sc));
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
            tls_state = Some(TlsState::new(sc));
        }
    }
    if cfg.acme.enabled {
        let paths = AcmePaths::new(&cfg.server.state_dir);
        let ts = tls_state.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "ACME is enabled but the TLS listener has no certificate. SeDat did not start."
            )
        })?;
        let mgr = Arc::new(AcmeManager::new(cfg.acme.clone(), paths, Some(ts)));
        acme_mgr = Some(mgr.clone());
        tokio::spawn(mgr.renewal_loop());
    } else {
        info!("ACME is disabled; the current TLS certificate will not be renewed");
    }

    let tls_addr: SocketAddr = cfg.server.listen_tls.parse().map_err(|e| {
        anyhow::anyhow!(
            "invalid server.listen_tls {:?}: {e}. SeDat did not start.",
            cfg.server.listen_tls
        )
    })?;
    let tls_bound = TcpListener::bind(tls_addr).await.map_err(|e| {
        anyhow::anyhow!("cannot bind TLS listener {tls_addr}: {e}. SeDat did not start.")
    })?;
    tls_listener = Some(tls_bound);
    info!(%tls_addr, "bound HTTPS");

    // Admin socket parent must exist and be writable after drop + Landlock.
    let admin_sock = PathBuf::from(&cfg.server.admin_socket);
    let admin_parent = admin_sock
        .parent()
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty());
    if let Some(ref parent) = admin_parent {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        if let Some(ref user) = cfg.server.user {
            if let Err(e) = chown_path_to_user(parent, user, cfg.server.group.as_deref()) {
                warn!(error = %e, path = %parent.display(), "chown admin socket parent failed");
            }
        }
    }

    // systemd StateDirectory= with User=root resets this directory to root:root
    // on every start. Hand only the directory inode to the drop user. Do not
    // walk children: a root-owned secret in this tree must stay root-owned.
    #[cfg(unix)]
    if let Some(ref user) = cfg.server.user {
        let state_dir = std::path::Path::new(&cfg.server.state_dir);
        chown_path_to_user(state_dir, user, cfg.server.group.as_deref()).map_err(|e| {
            anyhow::anyhow!(
                "chown state_dir {} to {user} failed: {e}",
                state_dir.display()
            )
        })?;
    }

    // Privilege drop after bind, then optional Landlock/seccomp sandbox.
    match hardening::drop_privileges(&cfg.server)? {
        hardening::DropResult::Dropped { user } => info!(user, "running unprivileged"),
        hardening::DropResult::Skipped => {}
        hardening::DropResult::Unsupported => {
            warn!("privilege drop unsupported on this platform");
        }
    }
    {
        // Ban-share secret/file may live outside state_dir (shared across instances).
        let ban_share_secret = {
            let f = cfg.limits.ban_share_secret_file.trim();
            if f.is_empty() {
                None
            } else {
                Some(PathBuf::from(f))
            }
        };
        let owned_ro: Vec<PathBuf> = [
            cfg.tls.cert_path.as_ref().map(PathBuf::from),
            cfg.tls.key_path.as_ref().map(PathBuf::from),
            ban_share_secret,
        ]
        .into_iter()
        .flatten()
        .collect();
        let ro_refs: Vec<&std::path::Path> = owned_ro.iter().map(|p| p.as_path()).collect();
        let ban_share_parent = {
            let p = cfg.limits.ban_share_path.trim();
            if p.is_empty() {
                None
            } else {
                Path::new(p)
                    .parent()
                    .map(PathBuf::from)
                    .filter(|x| !x.as_os_str().is_empty())
            }
        };
        let rw_owned: Vec<PathBuf> = admin_parent
            .iter()
            .cloned()
            .chain(ban_share_parent)
            .collect();
        let rw_refs: Vec<&std::path::Path> = rw_owned.iter().map(|p| p.as_path()).collect();
        match hardening::apply_sandbox(
            &cfg.hardening,
            std::path::Path::new(&cfg.server.state_dir),
            &ro_refs,
            &rw_refs,
        )? {
            hardening::SandboxResult::Applied { landlock, seccomp } => {
                info!(%landlock, %seccomp, "sandbox ready")
            }
            hardening::SandboxResult::Disabled => {}
            hardening::SandboxResult::Skipped { reason } => {
                info!(%reason, "sandbox skipped")
            }
        }
    }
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

    // Admin socket + optional loopback metrics sidecar + SIGHUP reload (P14.1/P14.6)
    {
        let acme_started = acme_mgr.is_some();
        let admin_state = AdminState {
            user_config,
            state_dir: PathBuf::from(&cfg.server.state_dir),
            config: state.config.clone(),
            tokens: admin::LiveAdminTokens::from_config(&cfg),
            limiter: state.limiter.clone(),
            tls: tls_state.clone(),
            acme: acme_mgr,
            acme_status,
            audit,
            started_at: admin::now_start(),
            boot: admin::RestartOnlySnapshot::from_boot(&cfg, acme_started),
            upstream_health: state.upstream_health.clone(),
        };
        let sock = PathBuf::from(&cfg.server.admin_socket);
        let admin_for_metrics = admin_state.clone();
        let admin_for_sighup = admin_state.clone();
        tokio::spawn(async move {
            if let Err(e) = admin::serve_admin(&sock, admin_state).await {
                warn!(error = %e, "admin socket terminated");
            }
        });
        #[cfg(unix)]
        tokio::spawn(async move {
            admin::serve_sighup_reload(admin_for_sighup).await;
        });
        #[cfg(not(unix))]
        let _ = admin_for_sighup;
        if let Some(ref listen) = cfg.server.metrics_listen {
            if !listen.is_empty() {
                if let Ok(addr) = listen.parse::<SocketAddr>() {
                    tokio::spawn(async move {
                        if let Err(e) = admin::serve_metrics_sidecar(addr, admin_for_metrics).await
                        {
                            warn!(error = %e, "metrics sidecar terminated");
                        }
                    });
                } else {
                    warn!(%listen, "invalid metrics_listen; sidecar not started");
                }
            }
        }
    }

    // Redirect listener follows the always-on TLS port.
    match cfg.server.http_redirect_listen.parse::<SocketAddr>() {
        Ok(addr) => match TcpListener::bind(addr).await {
            Ok(listener) => {
                let https_port = cfg
                    .server
                    .listen_tls
                    .rsplit(':')
                    .next()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(443);
                info!(%addr, https_port, "HTTP redirect listener ready");
                tokio::spawn(async move {
                    if let Err(e) = tls::serve_redirect(listener, https_port).await {
                        warn!(error = %e, %addr, "HTTP redirect listener stopped");
                    }
                });
            }
            Err(e) => warn!(
                %addr,
                error = %e,
                "HTTP redirect listener was not started"
            ),
        },
        Err(e) => warn!(
            listen = %cfg.server.http_redirect_listen,
            error = %e,
            "HTTP redirect listen address is invalid"
        ),
    }

    // HTTP/3 experimental
    #[cfg(feature = "http3")]
    if sedat::http3::h3_enabled(&cfg) {
        if let Some(ref ts) = tls_state {
            let addr: SocketAddr = cfg.server.listen_tls.parse()?;
            let st = state.clone();
            let ts = ts.clone();
            let lim = state.limiter.clone();
            tokio::spawn(async move {
                if let Err(e) = sedat::http3::serve_http3(addr, st, ts, lim).await {
                    warn!(error = %e, "HTTP/3 listener stopped");
                }
            });
        }
    }
    #[cfg(not(feature = "http3"))]
    if cfg.experimental.h3 {
        warn!("experimental.h3=true but binary built without feature `http3`");
    }

    let http_state = state.clone();
    let http_task = tokio::spawn(async move { proxy::serve_http(http_listener, http_state).await });

    if let (Some(listener), Some(ts)) = (tls_listener, tls_state) {
        let https_state = state.clone();
        tokio::spawn(async move { tls::serve_https(listener, https_state, ts).await });
    }

    info!(version = VERSION, "SeDat running");
    http_task.await??;
    Ok(())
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
