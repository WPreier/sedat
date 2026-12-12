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
//! TOML configuration lifecycle: parse, validate, activate, reload (fail-closed).

mod diff;
mod migrate;
mod schema;
mod validate;

pub use diff::{
    format_audit_summary, format_restart_required_note, restart_required_gauges,
    restart_required_keys, security_diff, RestartOnlySnapshot, SecurityChange, RESTART_ONLY_KEYS,
};
pub use migrate::{migrate_toml, migration_path, peek_schema_version, upgrade_notes};
pub use schema::*;
pub use validate::{
    canonical_ip, client_net_allowed, ip_in_allowlist, ip_in_cidr, is_allowlist_entry,
    is_cidr_entry, parse_cidr, validate_config, ValidationError,
};

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;

/// Name of the hidden active config file.
pub const ACTIVE_CONFIG_NAME: &str = ".sedat.active.toml";

/// Current supported schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

static ACTIVE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors while loading or activating configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// TOML syntax error with approximate line.
    #[error("TOML parse error at line {line}: {message}")]
    Parse {
        /// 1-based line number when available.
        line: usize,
        /// Parser message.
        message: String,
    },
    /// Semantic validation failure.
    #[error("validation error at line {line}: {message}")]
    Validation {
        /// 1-based line hint (best-effort).
        line: usize,
        /// Human-readable reason.
        message: String,
    },
    /// Unsupported schema version.
    #[error("unsupported schema_version {found}; supported: {CURRENT_SCHEMA_VERSION}")]
    SchemaVersion {
        /// Version found in file.
        found: u32,
    },
}

impl From<ValidationError> for ConfigError {
    fn from(value: ValidationError) -> Self {
        ConfigError::Validation {
            line: value.line,
            message: value.message,
        }
    }
}

/// Result of a successful load+activate cycle.
#[derive(Debug, Clone)]
pub struct ActiveConfig {
    /// Validated configuration.
    pub config: SedatConfig,
    /// Path to the hidden active copy.
    pub active_path: PathBuf,
    /// Path to the user-editable config.
    pub user_path: PathBuf,
}

/// Parse TOML text into [`SedatConfig`] without activating.
pub fn parse_toml(text: &str) -> Result<SedatConfig, ConfigError> {
    let raw: SedatConfig = toml::from_str(text).map_err(|e| {
        let line = e.span().map(|s| offset_to_line(text, s.start)).unwrap_or(1);
        ConfigError::Parse {
            line,
            message: e.message().to_string(),
        }
    })?;
    if raw.schema_version != CURRENT_SCHEMA_VERSION {
        return Err(ConfigError::SchemaVersion {
            found: raw.schema_version,
        });
    }
    validate_config(&raw, text)?;
    Ok(raw)
}

/// Load user config, validate, and write the active copy (mode 0600 on Unix).
pub fn load_and_activate(
    user_path: &Path,
    state_dir: Option<&Path>,
) -> Result<ActiveConfig, ConfigError> {
    let text = read_config_file(user_path)?;
    let config = parse_toml(&text)?;
    let active_dir = state_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| config.server.state_dir.clone().into());
    fs::create_dir_all(&active_dir).map_err(|e| {
        ConfigError::Io(io::Error::new(
            e.kind(),
            format!(
                "cannot create state directory {}: {e}",
                active_dir.display()
            ),
        ))
    })?;
    let active_path = active_dir.join(ACTIVE_CONFIG_NAME);
    write_active(&active_path, &text)?;
    Ok(ActiveConfig {
        config,
        active_path,
        user_path: user_path.to_path_buf(),
    })
}

/// Load the currently active config from disk (if present).
pub fn load_active(state_dir: &Path) -> Result<SedatConfig, ConfigError> {
    let path = state_dir.join(ACTIVE_CONFIG_NAME);
    let text = read_config_file(&path)?;
    parse_toml(&text)
}

/// Attempt reload from user path. On failure, previous active config is left untouched.
pub fn try_reload(user_path: &Path, state_dir: &Path) -> Result<ActiveConfig, ConfigError> {
    // Validate first by parsing into memory; only then overwrite active.
    let text = read_config_file(user_path)?;
    let config = parse_toml(&text)?;
    if crate::tls::configured_pq_kex().is_some_and(|actual| actual != config.tls.require_pq_kex) {
        return Err(ConfigError::Validation {
            line: 1,
            message: "tls.require_pq_kex change requires a controlled process restart".into(),
        });
    }
    let active_path = state_dir.join(ACTIVE_CONFIG_NAME);
    write_active(&active_path, &text)?;
    Ok(ActiveConfig {
        config,
        active_path,
        user_path: user_path.to_path_buf(),
    })
}

/// Write embedded default config to `user_path` and activate it.
pub fn reset_config(
    user_path: &Path,
    state_dir: Option<&Path>,
) -> Result<ActiveConfig, ConfigError> {
    if let Some(parent) = user_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                ConfigError::Io(io::Error::new(
                    e.kind(),
                    format!("cannot create config directory {}: {e}", parent.display()),
                ))
            })?;
        }
    }
    fs::write(user_path, crate::DEFAULT_CONFIG_TOML).map_err(|e| {
        ConfigError::Io(io::Error::new(
            e.kind(),
            format!(
                "cannot write default configuration {}: {e}",
                user_path.display()
            ),
        ))
    })?;
    load_and_activate(user_path, state_dir)
}

fn read_config_file(path: &Path) -> Result<String, ConfigError> {
    fs::read_to_string(path).map_err(|error| {
        let message = if error.kind() == io::ErrorKind::NotFound {
            format!(
                "configuration file does not exist: {}. SeDat did not start.",
                path.display()
            )
        } else {
            format!("cannot read configuration file {}: {error}", path.display())
        };
        ConfigError::Io(io::Error::new(error.kind(), message))
    })
}

/// Atomically write the active config with mode 0600 from creation time (no TOCTOU window).
fn write_active(path: &Path, text: &str) -> Result<(), ConfigError> {
    let seq = ACTIVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut tmp_name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| ACTIVE_CONFIG_NAME.into());
    tmp_name.push(format!(".{pid}.{seq}.tmp"));
    let tmp = path.with_file_name(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(error) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(ConfigError::Io(io::Error::new(
            error.kind(),
            format!(
                "cannot write active configuration {}: {error}",
                path.display()
            ),
        )));
    }
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ConfigError::Io(io::Error::new(
            error.kind(),
            format!(
                "cannot install active configuration {}: {error}",
                path.display()
            ),
        )));
    }
    Ok(())
}

fn offset_to_line(text: &str, offset: usize) -> usize {
    text[..offset.min(text.len())]
        .bytes()
        .filter(|b| *b == b'\n')
        .count()
        + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parse_default_config() {
        let cfg = parse_toml(crate::DEFAULT_CONFIG_TOML).expect("default must parse");
        assert_eq!(cfg.schema_version, 1);
        assert!(cfg.embedded_docs.enabled);
    }

    #[test]
    fn syntax_error_reports_line() {
        let bad = "schema_version = 1\n[server\nlisten = \"x\"\n";
        let err = parse_toml(bad).unwrap_err();
        match err {
            ConfigError::Parse { line, .. } => assert!(line >= 2),
            other => panic!("unexpected {other}"),
        }
    }

    #[test]
    fn reload_keeps_old_on_failure() {
        let dir = tempdir().unwrap();
        let user = dir.path().join("sedat.toml");
        let state = dir.path().join("state");
        fs::create_dir_all(&state).unwrap();
        fs::write(&user, crate::DEFAULT_CONFIG_TOML).unwrap();
        let active = load_and_activate(&user, Some(&state)).unwrap();
        assert!(active.active_path.exists());

        fs::write(&user, "schema_version = 1\nthis is = broken [[[\n").unwrap();
        let err = try_reload(&user, &state).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
        let still = load_active(&state).unwrap();
        assert_eq!(still.schema_version, 1);
    }

    #[test]
    fn resetconfig_writes_default() {
        let dir = tempdir().unwrap();
        let user = dir.path().join("sedat.toml");
        let state = dir.path().join("state");
        let active = reset_config(&user, Some(&state)).unwrap();
        assert!(user.exists());
        assert!(active.active_path.exists());
    }
}
