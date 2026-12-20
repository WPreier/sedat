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
//! Serde schema for SeDat TOML configuration.

use serde::{Deserialize, Serialize};

/// Root configuration document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SedatConfig {
    /// Schema version (must match [`super::CURRENT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Server / process settings.
    #[serde(default)]
    pub server: ServerConfig,
    /// Static TLS files (when ACME disabled).
    #[serde(default)]
    pub tls: TlsConfig,
    /// ACME DNS-01 settings.
    #[serde(default)]
    pub acme: AcmeConfig,
    /// Virtual host routes.
    #[serde(default)]
    pub routes: RoutesConfig,
    /// PROXY protocol policy.
    #[serde(default)]
    pub proxy_protocol: ProxyProtocolConfig,
    /// Edge limits.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Embedded documentation routes.
    #[serde(default)]
    pub embedded_docs: EmbeddedDocsConfig,
    /// Experimental flags.
    #[serde(default)]
    pub experimental: ExperimentalConfig,
    /// Logging.
    #[serde(default)]
    pub logging: LoggingConfig,
    /// Linux sandbox (Landlock / seccomp) after privilege drop.
    #[serde(default)]
    pub hardening: HardeningConfig,
    /// Browser security response headers (CSP, HSTS, …) injected by SeDat.
    #[serde(default)]
    pub security_headers: SecurityHeadersConfig,
    /// SNI passthrough entries (raw TCP after ClientHello; TLS is not terminated).
    ///
    /// Empty by default: the HTTPS accept path does not peek at the ClientHello.
    #[serde(default)]
    pub passthrough: Vec<PassthroughRoute>,
}

/// One `[[passthrough]]` entry: exact SNI name forwarded byte-for-byte to `upstream`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassthroughRoute {
    /// Exact TLS SNI (lowercase, no wildcard).
    pub sni: String,
    /// `host:port` of the upstream that terminates TLS itself.
    pub upstream: String,
    /// Outbound PROXY header written before the ClientHello: `off` or `v2`.
    #[serde(default = "default_passthrough_proxy")]
    pub proxy_protocol_outbound: String,
    /// Cap on simultaneous spliced connections for this name.
    #[serde(default = "default_passthrough_max_conn")]
    pub max_connections: u32,
    /// TCP connect timeout to the upstream, seconds.
    #[serde(default = "default_passthrough_connect")]
    pub connect_timeout_secs: u64,
    /// Idle timeout on the spliced connection, seconds.
    #[serde(default = "default_passthrough_idle")]
    pub idle_timeout_secs: u64,
    /// Hard cap on splice duration, seconds.
    #[serde(default = "default_passthrough_duration")]
    pub max_duration_secs: u64,
    /// Client IP/CIDR allowlist. Empty allows any client that is not denied.
    #[serde(default)]
    pub client_allowlist: Vec<String>,
    /// Client IP/CIDR denylist, applied before the allowlist.
    #[serde(default)]
    pub client_denylist: Vec<String>,
    /// Extra token bucket for new passthrough connections from one IP.
    /// `0` uses only the global `[limits]` bucket.
    #[serde(default)]
    pub rate_limit_per_ip: u32,
    /// Upstream pin. Empty means loopback addresses only.
    #[serde(default)]
    pub upstream_allowlist: Vec<String>,
}

fn default_passthrough_proxy() -> String {
    "off".into()
}
fn default_passthrough_max_conn() -> u32 {
    256
}
fn default_passthrough_connect() -> u64 {
    5
}
fn default_passthrough_idle() -> u64 {
    300
}
fn default_passthrough_duration() -> u64 {
    3600
}

/// `[server]` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Plain HTTP listen address.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// HTTPS listen address.
    #[serde(default = "default_listen_tls")]
    pub listen_tls: String,
    /// Optional HTTP→HTTPS redirect listener.
    #[serde(default = "default_redirect")]
    pub http_redirect_listen: String,
    /// Unprivileged user after bind (Linux).
    #[serde(default)]
    pub user: Option<String>,
    /// Unprivileged group after bind (Linux).
    #[serde(default)]
    pub group: Option<String>,
    /// State directory (active config, ACME account, certs).
    #[serde(default = "default_state_dir")]
    pub state_dir: String,
    /// Admin Unix socket path.
    #[serde(default = "default_admin_socket")]
    pub admin_socket: String,
    /// Optional Unix group for admin socket ACL (`0660` when set; otherwise `0600`).
    #[serde(default)]
    pub admin_group: Option<String>,
    /// Optional admin capability token (empty = **no** token required; FS ACL only).
    ///
    /// When non-empty (or provided via `admin_token_file` / `SEDAT_ADMIN_TOKEN`),
    /// clients must send `AUTH <token>` before other admin commands.
    /// Prefer env/file over committing secrets into TOML.
    #[serde(default)]
    pub admin_token: String,
    /// Optional path to a file containing the admin token (trimmed). Overrides
    /// `admin_token` when the file is non-empty. Env `SEDAT_ADMIN_TOKEN` wins over both.
    #[serde(default)]
    pub admin_token_file: String,
    /// After admin `reload-token` (or config reload that changes the token), keep
    /// accepting the **previous** token for this many seconds (dual-token overlap).
    /// Default **300**. `0` = hard cut (only the new token).
    #[serde(default = "default_admin_token_overlap")]
    pub admin_token_overlap_secs: u64,
    /// Optional loopback-only Prometheus HTTP scrape address (e.g. `127.0.0.1:9090`).
    /// Empty / unset disables the sidecar. Non-loopback addresses fail validation.
    #[serde(default)]
    pub metrics_listen: Option<String>,
}

fn default_admin_token_overlap() -> u64 {
    300
}

fn default_listen() -> String {
    "127.0.0.1:8080".into()
}
fn default_listen_tls() -> String {
    "127.0.0.1:8443".into()
}
fn default_redirect() -> String {
    "127.0.0.1:8081".into()
}
fn default_state_dir() -> String {
    "./state".into()
}
fn default_admin_socket() -> String {
    "./state/admin.sock".into()
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            listen_tls: default_listen_tls(),
            http_redirect_listen: default_redirect(),
            user: None,
            group: None,
            state_dir: default_state_dir(),
            admin_socket: default_admin_socket(),
            admin_group: None,
            admin_token: String::new(),
            admin_token_file: String::new(),
            admin_token_overlap_secs: default_admin_token_overlap(),
            metrics_listen: None,
        }
    }
}

/// `[tls]` table.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Require hybrid PQ key exchange for all process rustls default-provider connections.
    /// Does not by itself establish post-quantum authentication.
    #[serde(default)]
    pub require_pq_kex: bool,
    /// Enable TLS listener.
    #[serde(default)]
    pub enabled: bool,
    /// PEM certificate path (static mode).
    #[serde(default)]
    pub cert_path: Option<String>,
    /// PEM private key path (static mode).
    #[serde(default)]
    pub key_path: Option<String>,
}

/// `[acme]` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeConfig {
    /// Enable ACME.
    #[serde(default)]
    pub enabled: bool,
    /// `staging`, `production`, or directory URL.
    #[serde(default = "default_acme_dir")]
    pub directory: String,
    /// Optional exclusive PEM trust bundle for the ACME HTTPS endpoint(s).
    #[serde(default)]
    pub ca_bundle: Option<String>,
    /// Account contact email.
    #[serde(default)]
    pub email: String,
    /// Domains to request.
    #[serde(default)]
    pub domains: Vec<String>,
    /// DNS provider id: `file` (default), `cloudflare`, or `webhook`.
    #[serde(default = "default_dns_provider")]
    pub dns_provider: String,
    /// File path for file-based DNS challenge material.
    #[serde(default = "default_dns_file")]
    pub dns_file: String,
    /// Cloudflare API token (`SEDAT_CLOUDFLARE_API_TOKEN` wins when set).
    #[serde(default)]
    pub cloudflare_api_token: Option<String>,
    /// Optional Cloudflare zone id (skips zone name lookup when set).
    #[serde(default)]
    pub cloudflare_zone_id: Option<String>,
    /// Webhook URL for `dns_provider = "webhook"` (required for that provider).
    #[serde(default)]
    pub dns_webhook_url: String,
    /// Exclusive PEM trust bundle for the DNS webhook HTTPS endpoint.
    #[serde(default)]
    pub dns_ca_bundle: Option<String>,
    /// Optional bearer for webhook (`SEDAT_DNS_WEBHOOK_BEARER` wins when set).
    #[serde(default)]
    pub dns_webhook_bearer: Option<String>,
    /// Prefer ACME ARI (RFC 9773) when the CA directory exposes `renewalInfo`.
    ///
    /// Default **true** (safe): if ARI is unavailable, fall back to
    /// `renew_days_before` against certificate `notAfter`.
    #[serde(default = "default_acme_ari")]
    pub ari: bool,
    /// Days before cert `notAfter` to renew when ARI is off or unsupported (default 30).
    #[serde(default = "default_renew_days_before")]
    pub renew_days_before: u64,
    /// Seconds to wait after publishing all DNS-01 TXT values before telling the CA
    /// the challenges are ready. Use with `dns_provider = "file"` so you can create
    /// records by hand (0 = no wait; typical manual lab: 120–300).
    #[serde(default)]
    pub dns_propagation_wait_secs: u64,
}

fn default_acme_dir() -> String {
    "staging".into()
}
fn default_dns_provider() -> String {
    "file".into()
}
fn default_dns_file() -> String {
    "./state/acme-dns-challenge.txt".into()
}
fn default_acme_ari() -> bool {
    true
}
fn default_renew_days_before() -> u64 {
    30
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            directory: default_acme_dir(),
            ca_bundle: None,
            email: String::new(),
            domains: Vec::new(),
            dns_provider: default_dns_provider(),
            dns_file: default_dns_file(),
            cloudflare_api_token: None,
            cloudflare_zone_id: None,
            dns_webhook_url: String::new(),
            dns_ca_bundle: None,
            dns_webhook_bearer: None,
            ari: default_acme_ari(),
            renew_days_before: default_renew_days_before(),
            dns_propagation_wait_secs: 0,
        }
    }
}

/// `[routes]` table.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoutesConfig {
    /// Virtual hosts.
    #[serde(default)]
    pub hosts: Vec<HostRoute>,
}

/// One virtual host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRoute {
    /// Host header / SNI name (exact match).
    pub host: String,
    /// Path prefix routes (longest prefix wins).
    #[serde(default)]
    pub paths: Vec<PathRoute>,
}

/// One fixed response header set by SeDat for a path route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FixedResponseHeader {
    /// HTTP header name (token).
    pub name: String,
    /// Header value (printable ASCII, no CR/LF).
    pub value: String,
}

/// Path prefix → upstream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathRoute {
    /// Path prefix beginning with `/`.
    pub prefix: String,
    /// When true (default), the matched prefix is removed before the request
    /// is sent upstream. `false` forwards the original path, including the prefix.
    #[serde(default = "default_strip_prefix")]
    pub strip_prefix: bool,
    /// Outbound PROXY for this path: empty inherits `[proxy_protocol].outbound`;
    /// `off`, `v1`, or `v2` override it. HTTPS upstreams still skip PROXY.
    #[serde(default)]
    pub proxy_protocol_outbound: String,
    /// Upstream base URL (`http://host:port` or `https://host:port`).
    ///
    /// Default / recommended for Seda: plaintext `http://` on a private net.
    /// `https://` enables TLS to the upstream; pair with mTLS paths below when needed.
    /// When `upstreams` is non-empty, that list is the pool (this field stays for
    /// compatibility / single-upstream configs).
    pub upstream: String,
    /// Optional upstream pool (S-03). Empty → use `upstream` alone.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Pool pick policy: `first` | `rr` | `random` (default `first`).
    #[serde(default = "default_upstream_policy")]
    pub upstream_policy: String,
    /// Health probe interval seconds (S-04). `0` = off (all members treated up).
    #[serde(default)]
    pub upstream_health_interval_secs: u64,
    /// Health probe: `tcp` | `head` | `get` (default `tcp`).
    #[serde(default = "default_upstream_health_method")]
    pub upstream_health_method: String,
    /// Path for `get`/`head` health probes (default `/`).
    #[serde(default = "default_upstream_health_path")]
    pub upstream_health_path: String,
    /// Per-probe timeout seconds (default **2**).
    #[serde(default = "default_upstream_health_timeout")]
    pub upstream_health_timeout_secs: u64,
    /// Extra connect/forward attempts after the first (S-05). `0` = no retry.
    #[serde(default)]
    pub retry_max: u32,
    /// Delay between retries in milliseconds.
    #[serde(default)]
    pub retry_backoff_ms: u64,
    /// Methods eligible for retry (empty = GET, HEAD).
    #[serde(default)]
    pub retry_methods: Vec<String>,
    /// Optional IP/CIDR/**hostname** allowlist for the resolved upstream peer
    /// (empty = no pin). Shared across pool members.
    ///
    /// When non-empty, DNS results / connected peer must match (fail-closed).
    /// Hostname literals are re-resolved on the interval below (P12.5).
    #[serde(default)]
    pub upstream_allowlist: Vec<String>,
    /// How often to re-resolve upstream DNS and hostname pins (seconds).
    /// Default **60**. `0` = re-query on every connect (no cache hit).
    #[serde(default = "default_upstream_dns_refresh")]
    pub upstream_dns_refresh_secs: u64,
    /// Optional client certificate PEM for upstream mTLS (empty = off).
    /// Requires `upstream_mtls_key` and an `https://` upstream.
    #[serde(default)]
    pub upstream_mtls_cert: String,
    /// Optional client private key PEM for upstream mTLS.
    #[serde(default)]
    pub upstream_mtls_key: String,
    /// Optional CA PEM to verify the upstream server certificate.
    /// Empty with `https://` → public webpki roots (not for private CAs).
    #[serde(default)]
    pub upstream_mtls_ca: String,
    /// Fixed response headers for this route (applied after global
    /// `[security_headers]`; same name overwrites). Empty = none.
    #[serde(default)]
    pub response_headers: Vec<FixedResponseHeader>,
    /// Optional per-route body cap (bytes). `None` / omitted → `[limits].max_body_bytes`.
    #[serde(default)]
    pub max_body_bytes: Option<usize>,
    /// Optional per-route overall proxy timeout (connect + request + response head).
    /// `None` → `[limits].request_timeout_secs`.
    #[serde(default)]
    pub request_timeout_secs: Option<u64>,
    /// Optional per-route upstream **response** timeout (headers + body pump).
    /// `None` → effective `request_timeout_secs` for this route. Use a larger
    /// value for slow/large downloads without raising the global request budget.
    #[serde(default)]
    pub response_timeout_secs: Option<u64>,
    /// Optional response-body cap (bytes). `None` → same as effective
    /// `max_body_bytes`. `Some(0)` → **unlimited** (SSE / long event streams).
    #[serde(default)]
    pub max_response_body_bytes: Option<usize>,
    /// Optional idle timeout between upstream response reads (secs).
    /// `None` → `[limits].idle_timeout_secs`. Stops hung streams.
    #[serde(default)]
    pub response_idle_timeout_secs: Option<u64>,
    /// Optional client IP/CIDR allowlist for this route (empty = all clients).
    /// When non-empty, peer must match (after denylist). Fail-closed.
    #[serde(default)]
    pub client_allowlist: Vec<String>,
    /// Optional client IP/CIDR denylist for this route (empty = none denied).
    /// Denylist is checked first; then allowlist if set.
    #[serde(default)]
    pub client_denylist: Vec<String>,
    /// Optional per-route token-bucket rate (req/s per IP). `None` → no extra
    /// route bucket (global `[limits].rate_limit_per_ip` still applies).
    #[serde(default)]
    pub rate_limit_per_ip: Option<u32>,
    /// Optional per-route burst. When rate is set and this is `None`, uses
    /// `[limits].rate_limit_burst`.
    #[serde(default)]
    pub rate_limit_burst: Option<u32>,
    /// Observe real forward outcomes and mark pool members up/down (passive).
    /// Default **true**. Combined with active probes when interval > 0.
    #[serde(default = "default_upstream_health_passive")]
    pub upstream_health_passive: bool,
    /// Consecutive transport failures before marking a member down (passive).
    #[serde(default = "default_upstream_health_fail_threshold")]
    pub upstream_health_fail_threshold: u32,
    /// Consecutive successes before marking a member up again (passive).
    #[serde(default = "default_upstream_health_recover_threshold")]
    pub upstream_health_recover_threshold: u32,
}

fn default_upstream_dns_refresh() -> u64 {
    60
}

fn default_strip_prefix() -> bool {
    true
}

fn default_upstream_policy() -> String {
    "first".into()
}

fn default_upstream_health_method() -> String {
    "tcp".into()
}

fn default_upstream_health_path() -> String {
    "/".into()
}

fn default_upstream_health_timeout() -> u64 {
    2
}

fn default_upstream_health_passive() -> bool {
    true
}

fn default_upstream_health_fail_threshold() -> u32 {
    3
}

fn default_upstream_health_recover_threshold() -> u32 {
    1
}

impl Default for PathRoute {
    fn default() -> Self {
        Self {
            prefix: "/".into(),
            strip_prefix: default_strip_prefix(),
            proxy_protocol_outbound: String::new(),
            upstream: "http://127.0.0.1:1".into(),
            upstreams: vec![],
            upstream_policy: default_upstream_policy(),
            upstream_health_interval_secs: 0,
            upstream_health_method: default_upstream_health_method(),
            upstream_health_path: default_upstream_health_path(),
            upstream_health_timeout_secs: default_upstream_health_timeout(),
            retry_max: 0,
            retry_backoff_ms: 0,
            retry_methods: vec![],
            upstream_allowlist: vec![],
            upstream_dns_refresh_secs: default_upstream_dns_refresh(),
            upstream_mtls_cert: String::new(),
            upstream_mtls_key: String::new(),
            upstream_mtls_ca: String::new(),
            response_headers: vec![],
            max_body_bytes: None,
            request_timeout_secs: None,
            response_timeout_secs: None,
            max_response_body_bytes: None,
            response_idle_timeout_secs: None,
            client_allowlist: vec![],
            client_denylist: vec![],
            rate_limit_per_ip: None,
            rate_limit_burst: None,
            upstream_health_passive: default_upstream_health_passive(),
            upstream_health_fail_threshold: default_upstream_health_fail_threshold(),
            upstream_health_recover_threshold: default_upstream_health_recover_threshold(),
        }
    }
}

/// `[proxy_protocol]` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProtocolConfig {
    /// Outbound mode: `off`, `v1`, `v2`.
    #[serde(default = "default_outbound_pp")]
    pub outbound: String,
    /// Accept inbound PROXY from clients.
    #[serde(default)]
    pub inbound_enabled: bool,
    /// CIDR allowlist when inbound enabled.
    #[serde(default)]
    pub inbound_allowlist: Vec<String>,
    /// Where to parse inbound PROXY: `before_tls` (default) or `after_tls` (PP2 over TLS).
    #[serde(default = "default_inbound_placement")]
    pub inbound_placement: String,
}

fn default_outbound_pp() -> String {
    "v2".into()
}

fn default_inbound_placement() -> String {
    "before_tls".into()
}

impl Default for ProxyProtocolConfig {
    fn default() -> Self {
        Self {
            outbound: default_outbound_pp(),
            inbound_enabled: false,
            inbound_allowlist: Vec::new(),
            inbound_placement: default_inbound_placement(),
        }
    }
}

/// `[security_headers]` table — edge-owned browser security headers.
///
/// When `enabled`, SeDat **overwrites** these response headers so upstream
/// cannot weaken the edge policy. Empty string omits that header. HSTS is
/// only attached on TLS responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityHeadersConfig {
    /// Inject configured security headers on client responses (default **true**).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `Content-Security-Policy` value (empty = omit).
    #[serde(default = "default_csp")]
    pub content_security_policy: String,
    /// `Strict-Transport-Security` value; applied only on TLS (empty = omit).
    #[serde(default = "default_hsts")]
    pub strict_transport_security: String,
    /// `Permissions-Policy` value (empty = omit).
    #[serde(default = "default_permissions_policy")]
    pub permissions_policy: String,
    /// `Referrer-Policy` value (empty = omit).
    #[serde(default = "default_referrer_policy")]
    pub referrer_policy: String,
}

fn default_csp() -> String {
    // style-src allows inline for typical static sites; tighten per app as needed.
    "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
        .into()
}

fn default_hsts() -> String {
    "max-age=31536000; includeSubDomains".into()
}

fn default_permissions_policy() -> String {
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
        .into()
}

fn default_referrer_policy() -> String {
    "strict-origin-when-cross-origin".into()
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            content_security_policy: default_csp(),
            strict_transport_security: default_hsts(),
            permissions_policy: default_permissions_policy(),
            referrer_policy: default_referrer_policy(),
        }
    }
}

/// `[hardening]` table — Linux sandbox after privilege drop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningConfig {
    /// Landlock FS restriction: `auto` (default), `off`, `required`.
    #[serde(default = "default_sandbox_mode")]
    pub landlock: String,
    /// Seccomp-BPF allowlist (+ NO_NEW_PRIVS): `auto` (default), `off`, `required`.
    ///
    /// - `auto`: install built-in BPF profile; on failure fall back to NO_NEW_PRIVS.
    /// - `required`: fail closed if BPF cannot be installed (Linux little-endian).
    /// - `off`: no seccomp / NO_NEW_PRIVS from SeDat.
    #[serde(default = "default_sandbox_mode")]
    pub seccomp: String,
}

fn default_sandbox_mode() -> String {
    "auto".into()
}

impl Default for HardeningConfig {
    fn default() -> Self {
        Self {
            landlock: default_sandbox_mode(),
            seccomp: default_sandbox_mode(),
        }
    }
}

/// `[limits]` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsConfig {
    /// Max concurrent connections.
    #[serde(default = "default_max_conn")]
    pub max_connections: usize,
    /// Max total header bytes.
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    /// Max header count.
    #[serde(default = "default_max_headers")]
    pub max_headers: usize,
    /// Max request body bytes.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    /// Overall request timeout.
    #[serde(default = "default_req_timeout")]
    pub request_timeout_secs: u64,
    /// Idle timeout.
    #[serde(default = "default_idle")]
    pub idle_timeout_secs: u64,
    /// Sustained rate per IP (requests/sec approx via token refill).
    #[serde(default = "default_rate")]
    pub rate_limit_per_ip: u32,
    /// Burst tokens per IP.
    #[serde(default = "default_burst")]
    pub rate_limit_burst: u32,
    /// After this many **consecutive** rate-limit denials, temporarily ban the IP.
    /// `0` disables rate-limit-triggered bans (default **20**).
    #[serde(default = "default_ban_strikes")]
    pub ban_after_rate_limit_strikes: u32,
    /// After this many **consecutive attack-class** denials (smuggling, header
    /// bomb, path traversal, Host/SNI tricks, …), temporarily ban the IP.
    /// Default **1** (fail2ban-like: first attack → ban). `0` disables.
    #[serde(default = "default_ban_on_attack_strikes")]
    pub ban_on_attack_strikes: u32,
    /// Ban TTL in seconds once triggered (fail-closed until expiry). Default **60**.
    /// Applies to rate-limit bans and attack bans. `0` disables applying bans.
    #[serde(default = "default_ban_duration")]
    pub ban_duration_secs: u64,
    /// When true (default), each request while banned refreshes TTL to
    /// `now + ban_duration_secs` (sliding window; does not grow beyond that).
    #[serde(default = "default_true")]
    pub ban_extend_while_banned: bool,
    /// Minimum seconds between `ip_ban_extend` audit events per IP (TTL still
    /// refreshes every hit when extend is on). Default **1**; `0` = audit every extend.
    #[serde(default = "default_ban_extend_min_interval")]
    pub ban_extend_min_interval_secs: u64,
    /// Shared ban map path across replicas (empty = **off**, default). P12.6.
    /// When set, a share secret is **required** (fail-closed).
    #[serde(default)]
    pub ban_share_path: String,
    /// Inline HMAC secret for `ban_share_path` (prefer env / file).
    #[serde(default)]
    pub ban_share_secret: String,
    /// Path to file containing the ban-share HMAC secret (trimmed).
    #[serde(default)]
    pub ban_share_secret_file: String,
    /// How often to pull the shared ban file (seconds). Default **2**; `0` → 1.
    #[serde(default = "default_ban_share_poll")]
    pub ban_share_poll_secs: u64,
    /// Separate max concurrent HTTP/3 connections (when enabled).
    #[serde(default = "default_h3_conn")]
    pub max_h3_connections: usize,
    /// Max concurrent h3 streams per connection.
    #[serde(default = "default_h3_streams")]
    pub max_h3_streams: usize,
}

fn default_max_conn() -> usize {
    1024
}
fn default_max_header_bytes() -> usize {
    16_384
}
fn default_max_headers() -> usize {
    100
}
fn default_max_body() -> usize {
    1_048_576
}
fn default_req_timeout() -> u64 {
    30
}
fn default_idle() -> u64 {
    60
}
fn default_rate() -> u32 {
    100
}
fn default_burst() -> u32 {
    20
}
fn default_ban_strikes() -> u32 {
    20
}
fn default_ban_duration() -> u64 {
    60
}
fn default_ban_on_attack_strikes() -> u32 {
    1
}
fn default_ban_extend_min_interval() -> u64 {
    1
}
fn default_ban_share_poll() -> u64 {
    2
}
fn default_h3_conn() -> usize {
    512
}
fn default_h3_streams() -> usize {
    100
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: default_max_conn(),
            max_header_bytes: default_max_header_bytes(),
            max_headers: default_max_headers(),
            max_body_bytes: default_max_body(),
            request_timeout_secs: default_req_timeout(),
            idle_timeout_secs: default_idle(),
            rate_limit_per_ip: default_rate(),
            rate_limit_burst: default_burst(),
            ban_after_rate_limit_strikes: default_ban_strikes(),
            ban_on_attack_strikes: default_ban_on_attack_strikes(),
            ban_duration_secs: default_ban_duration(),
            ban_extend_while_banned: true,
            ban_extend_min_interval_secs: default_ban_extend_min_interval(),
            ban_share_path: String::new(),
            ban_share_secret: String::new(),
            ban_share_secret_file: String::new(),
            ban_share_poll_secs: default_ban_share_poll(),
            max_h3_connections: default_h3_conn(),
            max_h3_streams: default_h3_streams(),
        }
    }
}

/// `[embedded_docs]` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddedDocsConfig {
    /// Serve embedded docs.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Path for SeDat docs.
    #[serde(default = "default_sedat_path")]
    pub sedat_path: String,
    /// Path for Seda docs.
    #[serde(default = "default_seda_path")]
    pub seda_path: String,
}

fn default_true() -> bool {
    true
}
fn default_sedat_path() -> String {
    "/sedat".into()
}
fn default_seda_path() -> String {
    "/seda".into()
}

impl Default for EmbeddedDocsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sedat_path: default_sedat_path(),
            seda_path: default_seda_path(),
        }
    }
}

/// `[experimental]` table.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExperimentalConfig {
    /// Enable HTTP/3 listener (requires `http3` feature).
    #[serde(default)]
    pub h3: bool,
}

/// `[logging]` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// tracing filter level (`error`, `warn`, `info`, `debug`, `trace`).
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Generate / propagate a correlation id per request (default **true**).
    ///
    /// When enabled, SeDat sets `request_id_header` on the upstream HTTP request
    /// **after** any outbound PROXY framing, echoes it on the client response, and
    /// includes it in request logs.
    #[serde(default = "default_true")]
    pub request_id: bool,
    /// HTTP header name for the correlation id (default `x-request-id`).
    #[serde(default = "default_request_id_header")]
    pub request_id_header: String,
    /// Append-only JSONL audit file path. Empty / unset = **disabled** (default).
    ///
    /// Prefer a path under `server.state_dir` (e.g. `./state/audit.jsonl`).
    #[serde(default)]
    pub audit_jsonl: String,
    /// Rotate the audit file when size reaches this many bytes (`0` = never).
    /// Rotated file is renamed to `*.jsonl.1`.
    #[serde(default = "default_audit_max_bytes")]
    pub audit_jsonl_max_bytes: u64,
    /// Rotate the audit file when the current segment is at least this many
    /// seconds old (`0` = never; default). Runs beside size rotation (P12.4).
    #[serde(default = "default_audit_max_age")]
    pub audit_jsonl_max_age_secs: u64,
}

fn default_log_level() -> String {
    "info".into()
}

fn default_request_id_header() -> String {
    "x-request-id".into()
}

fn default_audit_max_bytes() -> u64 {
    10_485_760
}

fn default_audit_max_age() -> u64 {
    0
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            request_id: true,
            request_id_header: default_request_id_header(),
            audit_jsonl: String::new(),
            audit_jsonl_max_bytes: default_audit_max_bytes(),
            audit_jsonl_max_age_secs: default_audit_max_age(),
        }
    }
}
