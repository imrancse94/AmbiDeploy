//! On-disk configuration shared by every AmbiDeploy service.
//!
//! One TOML file (default `/opt/ambideploy/config/ambideploy.toml`) holds the
//! settings for all roles; each process only reads the section it needs.
//! Secrets are never stored here: they live in separate files under
//! `secrets_dir` with restrictive permissions.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::routing::RateLimit;

pub const DEFAULT_BASE_DIR: &str = "/opt/ambideploy";
pub const DEFAULT_CONFIG_PATH: &str = "/opt/ambideploy/config/ambideploy.toml";
pub const CONFIG_ENV: &str = "AMBIDEPLOY_CONFIG";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_base_dir")]
    pub base_dir: PathBuf,
    #[serde(default)]
    pub core: CoreConfig,
    #[serde(default)]
    pub worker: WorkerConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub acme: AcmeConfig,
    #[serde(default)]
    pub update: UpdateConfig,
    #[serde(default)]
    pub agents: AgentsConfig,
}

/// Connections from remote agents. Off unless both are set.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    /// Where the control plane listens, e.g. `0.0.0.0:9443`.
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// DNS name or IP address agents use to reach this server.
    #[serde(default)]
    pub host: Option<String>,
}

/// `ambideploy update`: where releases come from and which keys may sign
/// them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UpdateConfig {
    /// GitHub repository (`owner/name`) whose releases are installed.
    #[serde(default = "default_update_repository")]
    pub repository: String,
    /// Extra Ed25519 public keys (hex) trusted to sign release manifests,
    /// in addition to the key built into the binary.
    #[serde(default)]
    pub public_keys: Vec<String>,
    /// Look up the latest release on GitHub twice a day and show it in the
    /// dashboard. Sends one anonymous request to api.github.com per check.
    /// Written only when off, so configuration files stay readable by
    /// releases that predate the setting (rollback).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub check: bool,
}

fn is_true(b: &bool) -> bool {
    *b
}

pub const DEFAULT_UPDATE_REPOSITORY: &str = "imrancse94/AmbiDeploy";

fn default_update_repository() -> String {
    DEFAULT_UPDATE_REPOSITORY.into()
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            repository: default_update_repository(),
            public_keys: Vec::new(),
            check: true,
        }
    }
}

/// Automatic certificates. The account e-mail and Cloudflare token are
/// managed in the dashboard (stored encrypted in the database), not here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Issue and renew certificates for domains with HTTPS enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `production`, `staging` (Let's Encrypt) or another CA's https:// directory URL.
    #[serde(default = "default_acme_directory")]
    pub directory: String,
    /// Extra root CA (PEM) trusted for the ACME server only, for private
    /// test CAs such as Pebble. Leave unset for Let's Encrypt.
    #[serde(default)]
    pub root_ca: Option<PathBuf>,
    /// How often certificates are checked for issuance and renewal.
    #[serde(default = "default_acme_interval")]
    pub check_interval_secs: u64,
    /// Wait after creating DNS-01 records before validation.
    #[serde(default = "default_dns_propagation")]
    pub dns_propagation_secs: u64,
}

fn default_acme_directory() -> String {
    "production".into()
}
fn default_acme_interval() -> u64 {
    3600
}
fn default_dns_propagation() -> u64 {
    20
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            directory: default_acme_directory(),
            root_ca: None,
            check_interval_secs: default_acme_interval(),
            dns_propagation_secs: default_dns_propagation(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CoreConfig {
    /// Dashboard + REST API. Localhost only by default.
    #[serde(default = "default_core_listen")]
    pub listen: SocketAddr,
    /// Public URL of the dashboard, used for cookie `Secure` and CSRF origin checks.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Max concurrently running deployments.
    #[serde(default = "default_deploy_concurrency")]
    pub deploy_concurrency: usize,
    /// Session lifetime in hours.
    #[serde(default = "default_session_hours")]
    pub session_hours: u32,
    /// Hostname under which the Pingora proxy forwards to the control plane
    /// (with an automatic certificate). By default only the webhook
    /// endpoints are served there; see `public_dashboard`.
    #[serde(default)]
    pub public_domain: Option<String>,
    /// Also serve the dashboard, API and login page on `public_domain`.
    /// Off by default: reach the dashboard through an SSH tunnel.
    #[serde(default)]
    pub public_dashboard: bool,
    /// Also serve the dashboard over HTTPS (self-signed) on this address,
    /// e.g. `0.0.0.0:8443`, for browsers on other machines.
    #[serde(default)]
    pub remote_listen: Option<SocketAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkerConfig {
    /// Unix socket the privileged worker listens on (only core may connect).
    #[serde(default = "default_worker_socket")]
    pub socket: PathBuf,
    /// Docker Engine socket. Only the worker ever opens it.
    #[serde(default = "default_docker_socket")]
    pub docker_socket: PathBuf,
    /// How upstreams are addressed: container IP on the ingress network
    /// (proxy runs inside Docker or on Linux host with bridge access) or a
    /// host loopback port published by Docker (macOS dev, restricted hosts).
    #[serde(default)]
    pub upstream_mode: UpstreamMode,
    /// Containers (by name) that must reach application upstreams, such as the
    /// `ambideploy-proxy` container in a Docker Compose installation. The
    /// worker connects them to every AmbiDeploy project network. Empty for
    /// native installations, where the proxy runs on the host.
    #[serde(default)]
    pub ingress_containers: Vec<String>,
    /// Concurrent image builds (each can use all CPUs).
    #[serde(default = "default_build_concurrency")]
    pub build_concurrency: usize,
}

fn default_build_concurrency() -> usize {
    1
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamMode {
    #[default]
    ContainerIp,
    HostLoopback,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_http_listen")]
    pub http_listen: SocketAddr,
    #[serde(default = "default_https_listen")]
    pub https_listen: SocketAddr,
    /// Unix socket on core that serves route snapshots to the proxy.
    #[serde(default = "default_routes_socket")]
    pub routes_socket: PathBuf,
    /// Proxy admin socket (metrics/status), readable by core only.
    #[serde(default = "default_proxy_admin_socket")]
    pub admin_socket: PathBuf,
    /// Default request body limit (bytes) when a route sets none.
    #[serde(default = "default_body_limit")]
    pub max_body_bytes: u64,
    #[serde(default = "default_connect_timeout")]
    pub upstream_connect_timeout_ms: u64,
    #[serde(default = "default_read_timeout")]
    pub upstream_read_timeout_ms: u64,
    /// Peers whose X-Forwarded-For is trusted (e.g. a CDN). Empty = none.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Allow loopback upstreams (native installs with host-published ports).
    #[serde(default = "default_true")]
    pub allow_loopback_upstreams: bool,
    #[serde(default = "default_health_interval")]
    pub health_check_interval_secs: u64,
    #[serde(default = "default_fail_threshold")]
    pub health_check_failures: u32,
    /// Worker threads for Pingora. Small by default for VPS use.
    #[serde(default = "default_proxy_threads")]
    pub threads: usize,
    /// Clients (IP or CIDR) whose connections are closed on accept, before
    /// the TLS handshake.
    #[serde(default)]
    pub deny_ips: Vec<String>,
    /// New connections per second and burst allowed from one client address
    /// (IPv6 per /64). Trusted proxies are exempt. `None` disables it.
    #[serde(default = "default_connection_rate")]
    pub connection_rate: Option<RateLimit>,
    /// In-flight requests allowed per client address; 0 disables the limit.
    #[serde(default = "default_max_requests_per_ip")]
    pub max_requests_per_ip: u32,
    /// Default per-client request rate for routes that set none.
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    /// Timeout for each read of a request body from the client (seconds).
    #[serde(default = "default_client_read_timeout")]
    pub client_read_timeout_secs: u64,
    /// Timeout for each write of a response to the client (seconds).
    #[serde(default = "default_client_write_timeout")]
    pub client_write_timeout_secs: u64,
    /// Directory with custom error pages: `404.html`, `502.html`,
    /// `maintenance.html`, ... (at most 64 KiB each). Missing files use the
    /// built-in pages.
    #[serde(default)]
    pub error_pages_dir: Option<PathBuf>,
}

fn default_connection_rate() -> Option<RateLimit> {
    Some(RateLimit {
        requests_per_second: 50,
        burst: 100,
    })
}
fn default_max_requests_per_ip() -> u32 {
    256
}
fn default_client_read_timeout() -> u64 {
    30
}
fn default_client_write_timeout() -> u64 {
    60
}

/// `off`, `RATE` (burst twice the rate) or `RATE/BURST`.
pub fn parse_rate(v: &str) -> Result<Option<RateLimit>, String> {
    let v = v.trim();
    if v.eq_ignore_ascii_case("off") || v == "0" {
        return Ok(None);
    }
    let num = |s: &str| {
        s.trim()
            .parse::<u32>()
            .map_err(|_| format!("expected off, RATE or RATE/BURST, got '{v}'"))
    };
    let r = match v.split_once('/') {
        Some((r, b)) => RateLimit {
            requests_per_second: num(r)?,
            burst: num(b)?,
        },
        None => {
            let r = num(v)?;
            RateLimit {
                requests_per_second: r,
                burst: r.saturating_mul(2),
            }
        }
    };
    r.validate().map_err(|e| e.to_string())?;
    Ok(Some(r))
}

impl ProxyConfig {
    /// Refuse invalid networks and limits instead of silently ignoring them.
    pub fn validate(&self) -> Result<(), String> {
        for (field, list) in [
            ("proxy.trusted_proxies", &self.trusted_proxies),
            ("proxy.deny_ips", &self.deny_ips),
        ] {
            crate::routing::parse_ip_rules(list).map_err(|e| format!("{field}: {e}"))?;
        }
        for (field, r) in [
            ("proxy.connection_rate", &self.connection_rate),
            ("proxy.rate_limit", &self.rate_limit),
        ] {
            if let Some(r) = r {
                r.validate().map_err(|e| format!("{field}: {e}"))?;
            }
        }
        if self.client_read_timeout_secs == 0 || self.client_write_timeout_secs == 0 {
            return Err("proxy client timeouts must be at least 1 second".into());
        }
        Ok(())
    }
}

fn default_base_dir() -> PathBuf {
    PathBuf::from(DEFAULT_BASE_DIR)
}
fn default_core_listen() -> SocketAddr {
    "127.0.0.1:8000".parse().expect("static addr")
}
fn default_deploy_concurrency() -> usize {
    2
}
fn default_session_hours() -> u32 {
    12
}
fn default_worker_socket() -> PathBuf {
    PathBuf::from("/run/ambideploy/worker.sock")
}
fn default_docker_socket() -> PathBuf {
    PathBuf::from("/var/run/docker.sock")
}
fn default_routes_socket() -> PathBuf {
    PathBuf::from("/run/ambideploy/routes.sock")
}
fn default_proxy_admin_socket() -> PathBuf {
    PathBuf::from("/run/ambideploy/proxy.sock")
}
fn default_true() -> bool {
    true
}
fn default_http_listen() -> SocketAddr {
    "0.0.0.0:80".parse().expect("static addr")
}
fn default_https_listen() -> SocketAddr {
    "0.0.0.0:443".parse().expect("static addr")
}
fn default_body_limit() -> u64 {
    100 * 1024 * 1024
}
fn default_connect_timeout() -> u64 {
    5_000
}
fn default_read_timeout() -> u64 {
    60_000
}
fn default_health_interval() -> u64 {
    10
}
fn default_fail_threshold() -> u32 {
    3
}
fn default_proxy_threads() -> usize {
    2
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            listen: default_core_listen(),
            public_url: None,
            deploy_concurrency: default_deploy_concurrency(),
            session_hours: default_session_hours(),
            public_domain: None,
            public_dashboard: false,
            remote_listen: None,
        }
    }
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            socket: default_worker_socket(),
            docker_socket: default_docker_socket(),
            upstream_mode: UpstreamMode::default(),
            ingress_containers: Vec::new(),
            build_concurrency: default_build_concurrency(),
        }
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            http_listen: default_http_listen(),
            https_listen: default_https_listen(),
            routes_socket: default_routes_socket(),
            admin_socket: default_proxy_admin_socket(),
            max_body_bytes: default_body_limit(),
            upstream_connect_timeout_ms: default_connect_timeout(),
            upstream_read_timeout_ms: default_read_timeout(),
            trusted_proxies: Vec::new(),
            allow_loopback_upstreams: true,
            health_check_interval_secs: default_health_interval(),
            health_check_failures: default_fail_threshold(),
            threads: default_proxy_threads(),
            deny_ips: Vec::new(),
            connection_rate: default_connection_rate(),
            max_requests_per_ip: default_max_requests_per_ip(),
            rate_limit: None,
            client_read_timeout_secs: default_client_read_timeout(),
            client_write_timeout_secs: default_client_write_timeout(),
            error_pages_dir: None,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            base_dir: default_base_dir(),
            core: CoreConfig::default(),
            worker: WorkerConfig::default(),
            proxy: ProxyConfig::default(),
            acme: AcmeConfig::default(),
            update: UpdateConfig::default(),
            agents: AgentsConfig::default(),
        }
    }
}

impl Config {
    /// Load from `$AMBIDEPLOY_CONFIG`, the given path, or the default path.
    /// A missing file yields defaults; a malformed file is an error.
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let path = path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os(CONFIG_ENV).map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
        let mut cfg: Self = match std::fs::read_to_string(&path) {
            Ok(s) => toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        cfg.apply_env(|k| std::env::var(k).ok())?;
        cfg.proxy.validate()?;
        if cfg.agents.listen.is_some() != cfg.agents.host.is_some() {
            return Err("agents.listen and agents.host must be set together".into());
        }
        Ok(cfg)
    }

    /// Environment overrides for container deployments, where mounting a
    /// config file into a read-only container is awkward. Only settings that
    /// differ between the Docker and native layouts are overridable.
    pub fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<(), String> {
        if let Some(v) = get("AMBIDEPLOY_WORKER_INGRESS_CONTAINERS") {
            self.worker.ingress_containers = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            for c in &self.worker.ingress_containers {
                crate::model::validate_resource_name(c)
                    .map_err(|e| format!("AMBIDEPLOY_WORKER_INGRESS_CONTAINERS: {e}"))?;
            }
        }
        if let Some(v) = get("AMBIDEPLOY_PUBLIC_URL") {
            self.core.public_url = Some(v);
        }
        if let Some(v) = get("AMBIDEPLOY_ACME_DIRECTORY") {
            self.acme.directory = v;
        }
        if let Some(v) = get("AMBIDEPLOY_ACME_ROOT_CA") {
            self.acme.root_ca = Some(PathBuf::from(v)).filter(|p| !p.as_os_str().is_empty());
        }
        let list = |v: String| -> Vec<String> {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        };
        if let Some(v) = get("AMBIDEPLOY_PROXY_TRUSTED_PROXIES") {
            self.proxy.trusted_proxies = list(v);
        }
        if let Some(v) = get("AMBIDEPLOY_PROXY_DENY_IPS") {
            self.proxy.deny_ips = list(v);
        }
        if let Some(v) = get("AMBIDEPLOY_PROXY_CONNECTION_RATE") {
            self.proxy.connection_rate =
                parse_rate(&v).map_err(|e| format!("AMBIDEPLOY_PROXY_CONNECTION_RATE: {e}"))?;
        }
        if let Some(v) = get("AMBIDEPLOY_AGENTS_LISTEN").filter(|v| !v.trim().is_empty()) {
            self.agents.listen = Some(v.trim().parse().map_err(|_| {
                format!("AMBIDEPLOY_AGENTS_LISTEN: expected address:port, got '{v}'")
            })?);
        }
        if let Some(v) = get("AMBIDEPLOY_AGENTS_HOST").filter(|v| !v.trim().is_empty()) {
            self.agents.host = Some(v.trim().to_string());
        }
        if let Some(v) = get("AMBIDEPLOY_PROXY_RATE_LIMIT") {
            self.proxy.rate_limit =
                parse_rate(&v).map_err(|e| format!("AMBIDEPLOY_PROXY_RATE_LIMIT: {e}"))?;
        }
        if let Some(v) = get("AMBIDEPLOY_PROXY_MAX_REQUESTS_PER_IP") {
            self.proxy.max_requests_per_ip = v.trim().parse().map_err(|_| {
                format!("AMBIDEPLOY_PROXY_MAX_REQUESTS_PER_IP: expected a number, got '{v}'")
            })?;
        }
        if let Some(v) = get("AMBIDEPLOY_ACME_ENABLED") {
            self.acme.enabled = match v.as_str() {
                "1" | "true" | "yes" => true,
                "0" | "false" | "no" => false,
                _ => {
                    return Err(format!(
                        "AMBIDEPLOY_ACME_ENABLED: expected true or false, got '{v}'"
                    ));
                }
            };
        }
        if let Some(v) = get("AMBIDEPLOY_UPDATE_CHECK") {
            self.update.check = match v.as_str() {
                "1" | "true" | "yes" => true,
                "0" | "false" | "no" => false,
                _ => {
                    return Err(format!(
                        "AMBIDEPLOY_UPDATE_CHECK: expected true or false, got '{v}'"
                    ));
                }
            };
        }
        Ok(())
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("config serializes")
    }

    pub fn data_dir(&self) -> PathBuf {
        self.base_dir.join("data")
    }
    pub fn database_path(&self) -> PathBuf {
        self.data_dir().join("ambideploy.db")
    }
    pub fn secrets_dir(&self) -> PathBuf {
        self.base_dir.join("secrets")
    }
    pub fn certs_dir(&self) -> PathBuf {
        self.base_dir.join("certs")
    }
    pub fn backups_dir(&self) -> PathBuf {
        self.base_dir.join("backups")
    }
    /// Proxy-owned state (last-known-good route cache).
    pub fn proxy_state_dir(&self) -> PathBuf {
        self.base_dir.join("proxy")
    }
    /// Worker-private scratch space: Git checkouts, builds, Compose projects.
    pub fn worker_dir(&self) -> PathBuf {
        self.base_dir.join("worker")
    }
    pub fn logs_dir(&self) -> PathBuf {
        self.base_dir.join("logs")
    }
    /// AES-256-GCM master key (32 raw bytes). Kept outside the database.
    pub fn master_key_path(&self) -> PathBuf {
        self.secrets_dir().join("master.key")
    }
    /// Shared bearer token for core -> worker IPC.
    pub fn worker_token_path(&self) -> PathBuf {
        self.secrets_dir().join("worker.token")
    }
    /// Shared bearer token for proxy -> core route sync.
    pub fn proxy_token_path(&self) -> PathBuf {
        self.secrets_dir().join("proxy.token")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_update_setting_stays_out_of_written_configs() {
        // Older releases reject unknown keys; rollback must still read the file.
        let mut c = Config::default();
        assert!(!c.to_toml().contains("\ncheck = "));
        c.update.check = false;
        let t = c.to_toml();
        assert!(t.contains("check = false"));
        let back: Config = toml::from_str(&t).unwrap();
        assert!(!back.update.check);
    }

    #[test]
    fn roundtrip_and_defaults() {
        let c = Config::default();
        let parsed: Config = toml::from_str(&c.to_toml()).unwrap();
        assert_eq!(c, parsed);
        assert_eq!(
            c.database_path(),
            PathBuf::from("/opt/ambideploy/data/ambideploy.db")
        );
        assert!(c.core.listen.ip().is_loopback());
    }

    #[test]
    fn env_overrides() {
        let env = |k: &str| match k {
            "AMBIDEPLOY_WORKER_INGRESS_CONTAINERS" => Some("ambideploy-proxy, other".to_string()),
            _ => None,
        };
        let mut c = Config::default();
        c.apply_env(env).unwrap();
        assert_eq!(c.worker.ingress_containers, ["ambideploy-proxy", "other"]);
        let mut c = Config::default();
        let bad =
            |k: &str| (k == "AMBIDEPLOY_WORKER_INGRESS_CONTAINERS").then(|| "x;rm".to_string());
        assert!(c.apply_env(bad).is_err());

        let acme = |k: &str| match k {
            "AMBIDEPLOY_ACME_DIRECTORY" => Some("staging".to_string()),
            "AMBIDEPLOY_ACME_ENABLED" => Some("false".to_string()),
            _ => None,
        };
        let mut c = Config::default();
        assert!(c.acme.enabled && c.acme.directory == "production");
        c.apply_env(acme).unwrap();
        assert!(!c.acme.enabled && c.acme.directory == "staging");
        let bad = |k: &str| (k == "AMBIDEPLOY_ACME_ENABLED").then(|| "maybe".to_string());
        assert!(Config::default().apply_env(bad).is_err());
    }

    #[test]
    fn proxy_limits_from_env_and_file() {
        let env = |k: &str| match k {
            "AMBIDEPLOY_PROXY_CONNECTION_RATE" => Some("off".to_string()),
            "AMBIDEPLOY_PROXY_RATE_LIMIT" => Some("20/50".to_string()),
            "AMBIDEPLOY_PROXY_MAX_REQUESTS_PER_IP" => Some("0".to_string()),
            "AMBIDEPLOY_PROXY_TRUSTED_PROXIES" => Some("173.245.48.0/20, 10.0.0.1".to_string()),
            _ => None,
        };
        let mut c = Config::default();
        assert!(c.proxy.connection_rate.is_some());
        c.apply_env(env).unwrap();
        assert_eq!(c.proxy.connection_rate, None);
        assert_eq!(
            c.proxy.rate_limit,
            Some(RateLimit {
                requests_per_second: 20,
                burst: 50
            })
        );
        assert_eq!(c.proxy.max_requests_per_ip, 0);
        assert_eq!(c.proxy.trusted_proxies.len(), 2);
        c.proxy.validate().unwrap();
        assert_eq!(parse_rate("10").unwrap().unwrap().burst, 20);
        for bad in ["fast", "0/5", "5/0", "1/2/3"] {
            assert!(parse_rate(bad).is_err(), "{bad}");
        }

        let mut c = Config::default();
        c.proxy.trusted_proxies = vec!["10.0.0.0/99".into()];
        assert!(c.proxy.validate().is_err());
        let mut c = Config::default();
        c.proxy.deny_ips = vec!["nope".into()];
        assert!(c.proxy.validate().is_err());

        // The defaults round-trip through TOML, and limits can be set there.
        let c = Config::default();
        let back: Config = toml::from_str(&c.to_toml()).unwrap();
        assert_eq!(back.proxy, c.proxy);
        let f: Config = toml::from_str(
            "[proxy]\nmax_requests_per_ip = 64\nconnection_rate = { requests_per_second = 5, burst = 10 }\n",
        )
        .unwrap();
        assert_eq!(f.proxy.max_requests_per_ip, 64);
        assert_eq!(f.proxy.connection_rate.unwrap().burst, 10);
    }

    #[test]
    fn unknown_keys_rejected() {
        assert!(toml::from_str::<Config>("bogus = 1").is_err());
        let partial: Config = toml::from_str("[core]\nlisten = \"127.0.0.1:9000\"").unwrap();
        assert_eq!(partial.core.listen.port(), 9000);
        assert_eq!(partial.proxy.http_listen.port(), 80);
    }
}
