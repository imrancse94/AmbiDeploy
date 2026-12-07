//! Routing configuration, validation and the immutable in-memory routing table.
//!
//! The proxy hot path only ever reads an `Arc<RoutingTable>` obtained from an
//! [`arc_swap::ArcSwap`]; building a table (validation, conflict detection,
//! sorting) happens off the hot path and is all-or-nothing, so a bad update
//! never replaces the last known good table.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use crate::domain::HostPattern;
use crate::error::CoreError;
use crate::ipnet::IpNet;

/// Upper bound for a single upstream weight.
pub const MAX_WEIGHT: u32 = 1000;
/// Upper bound on upstreams per route (bounded memory per route).
pub const MAX_UPSTREAMS_PER_ROUTE: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamConfig {
    /// IP literal only. Hostnames are rejected so that routing can never be
    /// pointed at an attacker-controlled DNS name.
    pub host: String,
    pub port: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    100
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LbPolicy {
    #[default]
    RoundRobin,
    WeightedRoundRobin,
}

/// One route as persisted in SQLite and transported to the proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteConfig {
    pub id: String,
    pub domain: String,
    #[serde(default = "default_path")]
    pub path_prefix: String,
    pub application_id: Option<String>,
    pub upstreams: Vec<UpstreamConfig>,
    #[serde(default)]
    pub lb_policy: LbPolicy,
    #[serde(default)]
    pub ssl_enabled: bool,
    #[serde(default)]
    pub redirect_https: bool,
    #[serde(default = "default_true")]
    pub websocket_enabled: bool,
    #[serde(default)]
    pub health_check_path: Option<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub maintenance: bool,
    /// Maximum request body size; `None` uses the proxy default.
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    /// Per-client request rate limit; `None` uses the proxy default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimit>,
    /// When non-empty, only clients in these networks are served.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_allow: Vec<String>,
    /// Clients in these networks are refused (checked before `ip_allow`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_deny: Vec<String>,
    /// Headers set on / removed from the request sent to the application.
    #[serde(default, skip_serializing_if = "HeaderRules::is_empty")]
    pub request_headers: HeaderRules,
    /// Headers set on / removed from the application's response.
    #[serde(default, skip_serializing_if = "HeaderRules::is_empty")]
    pub response_headers: HeaderRules,
}

/// Token bucket: `requests_per_second` sustained, `burst` at once.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RateLimit {
    pub requests_per_second: u32,
    pub burst: u32,
}

pub const MAX_RATE: u32 = 100_000;
pub const MAX_IP_RULES: usize = 256;
pub const MAX_HEADER_RULES: usize = 32;
pub const MAX_HEADER_VALUE: usize = 2048;

impl RateLimit {
    pub fn validate(&self) -> Result<(), CoreError> {
        if !(1..=MAX_RATE).contains(&self.requests_per_second)
            || !(1..=MAX_RATE).contains(&self.burst)
        {
            return Err(CoreError::InvalidRouteSetting(format!(
                "rate limit and burst must be between 1 and {MAX_RATE}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderValue {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HeaderRules {
    /// Set (replace) these headers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set: Vec<HeaderValue>,
    /// Remove these headers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove: Vec<String>,
}

/// Headers whose handling is owned by the proxy: framing, hop-by-hop and
/// the forwarded headers it sanitizes. Rules may not touch them, so a route
/// setting can never re-open request smuggling or client IP spoofing.
const PROXY_OWNED_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "expect",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
const REQUEST_ONLY_OWNED: &[&str] = &[
    "host",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-proto",
    "x-real-ip",
];

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl HeaderRules {
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.remove.is_empty()
    }

    /// Validate and lowercase names. `request` selects the stricter list.
    pub fn normalize(&mut self, request: bool) -> Result<(), CoreError> {
        if self.set.len() + self.remove.len() > MAX_HEADER_RULES {
            return Err(CoreError::InvalidRouteSetting(format!(
                "at most {MAX_HEADER_RULES} header rules per direction"
            )));
        }
        let check = |name: &str| -> Result<String, CoreError> {
            let n = name.trim().to_ascii_lowercase();
            if n.is_empty() || n.len() > 128 || !n.bytes().all(is_tchar) {
                return Err(CoreError::InvalidRouteSetting(format!(
                    "'{name}' is not a valid header name"
                )));
            }
            if PROXY_OWNED_HEADERS.contains(&n.as_str())
                || (request && REQUEST_ONLY_OWNED.contains(&n.as_str()))
            {
                return Err(CoreError::InvalidRouteSetting(format!(
                    "header '{n}' is managed by the proxy"
                )));
            }
            Ok(n)
        };
        for h in &mut self.set {
            h.name = check(&h.name)?;
            h.value = h.value.trim().to_string();
            // Visible ASCII and spaces/tabs only: no CR/LF injection.
            if h.value.len() > MAX_HEADER_VALUE
                || !h
                    .value
                    .bytes()
                    .all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
            {
                return Err(CoreError::InvalidRouteSetting(format!(
                    "value of header '{}' must be printable ASCII up to {MAX_HEADER_VALUE} bytes",
                    h.name
                )));
            }
        }
        for r in &mut self.remove {
            *r = check(r)?;
        }
        let mut seen = HashSet::new();
        for n in self.set.iter().map(|h| &h.name).chain(self.remove.iter()) {
            if !seen.insert(n.clone()) {
                return Err(CoreError::InvalidRouteSetting(format!(
                    "header '{n}' appears more than once"
                )));
            }
        }
        Ok(())
    }
}

/// Parse an IP rule list, normalized to CIDR notation.
pub fn parse_ip_rules(list: &[String]) -> Result<Vec<IpNet>, CoreError> {
    if list.len() > MAX_IP_RULES {
        return Err(CoreError::InvalidRouteSetting(format!(
            "at most {MAX_IP_RULES} IP rules per list"
        )));
    }
    list.iter().map(|s| IpNet::parse_strict(s)).collect()
}

/// The hardening settings of a route, stored per domain by the control
/// plane and copied into its [`RouteConfig`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RoutePolicy {
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    #[serde(default)]
    pub ip_allow: Vec<String>,
    #[serde(default)]
    pub ip_deny: Vec<String>,
    #[serde(default)]
    pub request_headers: HeaderRules,
    #[serde(default)]
    pub response_headers: HeaderRules,
}

impl RoutePolicy {
    /// Validate, lowercase header names and rewrite networks in CIDR form.
    pub fn normalize(&mut self) -> Result<(), CoreError> {
        if let Some(r) = &self.rate_limit {
            r.validate()?;
        }
        let cidr = |l: &[String]| -> Result<Vec<String>, CoreError> {
            Ok(parse_ip_rules(l)?.iter().map(|n| n.to_string()).collect())
        };
        self.ip_allow = cidr(&self.ip_allow)?;
        self.ip_deny = cidr(&self.ip_deny)?;
        self.request_headers.normalize(true)?;
        self.response_headers.normalize(false)?;
        Ok(())
    }

    pub fn apply_to(self, r: &mut RouteConfig) {
        r.rate_limit = self.rate_limit;
        r.ip_allow = self.ip_allow;
        r.ip_deny = self.ip_deny;
        r.request_headers = self.request_headers;
        r.response_headers = self.response_headers;
    }
}

impl RouteConfig {
    /// Validate and normalize the hardening settings in place.
    pub fn normalize_settings(&mut self) -> Result<(), CoreError> {
        let mut p = RoutePolicy {
            rate_limit: self.rate_limit,
            ip_allow: std::mem::take(&mut self.ip_allow),
            ip_deny: std::mem::take(&mut self.ip_deny),
            request_headers: std::mem::take(&mut self.request_headers),
            response_headers: std::mem::take(&mut self.response_headers),
        };
        p.normalize()?;
        p.apply_to(self);
        Ok(())
    }
}

fn default_path() -> String {
    "/".into()
}
fn default_true() -> bool {
    true
}

/// A versioned, complete set of routes.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub version: u64,
    pub routes: Vec<RouteConfig>,
}

/// Policy knobs applied while validating upstream addresses.
#[derive(Debug, Clone, Copy)]
pub struct UpstreamPolicy {
    /// Native installs proxy to services published on the host loopback.
    pub allow_loopback: bool,
}

impl Default for UpstreamPolicy {
    fn default() -> Self {
        Self {
            allow_loopback: true,
        }
    }
}

/// Validate an upstream IP. Blocks addresses that are never a legitimate
/// application backend and are classic SSRF targets (cloud metadata on
/// link-local, unspecified, multicast, broadcast).
pub fn validate_upstream_ip(ip: IpAddr, policy: UpstreamPolicy) -> Result<(), CoreError> {
    let bad = match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4.octets()[0] == 0
                || (!policy.allow_loopback && v4.is_loopback())
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (!policy.allow_loopback && v6.is_loopback())
                || v6.to_ipv4_mapped().is_some()
        }
    };
    if bad {
        Err(CoreError::InvalidUpstream(format!(
            "upstream address {ip} is not allowed"
        )))
    } else {
        Ok(())
    }
}

/// Validate a path prefix: absolute, no traversal segments, no query, no
/// trailing slash (except root), bounded length.
pub fn normalize_path_prefix(p: &str) -> Result<String, CoreError> {
    let p = p.trim();
    if p.is_empty() || p == "/" {
        return Ok("/".into());
    }
    if !p.starts_with('/') || p.len() > 512 {
        return Err(CoreError::InvalidPath(format!(
            "path prefix '{p}' must start with '/' and be at most 512 bytes"
        )));
    }
    if p.contains(['?', '#', '\\', '%', ' ']) || p.contains("//") {
        return Err(CoreError::InvalidPath(format!(
            "path prefix '{p}' contains forbidden characters"
        )));
    }
    if p.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(CoreError::InvalidPath(format!(
            "path prefix '{p}' contains dot segments"
        )));
    }
    Ok(p.trim_end_matches('/').to_string())
}

/// A route that passed validation, with resolved socket addresses and the
/// load-balancing state needed on the hot path.
#[derive(Debug)]
pub struct CompiledRoute {
    pub config: RouteConfig,
    pub pattern: HostPattern,
    pub upstreams: Vec<SocketAddr>,
    pub allow: Vec<IpNet>,
    pub deny: Vec<IpNet>,
    /// Weighted schedule: indexes into `upstreams`, repeated by weight.
    schedule: Vec<usize>,
    cursor: AtomicUsize,
}

impl CompiledRoute {
    /// Path matches on segment boundaries: `/api` matches `/api` and
    /// `/api/x` but not `/apix`.
    pub fn matches_path(&self, path: &str) -> bool {
        let prefix = &self.config.path_prefix;
        if prefix == "/" {
            return true;
        }
        match path.strip_prefix(prefix.as_str()) {
            Some(rest) => rest.is_empty() || rest.starts_with('/') || rest.starts_with('?'),
            None => false,
        }
    }

    /// IP rules: deny wins; a non-empty allow list admits only its networks.
    pub fn admits(&self, ip: IpAddr) -> bool {
        if self.deny.iter().any(|n| n.contains(ip)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|n| n.contains(ip))
    }

    /// Pick the next upstream that `is_healthy` accepts. Lock-free.
    /// Returns `None` when every upstream is unhealthy (caller answers 503).
    pub fn select_upstream(&self, is_healthy: impl Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        if self.schedule.is_empty() {
            return None;
        }
        let len = self.schedule.len();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        (0..len)
            .map(|i| self.upstreams[self.schedule[(start + i) % len]])
            .find(|addr| is_healthy(addr))
    }
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { gcd(b, a % b) }
}

fn build_schedule(weights: &[u32], policy: LbPolicy) -> Vec<usize> {
    if policy == LbPolicy::RoundRobin {
        return (0..weights.len()).collect();
    }
    let g = weights
        .iter()
        .copied()
        .filter(|w| *w > 0)
        .fold(0, gcd)
        .max(1);
    let reduced: Vec<u32> = weights.iter().map(|w| w / g).collect();
    // Interleave so that heavy upstreams are spread across the cycle.
    let max = reduced.iter().copied().max().unwrap_or(0);
    let mut out = Vec::new();
    for round in 0..max {
        for (i, w) in reduced.iter().enumerate() {
            if *w > round {
                out.push(i);
            }
        }
    }
    out
}

/// Immutable routing table: exact hosts and wildcard suffixes map to routes
/// ordered by priority (desc) then path length (desc).
#[derive(Debug, Default)]
pub struct RoutingTable {
    pub version: u64,
    exact: HashMap<String, Vec<Arc<CompiledRoute>>>,
    wildcard: HashMap<String, Vec<Arc<CompiledRoute>>>,
    route_count: usize,
}

impl RoutingTable {
    /// Validate and compile a snapshot. Any invalid route or conflict fails
    /// the whole build so the previous table stays active.
    pub fn build(snapshot: &RouteSnapshot, policy: UpstreamPolicy) -> Result<Self, CoreError> {
        let mut exact: HashMap<String, Vec<Arc<CompiledRoute>>> = HashMap::new();
        let mut wildcard: HashMap<String, Vec<Arc<CompiledRoute>>> = HashMap::new();
        let mut seen: HashSet<(HostPattern, String)> = HashSet::new();
        let mut ids: HashSet<&str> = HashSet::new();
        let mut count = 0;

        for route in &snapshot.routes {
            if !ids.insert(route.id.as_str()) {
                return Err(CoreError::RouteConflict(format!(
                    "duplicate route id {}",
                    route.id
                )));
            }
            if !route.enabled {
                continue;
            }
            let pattern = HostPattern::parse(&route.domain)?;
            let path_prefix = normalize_path_prefix(&route.path_prefix)?;
            if !seen.insert((pattern.clone(), path_prefix.clone())) {
                return Err(CoreError::RouteConflict(format!(
                    "{pattern}{path_prefix} is defined more than once"
                )));
            }
            if route.upstreams.len() > MAX_UPSTREAMS_PER_ROUTE {
                return Err(CoreError::InvalidUpstream(format!(
                    "route {} has more than {MAX_UPSTREAMS_PER_ROUTE} upstreams",
                    route.id
                )));
            }
            let mut addrs = Vec::with_capacity(route.upstreams.len());
            let mut weights = Vec::with_capacity(route.upstreams.len());
            for up in &route.upstreams {
                let ip: IpAddr = up.host.parse().map_err(|_| {
                    CoreError::InvalidUpstream(format!(
                        "upstream host '{}' must be an IP address",
                        up.host
                    ))
                })?;
                validate_upstream_ip(ip, policy)?;
                if up.port == 0 {
                    return Err(CoreError::InvalidUpstream(
                        "upstream port cannot be 0".into(),
                    ));
                }
                if up.weight > MAX_WEIGHT {
                    return Err(CoreError::InvalidUpstream(format!(
                        "upstream weight must be <= {MAX_WEIGHT}"
                    )));
                }
                if up.weight == 0 {
                    continue; // weight 0 = drained, receives no new traffic
                }
                addrs.push(SocketAddr::new(ip, up.port));
                weights.push(up.weight);
            }
            let schedule = build_schedule(&weights, route.lb_policy);
            let mut config = route.clone();
            config.domain = pattern.as_string();
            config.path_prefix = path_prefix;
            config
                .normalize_settings()
                .map_err(|e| CoreError::InvalidRouteSetting(format!("route {}: {e}", route.id)))?;
            let allow = parse_ip_rules(&config.ip_allow)?;
            let deny = parse_ip_rules(&config.ip_deny)?;
            let compiled = Arc::new(CompiledRoute {
                config,
                pattern: pattern.clone(),
                upstreams: addrs,
                allow,
                deny,
                schedule,
                cursor: AtomicUsize::new(0),
            });
            let bucket = match &pattern {
                HostPattern::Exact(h) => exact.entry(h.clone()).or_default(),
                HostPattern::Wildcard(s) => wildcard.entry(s.clone()).or_default(),
            };
            bucket.push(compiled);
            count += 1;
        }

        let sort = |v: &mut Vec<Arc<CompiledRoute>>| {
            v.sort_by(|a, b| {
                b.config
                    .priority
                    .cmp(&a.config.priority)
                    .then(b.config.path_prefix.len().cmp(&a.config.path_prefix.len()))
            })
        };
        exact.values_mut().for_each(sort);
        wildcard.values_mut().for_each(sort);

        Ok(Self {
            version: snapshot.version,
            exact,
            wildcard,
            route_count: count,
        })
    }

    pub fn len(&self) -> usize {
        self.route_count
    }

    pub fn is_empty(&self) -> bool {
        self.route_count == 0
    }

    /// Iterate over every active route (unordered).
    pub fn all_routes(&self) -> impl Iterator<Item = &Arc<CompiledRoute>> {
        self.exact.values().chain(self.wildcard.values()).flatten()
    }

    /// Resolve a normalized host + request path. Exact hosts win over
    /// wildcards; a wildcard only covers exactly one extra label.
    pub fn lookup(&self, host: &str, path: &str) -> Option<Arc<CompiledRoute>> {
        if let Some(routes) = self.exact.get(host)
            && let Some(r) = routes.iter().find(|r| r.matches_path(path))
        {
            return Some(r.clone());
        }
        let (_, suffix) = host.split_once('.')?;
        self.wildcard
            .get(suffix)?
            .iter()
            .find(|r| r.matches_path(path))
            .cloned()
    }
}

/// Shared handle to the active routing table with last-known-good semantics.
#[derive(Debug, Clone)]
pub struct SharedRoutingTable {
    inner: Arc<ArcSwap<RoutingTable>>,
    policy: UpstreamPolicy,
}

impl SharedRoutingTable {
    pub fn new(policy: UpstreamPolicy) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(RoutingTable::default())),
            policy,
        }
    }

    pub fn load(&self) -> Arc<RoutingTable> {
        self.inner.load_full()
    }

    pub fn version(&self) -> u64 {
        self.inner.load().version
    }

    /// Build and atomically activate a snapshot. On error the previous table
    /// stays active and the error is returned.
    pub fn apply(&self, snapshot: &RouteSnapshot) -> Result<u64, CoreError> {
        let table = RoutingTable::build(snapshot, self.policy)?;
        let v = table.version;
        self.inner.store(Arc::new(table));
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(id: &str, domain: &str, path: &str, ups: &[(&str, u16, u32)]) -> RouteConfig {
        RouteConfig {
            id: id.into(),
            domain: domain.into(),
            path_prefix: path.into(),
            application_id: None,
            upstreams: ups
                .iter()
                .map(|(h, p, w)| UpstreamConfig {
                    host: (*h).into(),
                    port: *p,
                    weight: *w,
                })
                .collect(),
            lb_policy: LbPolicy::WeightedRoundRobin,
            ssl_enabled: false,
            redirect_https: false,
            websocket_enabled: true,
            health_check_path: None,
            priority: 0,
            enabled: true,
            maintenance: false,
            max_body_bytes: None,
            rate_limit: None,
            ip_allow: vec![],
            ip_deny: vec![],
            request_headers: HeaderRules::default(),
            response_headers: HeaderRules::default(),
        }
    }

    fn snap(routes: Vec<RouteConfig>) -> RouteSnapshot {
        RouteSnapshot { version: 1, routes }
    }

    #[test]
    fn exact_and_longest_prefix_matching() {
        let t = RoutingTable::build(
            &snap(vec![
                route("a", "app.example.com", "/", &[("10.0.0.1", 80, 1)]),
                route("b", "app.example.com", "/api", &[("10.0.0.2", 80, 1)]),
                route("c", "app.example.com", "/api/v2", &[("10.0.0.3", 80, 1)]),
            ]),
            UpstreamPolicy::default(),
        )
        .unwrap();
        assert_eq!(t.lookup("app.example.com", "/").unwrap().config.id, "a");
        assert_eq!(t.lookup("app.example.com", "/apix").unwrap().config.id, "a");
        assert_eq!(t.lookup("app.example.com", "/api").unwrap().config.id, "b");
        assert_eq!(
            t.lookup("app.example.com", "/api/v1/x").unwrap().config.id,
            "b"
        );
        assert_eq!(
            t.lookup("app.example.com", "/api/v2/x").unwrap().config.id,
            "c"
        );
        assert!(t.lookup("other.example.com", "/").is_none());
    }

    #[test]
    fn wildcard_covers_one_label_and_exact_wins() {
        let t = RoutingTable::build(
            &snap(vec![
                route("w", "*.example.com", "/", &[("10.0.0.1", 80, 1)]),
                route("e", "www.example.com", "/", &[("10.0.0.2", 80, 1)]),
            ]),
            UpstreamPolicy::default(),
        )
        .unwrap();
        assert_eq!(t.lookup("foo.example.com", "/").unwrap().config.id, "w");
        assert_eq!(t.lookup("www.example.com", "/").unwrap().config.id, "e");
        assert!(t.lookup("example.com", "/").is_none());
        assert!(t.lookup("a.b.example.com", "/").is_none());
    }

    #[test]
    fn duplicate_routes_are_rejected() {
        let err = RoutingTable::build(
            &snap(vec![
                route("a", "App.example.com", "/", &[("10.0.0.1", 80, 1)]),
                route("b", "app.example.com.", "/", &[("10.0.0.2", 80, 1)]),
            ]),
            UpstreamPolicy::default(),
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::RouteConflict(_)));
    }

    #[test]
    fn unsafe_upstreams_are_rejected() {
        for host in [
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "example.com",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            let r = RoutingTable::build(
                &snap(vec![route("a", "a.example.com", "/", &[(host, 80, 1)])]),
                UpstreamPolicy::default(),
            );
            assert!(r.is_err(), "{host} must be rejected");
        }
        let no_loop = UpstreamPolicy {
            allow_loopback: false,
        };
        assert!(
            RoutingTable::build(
                &snap(vec![route(
                    "a",
                    "a.example.com",
                    "/",
                    &[("127.0.0.1", 80, 1)]
                )]),
                no_loop
            )
            .is_err()
        );
    }

    #[test]
    fn invalid_update_keeps_last_known_good() {
        let shared = SharedRoutingTable::new(UpstreamPolicy::default());
        shared
            .apply(&snap(vec![route(
                "a",
                "a.example.com",
                "/",
                &[("10.0.0.1", 80, 1)],
            )]))
            .unwrap();
        let bad = RouteSnapshot {
            version: 2,
            routes: vec![route("a", "a..example.com", "/", &[("10.0.0.1", 80, 1)])],
        };
        assert!(shared.apply(&bad).is_err());
        assert_eq!(shared.version(), 1);
        assert!(shared.load().lookup("a.example.com", "/").is_some());
    }

    #[test]
    fn weighted_round_robin_distribution_and_health() {
        let t = RoutingTable::build(
            &snap(vec![route(
                "a",
                "a.example.com",
                "/",
                &[
                    ("10.0.0.1", 80, 300),
                    ("10.0.0.2", 80, 100),
                    ("10.0.0.3", 80, 0),
                ],
            )]),
            UpstreamPolicy::default(),
        )
        .unwrap();
        let r = t.lookup("a.example.com", "/").unwrap();
        let mut counts = HashMap::new();
        for _ in 0..400 {
            *counts
                .entry(r.select_upstream(|_| true).unwrap())
                .or_insert(0) += 1;
        }
        assert_eq!(counts[&"10.0.0.1:80".parse().unwrap()], 300);
        assert_eq!(counts[&"10.0.0.2:80".parse().unwrap()], 100);
        assert!(!counts.contains_key(&"10.0.0.3:80".parse().unwrap()));
        // Unhealthy upstream is skipped; all unhealthy -> None (503).
        let down: SocketAddr = "10.0.0.1:80".parse().unwrap();
        for _ in 0..20 {
            assert_ne!(r.select_upstream(|a| *a != down), Some(down));
        }
        assert_eq!(r.select_upstream(|_| false), None);
    }

    #[test]
    fn hardening_settings_are_validated() {
        let ok = |r: RouteConfig| RoutingTable::build(&snap(vec![r]), UpstreamPolicy::default());
        let base = || route("a", "a.example.com", "/", &[("10.0.0.1", 80, 1)]);

        let mut r = base();
        r.ip_allow = vec!["10.1.2.3/8".into(), "2001:db8::/32".into()];
        r.ip_deny = vec!["10.6.6.6".into()];
        r.rate_limit = Some(RateLimit {
            requests_per_second: 10,
            burst: 20,
        });
        r.response_headers.set.push(HeaderValue {
            name: "Strict-Transport-Security".into(),
            value: "max-age=31536000".into(),
        });
        r.request_headers.remove.push("Cookie".into());
        let t = ok(r).unwrap();
        let c = t.lookup("a.example.com", "/").unwrap();
        assert_eq!(c.config.ip_allow[0], "10.0.0.0/8");
        assert_eq!(
            c.config.response_headers.set[0].name,
            "strict-transport-security"
        );
        assert!(c.admits("10.9.9.9".parse().unwrap()));
        assert!(!c.admits("10.6.6.6".parse().unwrap()), "deny wins");
        assert!(!c.admits("192.168.1.1".parse().unwrap()));
        assert!(c.admits("2001:db8::5".parse().unwrap()));

        type Mutation = Box<dyn Fn(&mut RouteConfig)>;
        let bad: Vec<Mutation> = vec![
            Box::new(|r| r.ip_allow = vec!["10.0.0.0/40".into()]),
            Box::new(|r| r.ip_deny = vec!["example.com".into()]),
            Box::new(|r| {
                r.rate_limit = Some(RateLimit {
                    requests_per_second: 0,
                    burst: 1,
                })
            }),
            Box::new(|r| {
                r.request_headers.set.push(HeaderValue {
                    name: "X-Forwarded-For".into(),
                    value: "1.2.3.4".into(),
                })
            }),
            Box::new(|r| r.request_headers.remove.push("host".into())),
            Box::new(|r| r.response_headers.remove.push("transfer-encoding".into())),
            Box::new(|r| {
                r.response_headers.set.push(HeaderValue {
                    name: "x-a".into(),
                    value: "a\r\nSet-Cookie: x=1".into(),
                })
            }),
            Box::new(|r| {
                r.response_headers.set.push(HeaderValue {
                    name: "bad name".into(),
                    value: "1".into(),
                })
            }),
            Box::new(|r| {
                r.response_headers.set.push(HeaderValue {
                    name: "x-a".into(),
                    value: "1".into(),
                });
                r.response_headers.remove.push("X-A".into());
            }),
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut r = base();
            f(&mut r);
            assert!(ok(r).is_err(), "case {i} must be rejected");
        }
        // Response-side rules may touch headers that are request-owned.
        let mut r = base();
        r.response_headers.remove.push("x-real-ip".into());
        assert!(ok(r).is_ok());
    }

    #[test]
    fn snapshots_without_hardening_settings_serialize_as_before() {
        let r = route("a", "a.example.com", "/", &[("10.0.0.1", 80, 1)]);
        let j = serde_json::to_string(&r).unwrap();
        for k in [
            "rate_limit",
            "ip_allow",
            "ip_deny",
            "request_headers",
            "response_headers",
        ] {
            assert!(!j.contains(k), "{k} in {j}");
        }
        let back: RouteConfig = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn concurrent_reads_during_updates() {
        let shared = SharedRoutingTable::new(UpstreamPolicy::default());
        shared
            .apply(&snap(vec![route(
                "a",
                "a.example.com",
                "/",
                &[("10.0.0.1", 80, 1)],
            )]))
            .unwrap();
        std::thread::scope(|s| {
            for _ in 0..4 {
                let sh = shared.clone();
                s.spawn(move || {
                    for _ in 0..10_000 {
                        assert!(sh.load().lookup("a.example.com", "/").is_some());
                    }
                });
            }
            for v in 2..200u64 {
                let port = 1000 + v as u16;
                shared
                    .apply(&RouteSnapshot {
                        version: v,
                        routes: vec![route("a", "a.example.com", "/", &[("10.0.0.1", port, 1)])],
                    })
                    .unwrap();
            }
        });
        assert_eq!(shared.version(), 199);
    }
}
