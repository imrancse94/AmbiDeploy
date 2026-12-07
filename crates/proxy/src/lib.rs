//! AmbiDeploy reverse proxy built on Cloudflare Pingora.
//!
//! * Routing: lock-free reads of an immutable [`RoutingTable`] via ArcSwap.
//! * Never accepts client-chosen upstreams: the destination always comes
//!   from the validated routing table.
//! * Unknown hosts get a static 404; no healthy upstream gets a 503.
//! * Per-client limits ([`limits`]): connection deny list and rate at
//!   accept, in-flight requests, per-route request rates and IP rules.
//! * The proxy has no Docker or database access. Routes arrive from the
//!   control plane over an authenticated Unix socket ([`sync`]).

pub mod admin;
pub mod health;
pub mod limits;
pub mod metrics;
pub mod pages;
pub mod sync;
pub mod tls;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::protocols::Digest;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;

use ambideploy_core::config::ProxyConfig;
use ambideploy_core::domain::normalize_request_host;
use ambideploy_core::routing::{CompiledRoute, HeaderRules, SharedRoutingTable, UpstreamPolicy};

use crate::health::HealthState;
use crate::limits::{InFlight, RateLimiter, scope_of};
use crate::metrics::Metrics;
use crate::pages::Pages;

/// Max attempts (first try + retries on connect failure to other upstreams).
const MAX_TRIES: usize = 3;
const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

pub use ambideploy_core::ipnet::IpNet;

pub struct ProxyState {
    pub table: SharedRoutingTable,
    pub health: Arc<HealthState>,
    pub metrics: Arc<Metrics>,
    pub cfg: ProxyConfig,
    pub trusted: Vec<IpNet>,
    pub certs: Arc<tls::CertStore>,
    pub pages: Pages,
    pub limiter: RateLimiter,
    pub in_flight: InFlight,
}

fn parse_nets(field: &str, list: &[String]) -> Vec<IpNet> {
    list.iter()
        .filter_map(|s| {
            let n = IpNet::parse(s);
            if n.is_none() {
                // Config::load refuses these; only reachable when a caller
                // builds the config by hand.
                tracing::warn!(entry = %s, field, "ignoring invalid network");
            }
            n
        })
        .collect()
}

impl ProxyState {
    pub fn new(cfg: ProxyConfig) -> Arc<Self> {
        let trusted = parse_nets("trusted_proxies", &cfg.trusted_proxies);
        let pages = Pages::load(cfg.error_pages_dir.as_deref());
        Arc::new(Self {
            pages,
            limiter: RateLimiter::default(),
            in_flight: InFlight::default(),
            table: SharedRoutingTable::new(UpstreamPolicy {
                allow_loopback: cfg.allow_loopback_upstreams,
            }),
            health: Arc::new(HealthState::new(cfg.health_check_failures)),
            metrics: Arc::new(Metrics::default()),
            certs: Arc::new(tls::CertStore::default()),
            trusted,
            cfg,
        })
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|n| n.contains(ip))
    }

    /// The client address used for limits, IP rules and logs: the peer, or
    /// when the peer is a trusted proxy, the right-most `X-Forwarded-For`
    /// entry that is not itself a trusted proxy. Entries left of it are
    /// client-controlled and never used.
    pub fn resolve_client(&self, peer: IpAddr, xff: Option<&str>) -> IpAddr {
        if !self.is_trusted(peer) {
            return peer;
        }
        let Some(xff) = xff else {
            return peer;
        };
        let mut client = peer;
        for entry in xff.rsplit(',') {
            match entry.trim().parse::<IpAddr>() {
                Ok(ip) => {
                    client = ip;
                    if !self.is_trusted(ip) {
                        break;
                    }
                }
                // Garbage: stop at the last trustworthy hop.
                Err(_) => break,
            }
        }
        client
    }
}

pub struct AmbiProxy {
    pub state: Arc<ProxyState>,
}

#[derive(Default)]
pub struct Ctx {
    start: Option<Instant>,
    host: String,
    route: Option<Arc<CompiledRoute>>,
    upstream: Option<SocketAddr>,
    tried: Vec<SocketAddr>,
    body_limit: u64,
    body_seen: u64,
    /// TCP peer address.
    client_ip: Option<IpAddr>,
    /// Client after trusted-proxy resolution (limits, IP rules, logs).
    real_ip: Option<IpAddr>,
    in_flight: bool,
    tls: bool,
    counted_active: bool,
    status: u16,
}

/// Host from the `Host` header (HTTP/1.1) or the URI authority (HTTP/2).
/// Multiple Host headers are rejected (`None`).
fn request_host(req: &RequestHeader) -> Result<Option<String>, ()> {
    let mut hosts = req.headers.get_all(http::header::HOST).iter();
    let header = hosts.next();
    if hosts.next().is_some() {
        return Err(());
    }
    let raw = match header {
        Some(h) => h.to_str().map_err(|_| ())?.to_string(),
        None => match req.uri.authority() {
            Some(a) => a.as_str().to_string(),
            None => return Ok(None),
        },
    };
    // If both are present on HTTP/1 absolute-form, they must agree.
    if let (Some(a), Some(h)) = (req.uri.authority(), header)
        && !a.as_str().eq_ignore_ascii_case(h.to_str().unwrap_or(""))
    {
        return Err(());
    }
    Ok(normalize_request_host(&raw))
}

async fn respond_html(
    session: &mut Session,
    status: u16,
    body: Bytes,
    retry_after: Option<u64>,
) -> Result<()> {
    let mut resp = ResponseHeader::build(status, Some(5))?;
    resp.insert_header("content-type", "text/html; charset=utf-8")?;
    resp.insert_header("content-length", body.len().to_string())?;
    resp.insert_header("cache-control", "no-store")?;
    resp.insert_header("x-content-type-options", "nosniff")?;
    if let Some(s) = retry_after {
        resp.insert_header("retry-after", s.to_string())?;
    }
    session.set_keepalive(None);
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await?;
    Ok(())
}

fn apply_header_rules_req(h: &mut RequestHeader, rules: &HeaderRules) -> Result<()> {
    for name in &rules.remove {
        h.remove_header(name.as_str());
    }
    for r in &rules.set {
        h.insert_header(r.name.clone(), r.value.as_str())?;
    }
    Ok(())
}

fn apply_header_rules_resp(h: &mut ResponseHeader, rules: &HeaderRules) -> Result<()> {
    for name in &rules.remove {
        h.remove_header(name.as_str());
    }
    for r in &rules.set {
        h.insert_header(r.name.clone(), r.value.as_str())?;
    }
    Ok(())
}

async fn respond_text(session: &mut Session, status: u16, body: String) -> Result<()> {
    let mut resp = ResponseHeader::build(status, Some(4))?;
    resp.insert_header("content-type", "text/plain")?;
    resp.insert_header("content-length", body.len().to_string())?;
    resp.insert_header("cache-control", "no-store")?;
    session.write_response_header(Box::new(resp), false).await?;
    session
        .write_response_body(Some(Bytes::from(body)), true)
        .await?;
    Ok(())
}

fn is_tls(digest: Option<&Digest>) -> bool {
    digest.is_some_and(|d| d.ssl_digest.is_some())
}

impl AmbiProxy {
    /// Answer with the error page for `status` and stop processing.
    async fn finish(&self, session: &mut Session, ctx: &mut Ctx, status: u16) -> Result<bool> {
        ctx.status = status;
        respond_html(session, status, self.state.pages.page(status), None).await?;
        Ok(true)
    }

    async fn too_many(&self, session: &mut Session, ctx: &mut Ctx, retry: u64) -> Result<bool> {
        ctx.status = 429;
        respond_html(session, 429, self.state.pages.page(429), Some(retry)).await?;
        Ok(true)
    }
}

#[async_trait]
impl ProxyHttp for AmbiProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        Ctx::default()
    }

    async fn early_request_filter(
        &self,
        session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        // Slow-client protection for request bodies and responses. Upgraded
        // connections (WebSocket) may stay silent for long, so their reads
        // are not timed; the upstream side still has its own timeouts.
        let cfg = &self.state.cfg;
        let read = if session.is_upgrade_req() {
            None
        } else {
            Some(Duration::from_secs(cfg.client_read_timeout_secs.max(1)))
        };
        session.set_read_timeout(read);
        session.set_write_timeout(Some(Duration::from_secs(
            cfg.client_write_timeout_secs.max(1),
        )));
        Ok(())
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let m = &self.state.metrics;
        ctx.start = Some(Instant::now());
        m.requests_total.fetch_add(1, Relaxed);
        m.active_requests.fetch_add(1, Relaxed);
        ctx.counted_active = true;
        ctx.tls = is_tls(session.digest());
        ctx.client_ip = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|a| a.ip());

        // ACME HTTP-01: answer challenges the control plane is validating,
        // for any host, before routing (an app in maintenance can still
        // renew). Unknown tokens fall through to the application.
        if !ctx.tls
            && let Some(token) = session
                .req_header()
                .uri
                .path()
                .strip_prefix(ACME_CHALLENGE_PREFIX)
            && let Some(key_auth) = self.state.certs.challenge(token)
        {
            ctx.status = 200;
            respond_text(session, 200, key_auth).await?;
            return Ok(true);
        }

        if let Some(peer) = ctx.client_ip {
            let xff = session
                .req_header()
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok());
            let real = self.state.resolve_client(peer, xff);
            ctx.real_ip = Some(real);
            let max = self.state.cfg.max_requests_per_ip;
            if max > 0 {
                if !self.state.in_flight.acquire(real, max) {
                    m.in_flight_limited_total.fetch_add(1, Relaxed);
                    return self.too_many(session, ctx, 1).await;
                }
                ctx.in_flight = true;
            }
        }

        let req = session.req_header();
        // Request smuggling: Pingora's HTTP/1 parser rejects invalid framing
        // and, for CL+TE, drops CL and disables keep-alive (RFC 9112 6.3).
        // Additionally refuse duplicate Content-Length outright.
        if req
            .headers
            .get_all(http::header::CONTENT_LENGTH)
            .iter()
            .count()
            > 1
        {
            return self.finish(session, ctx, 400).await;
        }
        let host = match request_host(req) {
            Ok(Some(h)) => h,
            Ok(None) => {
                m.no_route_total.fetch_add(1, Relaxed);
                return self.finish(session, ctx, 404).await;
            }
            Err(()) => return self.finish(session, ctx, 400).await,
        };
        let path = req.uri.path().to_string();
        let table = self.state.table.load();
        let Some(route) = table.lookup(&host, &path) else {
            m.no_route_total.fetch_add(1, Relaxed);
            ctx.host = host;
            return self.finish(session, ctx, 404).await;
        };
        ctx.host = host;

        if let Some(ip) = ctx.real_ip {
            if !route.admits(ip) {
                m.ip_denied_total.fetch_add(1, Relaxed);
                return self.finish(session, ctx, 403).await;
            }
            let limit = route.config.rate_limit.or(self.state.cfg.rate_limit);
            if let Some(limit) = limit
                && let Err(retry) = self
                    .state
                    .limiter
                    .check(scope_of(&route.config.id), ip, limit)
            {
                m.rate_limited_total.fetch_add(1, Relaxed);
                return self.too_many(session, ctx, retry).await;
            }
        }

        // HTTP -> HTTPS redirect, only once a certificate for this host is
        // actually served (a pending first issuance must not break the
        // site). ACME HTTP-01 paths stay on HTTP.
        if !ctx.tls
            && route.config.redirect_https
            && !path.starts_with(ACME_CHALLENGE_PREFIX)
            && self.state.certs.has_cert(&ctx.host)
        {
            let pq = req.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            let location = format!("https://{}{}", ctx.host, pq);
            let mut resp = ResponseHeader::build(308, Some(3))?;
            resp.insert_header("location", location)?;
            resp.insert_header("content-length", "0")?;
            resp.insert_header("cache-control", "no-store")?;
            session.write_response_header(Box::new(resp), true).await?;
            m.redirects_total.fetch_add(1, Relaxed);
            ctx.status = 308;
            return Ok(true);
        }

        if route.config.maintenance {
            ctx.status = 503;
            respond_html(session, 503, self.state.pages.maintenance(), None).await?;
            return Ok(true);
        }

        if session.is_upgrade_req() && !route.config.websocket_enabled {
            return self.finish(session, ctx, 403).await;
        }

        ctx.body_limit = route
            .config
            .max_body_bytes
            .unwrap_or(self.state.cfg.max_body_bytes);
        let declared = session
            .req_header()
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > ctx.body_limit) {
            m.body_too_large_total.fetch_add(1, Relaxed);
            return self.finish(session, ctx, 413).await;
        }

        ctx.route = Some(route);
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(b) = body {
            ctx.body_seen += b.len() as u64;
            if ctx.body_seen > ctx.body_limit {
                self.state
                    .metrics
                    .body_too_large_total
                    .fetch_add(1, Relaxed);
                return Error::e_explain(HTTPStatus(413), "request body exceeds limit");
            }
        }
        Ok(())
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let route = ctx
            .route
            .clone()
            .ok_or_else(|| Error::explain(HTTPStatus(404), "no route"))?;
        let health = &self.state.health;
        let tried = &ctx.tried;
        let addr = route
            .select_upstream(|a| health.is_healthy(a) && !tried.contains(a))
            .ok_or_else(|| {
                self.state
                    .metrics
                    .no_healthy_upstream_total
                    .fetch_add(1, Relaxed);
                Error::explain(HTTPStatus(503), "no healthy upstream")
            })?;
        ctx.upstream = Some(addr);
        ctx.tried.push(addr);

        let mut peer = HttpPeer::new(addr, false, String::new());
        let o = &mut peer.options;
        o.connection_timeout = Some(Duration::from_millis(
            self.state.cfg.upstream_connect_timeout_ms,
        ));
        o.total_connection_timeout = Some(Duration::from_millis(
            self.state.cfg.upstream_connect_timeout_ms * 2,
        ));
        o.idle_timeout = Some(Duration::from_secs(60));
        o.write_timeout = Some(Duration::from_secs(30));
        // WebSockets / SSE / streaming can legitimately be idle for long.
        let streaming = session.is_upgrade_req()
            || session
                .req_header()
                .headers
                .get(http::header::ACCEPT)
                .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"));
        o.read_timeout = if streaming {
            None
        } else {
            Some(Duration::from_millis(
                self.state.cfg.upstream_read_timeout_ms,
            ))
        };
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // Forwarded headers: only keep client-supplied values from trusted proxies.
        let trusted_peer = ctx.client_ip.is_some_and(|ip| self.state.is_trusted(ip));
        let prior_xff = if trusted_peer {
            session
                .req_header()
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        } else {
            None
        };
        for h in [
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-real-ip",
            "forwarded",
        ] {
            if !trusted_peer || h == "x-forwarded-host" || h == "x-forwarded-port" {
                upstream.remove_header(h);
            }
        }
        upstream.remove_header("proxy-authorization");
        upstream.remove_header("proxy-connection");
        if let Some(ip) = ctx.client_ip {
            let xff = match prior_xff {
                Some(p) if !p.is_empty() => format!("{p}, {ip}"),
                _ => ip.to_string(),
            };
            upstream.insert_header("x-forwarded-for", xff)?;
            if !trusted_peer {
                upstream.insert_header("x-real-ip", ip.to_string())?;
            }
        }
        if !trusted_peer {
            upstream.insert_header("x-forwarded-proto", if ctx.tls { "https" } else { "http" })?;
        }
        upstream.insert_header("x-forwarded-host", ctx.host.as_str())?;
        if let Some(route) = &ctx.route {
            apply_header_rules_req(upstream, &route.config.request_headers)?;
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        _resp: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(a) = ctx.upstream {
            self.state.health.record_success(a);
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        resp: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(route) = &ctx.route {
            apply_header_rules_resp(resp, &route.config.response_headers)?;
        }
        Ok(())
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<Error>,
    ) -> Box<Error> {
        self.state
            .metrics
            .upstream_connect_failures
            .fetch_add(1, Relaxed);
        if let Some(addr) = peer._address.as_inet() {
            self.state.health.record_failure(*addr);
        }
        // Connection never established: safe to retry another upstream.
        let others = ctx
            .route
            .as_ref()
            .is_some_and(|r| r.upstreams.len() > ctx.tried.len());
        if ctx.tried.len() < MAX_TRIES && others {
            e.set_retry(true);
        }
        e
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        let code = match e.etype() {
            HTTPStatus(c) => *c,
            ConnectTimedout | ConnectRefused | ConnectNoRoute | ConnectError => 502,
            ReadTimedout | WriteTimedout => 504,
            _ => match e.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => match e.etype() {
                    WriteError | ReadError | ConnectionClosed => 0,
                    _ => 400,
                },
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };
        if code > 0 {
            ctx.status = code;
            let _ = respond_html(session, code, self.state.pages.page(code), None).await;
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Self::CTX) {
        let m = &self.state.metrics;
        if ctx.counted_active {
            m.active_requests.fetch_sub(1, Relaxed);
        }
        if ctx.in_flight
            && let Some(ip) = ctx.real_ip
        {
            self.state.in_flight.release(ip);
            ctx.in_flight = false;
        }
        let status = session
            .response_written()
            .map(|r| r.status.as_u16())
            .unwrap_or(ctx.status);
        let elapsed = ctx.start.map(|s| s.elapsed()).unwrap_or_default();
        m.observe(status, elapsed);
        let req = session.req_header();
        tracing::info!(
            target: "ambideploy::access",
            client = ?ctx.real_ip.or(ctx.client_ip),
            peer = ?ctx.client_ip,
            method = %req.method,
            host = %ctx.host,
            path = %req.uri.path(),
            status,
            upstream = ?ctx.upstream,
            ms = elapsed.as_millis() as u64,
            tls = ctx.tls,
            error = e.map(|e| e.etype().as_str()),
        );
    }
}

/// Build the Pingora server: HTTP and HTTPS listeners, background route and
/// certificate sync, active health checks and the admin socket.
///
/// The HTTPS listener always runs. Certificates are chosen per connection by
/// SNI from the [`tls::CertStore`]; a name without a certificate fails the
/// handshake. HTTP/2 is offered via ALPN alongside HTTP/1.1.
pub fn build_server(
    state: Arc<ProxyState>,
    sync: Option<sync::SyncConfig>,
    admin: Option<(std::path::PathBuf, String)>,
) -> Server {
    use pingora::server::configuration::ServerConf;
    let conf = ServerConf {
        threads: state.cfg.threads.max(1),
        grace_period_seconds: Some(5),
        graceful_shutdown_timeout_seconds: Some(30),
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    let mut http = pingora::proxy::http_proxy_service_with_name(
        &server.configuration,
        AmbiProxy {
            state: state.clone(),
        },
        "ambideploy-proxy",
    );
    http.set_connection_filter(Arc::new(limits::ConnFilter {
        deny: parse_nets("deny_ips", &state.cfg.deny_ips),
        trusted: state.trusted.clone(),
        rate: state.cfg.connection_rate,
        limiter: RateLimiter::default(),
        metrics: state.metrics.clone(),
    }));
    http.add_tcp(&state.cfg.http_listen.to_string());
    let mut tls = pingora::listeners::tls::TlsSettings::intermediate("", "")
        .expect("TLS settings without files cannot fail");
    tls.set_cert_resolver(Arc::new(tls::SniResolver(state.certs.clone())));
    tls.enable_h2();
    http.add_tls_with_settings(&state.cfg.https_listen.to_string(), None, tls);
    server.add_service(http);

    let bg = BackgroundTasks {
        state: state.clone(),
        sync,
        admin,
    };
    server.add_service(pingora::services::background::background_service(
        "ambideploy-proxy-tasks",
        bg,
    ));
    server
}

struct BackgroundTasks {
    state: Arc<ProxyState>,
    sync: Option<sync::SyncConfig>,
    admin: Option<(std::path::PathBuf, String)>,
}

#[async_trait]
impl pingora::services::background::BackgroundService for BackgroundTasks {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(health::run_active_checks(
            self.state.table.clone(),
            self.state.health.clone(),
            Duration::from_secs(self.state.cfg.health_check_interval_secs.max(1)),
        ));
        if let Some(s) = self.sync.clone() {
            tasks.spawn(sync::run(s.clone(), self.state.clone()));
            tasks.spawn(sync::run_tls(s, self.state.clone()));
        }
        if let Some((p, t)) = self.admin.clone() {
            tasks.spawn(admin::serve(p, self.state.clone(), t));
        }
        let _ = shutdown.changed().await;
        tasks.abort_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_resolution_only_trusts_configured_proxies() {
        let st = ProxyState::new(ProxyConfig {
            trusted_proxies: vec!["10.0.0.0/8".into()],
            ..ProxyConfig::default()
        });
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Untrusted peer: header ignored.
        assert_eq!(
            st.resolve_client(ip("1.1.1.1"), Some("6.6.6.6")),
            ip("1.1.1.1")
        );
        // Trusted peer: right-most untrusted entry, spoofed left part ignored.
        assert_eq!(
            st.resolve_client(ip("10.0.0.1"), Some("6.6.6.6, 2.2.2.2, 10.0.0.9")),
            ip("2.2.2.2")
        );
        assert_eq!(st.resolve_client(ip("10.0.0.1"), None), ip("10.0.0.1"));
        assert_eq!(
            st.resolve_client(ip("10.0.0.1"), Some("garbage, 10.0.0.2")),
            ip("10.0.0.2")
        );
        assert_eq!(
            st.resolve_client(ip("10.0.0.1"), Some("nope")),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn host_extraction() {
        let mut r = RequestHeader::build("GET", b"/", None).unwrap();
        r.insert_header("host", "App.Example.com:8080").unwrap();
        assert_eq!(
            request_host(&r).unwrap().as_deref(),
            Some("app.example.com")
        );
        r.append_header("host", "evil.com").unwrap();
        assert!(request_host(&r).is_err());
        let mut r = RequestHeader::build("GET", b"/", None).unwrap();
        r.set_uri(http::Uri::from_static("http://a.example.com/x"));
        assert_eq!(request_host(&r).unwrap().as_deref(), Some("a.example.com"));
        r.insert_header("host", "b.example.com").unwrap();
        assert!(
            request_host(&r).is_err(),
            "absolute-form authority must match Host"
        );
    }
}
