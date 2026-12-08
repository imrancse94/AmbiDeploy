use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::{Notify, watch};

use ambideploy_core::config::Config;
use ambideploy_core::routing::{RoutingTable, UpstreamPolicy};
use ambideploy_database::Db;
use ambideploy_security::SecretBox;

use crate::error::{ApiError, ApiResult};
use crate::worker_client::WorkerClient;

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

pub struct Inner {
    pub db: Db,
    pub cfg: Config,
    pub secrets: SecretBox,
    pub worker: WorkerClient,
    /// Work queued for remote agents.
    pub agents: crate::tunnel::Hub,
    /// Remote servers' proxies.
    pub edges: crate::edge::Edges,
    /// Bumped whenever routes may have changed.
    pub routes_changed: watch::Sender<u64>,
    /// Latest persisted route snapshot version.
    pub routes_tx: watch::Sender<u64>,
    /// Highest version the proxy has fetched (acknowledgement for switching).
    pub proxy_seen: watch::Sender<u64>,
    /// Wakes the deployment engine when a job is enqueued.
    pub engine_wake: Notify,
    /// Proxy admin socket + token for status/metrics.
    pub proxy_admin: Option<(PathBuf, String)>,
    /// Set `Secure` on cookies (dashboard served over HTTPS).
    pub secure_cookies: bool,
    /// Upper bound on how long to wait between deployment stages that drain.
    pub max_drain_secs: u64,
    /// Certificates and ACME challenges published to the proxy.
    pub tls: crate::tls::TlsHub,
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    /// Rebuild the desired route set from SQLite, validate it exactly as the
    /// proxy will, persist a new version if it changed and notify the proxy.
    pub async fn publish_routes(&self) -> ApiResult<u64> {
        let mut routes = self.db.desired_routes(None).await?;
        if let Some(r) = self.system_route() {
            routes.push(r);
        }
        let snapshot_probe = ambideploy_core::routing::RouteSnapshot {
            version: 0,
            routes: routes.clone(),
        };
        RoutingTable::build(
            &snapshot_probe,
            UpstreamPolicy {
                allow_loopback: self.cfg.proxy.allow_loopback_upstreams,
            },
        )
        .map_err(|e| ApiError::Conflict(format!("route validation failed: {e}")))?;
        let snap = self.db.store_route_snapshot(routes).await?;
        self.routes_tx.send_if_modified(|v| {
            if *v != snap.version {
                *v = snap.version;
                true
            } else {
                false
            }
        });
        // Remote servers' routes are not in the local snapshot.
        self.routes_changed.send_modify(|n| *n = n.wrapping_add(1));
        Ok(snap.version)
    }

    /// The control plane's own public route (`core.public_domain`): webhooks
    /// only, or the whole dashboard when `core.public_dashboard` is set.
    pub fn system_route(&self) -> Option<ambideploy_core::routing::RouteConfig> {
        let domain = self.cfg.core.public_domain.as_deref()?;
        let pattern = ambideploy_core::domain::HostPattern::parse(domain).ok()?;
        let mut ip = self.cfg.core.listen.ip();
        if ip.is_unspecified() {
            ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        }
        let full = self.cfg.core.public_dashboard;
        Some(ambideploy_core::routing::RouteConfig {
            id: "system-control-plane".into(),
            domain: pattern.as_string(),
            path_prefix: if full {
                "/".into()
            } else {
                "/api/v1/webhooks".into()
            },
            application_id: None,
            upstreams: vec![ambideploy_core::routing::UpstreamConfig {
                host: ip.to_string(),
                port: self.cfg.core.listen.port(),
                weight: 100,
            }],
            lb_policy: Default::default(),
            ssl_enabled: true,
            // Webhook senders do not follow redirects.
            redirect_https: full,
            websocket_enabled: full,
            health_check_path: Some("/api/v1/health".into()),
            priority: 0,
            enabled: true,
            maintenance: false,
            max_body_bytes: Some(5 * 1024 * 1024),
            rate_limit: None,
            ip_allow: Vec::new(),
            ip_deny: Vec::new(),
            request_headers: Default::default(),
            response_headers: Default::default(),
        })
    }

    /// Names that need certificates: enabled HTTPS domains plus the
    /// control plane's public domain.
    pub async fn tls_names(&self) -> ApiResult<Vec<String>> {
        let mut names = self.db.tls_names().await?;
        if let Some(r) = self.system_route()
            && !names.contains(&r.domain)
        {
            names.push(r.domain);
            names.sort();
        }
        Ok(names)
    }

    /// Wait until the proxy has fetched at least `version` (or timeout).
    /// Returns whether it was acknowledged.
    pub async fn wait_proxy_ack(&self, version: u64, timeout: std::time::Duration) -> bool {
        let mut rx = self.proxy_seen.subscribe();
        tokio::time::timeout(timeout, rx.wait_for(|v| *v >= version))
            .await
            .is_ok_and(|r| r.is_ok())
    }
}

impl AppState {
    /// The worker that runs this application's containers.
    pub fn worker_for(&self, app: &ambideploy_database::Application) -> WorkerClient {
        match &app.server_id {
            Some(server) => self.worker.remote(self.agents.clone(), server),
            None => self.worker.clone(),
        }
    }
}
