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
        let routes = self.db.desired_routes().await?;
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
        Ok(snap.version)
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
