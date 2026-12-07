//! Route synchronization from the control plane.
//!
//! The proxy long-polls `GET /internal/v1/routes?after=<version>` on the
//! core's internal Unix socket. Each received snapshot is validated by
//! building a new routing table; only a valid table is activated and written
//! to a local cache, so the proxy can serve the last known good routes after
//! a restart even while the control plane is down.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use ambideploy_core::ipc;
use ambideploy_core::routing::RouteSnapshot;
use ambideploy_core::tls::TlsSnapshot;

use crate::ProxyState;

#[derive(Debug, Clone)]
pub struct SyncConfig {
    pub socket: PathBuf,
    pub token: String,
    /// Last-known-good cache file, e.g. /opt/ambideploy/proxy/routes.json
    pub cache_file: PathBuf,
    /// Last-known-good certificates (contains private keys; mode 0600),
    /// e.g. /opt/ambideploy/proxy/tls.json
    pub tls_cache_file: PathBuf,
}

/// Apply a snapshot. Returns false (and keeps the current table) if invalid.
pub fn apply(state: &ProxyState, snap: &RouteSnapshot) -> bool {
    match state.table.apply(snap) {
        Ok(v) => {
            state.metrics.route_version.store(v, Relaxed);
            tracing::info!(
                version = v,
                routes = snap.routes.len(),
                "routing table activated"
            );
            true
        }
        Err(e) => {
            state.metrics.route_update_failures.fetch_add(1, Relaxed);
            tracing::error!(version = snap.version, error = %e, "rejected routing update; keeping last known good");
            false
        }
    }
}

pub fn load_cache(state: &ProxyState, file: &std::path::Path) {
    match std::fs::read(file) {
        Ok(b) => match serde_json::from_slice::<RouteSnapshot>(&b) {
            Ok(s) => {
                apply(state, &s);
            }
            Err(e) => tracing::warn!(error = %e, "ignoring unreadable route cache"),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "cannot read route cache"),
    }
}

fn write_cache(file: &std::path::Path, snap: &RouteSnapshot) {
    let Some(dir) = file.parent() else { return };
    let tmp = dir.join(".routes.json.tmp");
    let res = std::fs::create_dir_all(dir)
        .and_then(|_| std::fs::write(&tmp, serde_json::to_vec(snap).unwrap_or_default()))
        .and_then(|_| std::fs::rename(&tmp, file));
    if let Err(e) = res {
        tracing::warn!(error = %e, "cannot write route cache");
    }
}

pub async fn run(cfg: SyncConfig, state: Arc<ProxyState>) {
    load_cache(&state, &cfg.cache_file);
    let mut backoff = Duration::from_millis(500);
    // Warn on the first failure and then at most once a minute, so a broken
    // control-plane link is visible without flooding the log.
    let mut last_warn: Option<std::time::Instant> = None;
    let mut warn_due = move || {
        let due = last_warn.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
        if due {
            last_warn = Some(std::time::Instant::now());
        }
        due
    };
    loop {
        let after = state.table.version();
        let path = format!("/internal/v1/routes?after={after}&wait=25");
        match ipc::request(
            &cfg.socket,
            "GET",
            &path,
            &cfg.token,
            None,
            Duration::from_secs(35),
        )
        .await
        {
            Ok(r) if r.status == 200 => {
                backoff = Duration::from_millis(500);
                match serde_json::from_slice::<RouteSnapshot>(&r.body) {
                    Ok(snap) => {
                        if snap.version != after && apply(&state, &snap) {
                            write_cache(&cfg.cache_file, &snap);
                        }
                    }
                    Err(e) => {
                        state.metrics.route_update_failures.fetch_add(1, Relaxed);
                        tracing::error!(error = %e, "malformed route snapshot");
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
            Ok(r) if r.status == 204 => {
                backoff = Duration::from_millis(500);
            }
            Ok(r) => {
                if warn_due() {
                    tracing::warn!(status = r.status, "route sync rejected by control plane");
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
            Err(e) => {
                if warn_due() {
                    tracing::warn!(socket = %cfg.socket.display(), error = %e, "control plane unreachable; serving last known good routes");
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

// ------------------------------------------------------------------ TLS

pub fn load_tls_cache(state: &ProxyState, file: &std::path::Path) {
    match std::fs::read(file) {
        Ok(b) => match serde_json::from_slice::<TlsSnapshot>(&b) {
            Ok(s) => state.certs.apply(&s),
            Err(e) => tracing::warn!(error = %e, "ignoring unreadable TLS cache"),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "cannot read TLS cache"),
    }
}

/// Persist certificates (not challenges, which are short-lived) so HTTPS
/// keeps working after a proxy restart while the control plane is down.
fn write_tls_cache(file: &std::path::Path, snap: &TlsSnapshot) {
    let Some(dir) = file.parent() else { return };
    let cached = TlsSnapshot {
        generation: snap.generation,
        certificates: snap.certificates.clone(),
        challenges: Vec::new(),
    };
    let tmp = dir.join(".tls.json.tmp");
    let res = (|| -> std::io::Result<()> {
        use std::io::Write;
        std::fs::create_dir_all(dir)?;
        let _ = std::fs::remove_file(&tmp);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&serde_json::to_vec(&cached).unwrap_or_default())?;
        f.sync_all()?;
        std::fs::rename(&tmp, file)
    })();
    if let Err(e) = res {
        tracing::warn!(error = %e, "cannot write TLS cache");
    }
}

/// Long-poll the control plane for certificate and challenge changes.
pub async fn run_tls(cfg: SyncConfig, state: Arc<ProxyState>) {
    let mut backoff = Duration::from_millis(500);
    let mut last_cached: Option<Vec<ambideploy_core::tls::TlsCertificate>> = None;
    loop {
        let after = state.certs.generation();
        let path = format!("/internal/v1/tls?after={after}&wait=25");
        match ipc::request(
            &cfg.socket,
            "GET",
            &path,
            &cfg.token,
            None,
            Duration::from_secs(35),
        )
        .await
        {
            Ok(r) if r.status == 200 => {
                backoff = Duration::from_millis(500);
                match serde_json::from_slice::<TlsSnapshot>(&r.body) {
                    Ok(snap) => {
                        state.certs.apply(&snap);
                        // Challenges change often; rewrite the cache only
                        // when the certificates themselves changed.
                        if last_cached.as_ref() != Some(&snap.certificates) {
                            write_tls_cache(&cfg.tls_cache_file, &snap);
                            last_cached = Some(snap.certificates);
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "malformed TLS snapshot");
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
            Ok(r) if r.status == 204 => backoff = Duration::from_millis(500),
            Ok(_) | Err(_) => {
                // The route sync loop already reports an unreachable or
                // refusing control plane; just back off.
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}
