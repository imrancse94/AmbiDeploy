//! What a remote server's proxy is given, and what it has applied.
//!
//! Each server gets only the routes of its own applications and only the
//! certificates (with private keys) those routes need. The version sent to
//! its proxy is a hash of the content, so any change is noticed and the
//! proxy's next request confirms what it applied.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::watch;

use ambideploy_core::routing::RouteSnapshot;
use ambideploy_core::tls::TlsSnapshot;

use crate::error::ApiError;
use crate::state::AppState;

const PROXY_GONE: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Server {
    routes_applied: u64,
    tls_offered: (u64, HashSet<String>),
    challenges_applied: HashSet<String>,
    last_seen: Option<Instant>,
}

#[derive(Clone)]
pub struct Edges {
    servers: Arc<Mutex<HashMap<String, Server>>>,
    changed: watch::Sender<u64>,
}

impl Default for Edges {
    fn default() -> Self {
        Self {
            servers: Arc::default(),
            changed: watch::channel(0).0,
        }
    }
}

impl Edges {
    fn with<T>(&self, id: &str, f: impl FnOnce(&mut Server) -> T) -> T {
        let mut all = self.servers.lock().unwrap_or_else(|e| e.into_inner());
        f(all.entry(id.to_string()).or_default())
    }

    fn notify(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Servers whose proxy has asked for configuration recently.
    pub fn live(&self) -> Vec<String> {
        self.servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, s)| s.last_seen.is_some_and(|t| t.elapsed() < PROXY_GONE))
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn forget(&self, id: &str) {
        self.servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    async fn wait(&self, id: &str, timeout: Duration, done: impl Fn(&Server) -> bool) -> bool {
        let mut rx = self.changed.subscribe();
        tokio::time::timeout(timeout, async {
            while !self.with(id, |s| done(s)) {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .is_ok()
    }

    pub async fn wait_routes(&self, id: &str, version: u64, timeout: Duration) -> bool {
        self.wait(id, timeout, |s| s.routes_applied == version)
            .await
    }

    pub async fn wait_challenge(&self, id: &str, token: &str, timeout: Duration) -> bool {
        self.wait(id, timeout, |s| s.challenges_applied.contains(token))
            .await
    }
}

/// A non-zero number identifying this content.
fn content_version(content: &impl Serialize) -> u64 {
    let hash = ambideploy_security::sha256_hex(&serde_json::to_vec(content).unwrap_or_default());
    u64::from_str_radix(&hash[..15], 16).unwrap_or(0).max(1)
}

pub async fn routes(st: &AppState, server: &str) -> Result<RouteSnapshot, ApiError> {
    let routes = st.db.desired_routes(Some(server)).await?;
    Ok(RouteSnapshot {
        version: content_version(&routes),
        routes,
    })
}

fn covers(certificate_name: &str, host: &str) -> bool {
    certificate_name.eq_ignore_ascii_case(host)
        || certificate_name.strip_prefix("*.").is_some_and(|base| {
            host.split_once('.')
                .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(base))
        })
}

async fn tls(st: &AppState, server: &str) -> Result<TlsSnapshot, ApiError> {
    let hosts: Vec<String> = st
        .db
        .desired_routes(Some(server))
        .await?
        .into_iter()
        .filter(|r| r.ssl_enabled && r.enabled)
        .map(|r| r.domain)
        .collect();
    let mut snap = crate::tls::snapshot(st).await?;
    snap.certificates
        .retain(|c| c.names.iter().any(|n| hosts.iter().any(|h| covers(n, h))));
    // A server with no HTTPS domain has no business answering challenges.
    if hosts.is_empty() {
        snap.challenges.clear();
    }
    let certs: Vec<(&str, i64)> = snap
        .certificates
        .iter()
        .map(|c| (c.id.as_str(), c.not_after))
        .collect();
    let challenges: Vec<&str> = snap.challenges.iter().map(|c| c.token.as_str()).collect();
    snap.generation = content_version(&(certs, challenges));
    Ok(snap)
}

/// Long-poll answer: the routes, once they differ from what the proxy has.
pub async fn poll_routes(
    st: &AppState,
    server: &str,
    after: u64,
    wait: Duration,
) -> Result<Option<RouteSnapshot>, ApiError> {
    st.edges.with(server, |s| {
        s.routes_applied = after;
        s.last_seen = Some(Instant::now());
    });
    st.edges.notify();
    let mut changed = st.routes_changed.subscribe();
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        changed.mark_unchanged();
        let snap = routes(st, server).await?;
        if snap.version != after {
            return Ok(Some(snap));
        }
        if tokio::time::timeout_at(deadline, changed.changed())
            .await
            .is_err()
        {
            return Ok(None);
        }
    }
}

/// Long-poll answer for certificates and HTTP-01 challenges.
pub async fn poll_tls(
    st: &AppState,
    server: &str,
    after: u64,
    wait: Duration,
) -> Result<Option<TlsSnapshot>, ApiError> {
    st.edges.with(server, |s| {
        if s.tls_offered.0 == after {
            s.challenges_applied = s.tls_offered.1.clone();
        }
        s.last_seen = Some(Instant::now());
    });
    st.edges.notify();
    let mut certs = st.tls.generation.subscribe();
    let mut routes = st.routes_changed.subscribe();
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        certs.mark_unchanged();
        routes.mark_unchanged();
        let snap = tls(st, server).await?;
        if snap.generation != after {
            let tokens = snap.challenges.iter().map(|c| c.token.clone()).collect();
            st.edges
                .with(server, |s| s.tls_offered = (snap.generation, tokens));
            return Ok(Some(snap));
        }
        let change = async {
            tokio::select! {
                r = certs.changed() => r,
                r = routes.changed() => r,
            }
        };
        if tokio::time::timeout_at(deadline, change).await.is_err() {
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::covers;

    #[test]
    fn certificate_names() {
        assert!(covers("a.example.com", "A.example.com"));
        assert!(covers("*.example.com", "a.example.com"));
        assert!(covers("*.example.com", "*.example.com"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("a.example.com", "b.example.com"));
    }
}
