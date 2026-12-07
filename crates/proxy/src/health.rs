//! Upstream health tracking.
//!
//! Hot path reads (`is_healthy`) are lock-free via `ArcSwap`. Writes happen
//! only on failures/recoveries and copy the small unhealthy set.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use ambideploy_core::routing::SharedRoutingTable;

#[derive(Debug)]
pub struct HealthState {
    unhealthy: ArcSwap<HashSet<SocketAddr>>,
    failures: Mutex<HashMap<SocketAddr, u32>>,
    any_failures: AtomicBool,
    threshold: u32,
}

impl HealthState {
    pub fn new(threshold: u32) -> Self {
        Self {
            unhealthy: ArcSwap::from_pointee(HashSet::new()),
            failures: Mutex::new(HashMap::new()),
            any_failures: AtomicBool::new(false),
            threshold: threshold.max(1),
        }
    }

    #[inline]
    pub fn is_healthy(&self, addr: &SocketAddr) -> bool {
        !self.unhealthy.load().contains(addr)
    }

    pub fn unhealthy_set(&self) -> Arc<HashSet<SocketAddr>> {
        self.unhealthy.load_full()
    }

    /// Passive or active failure. Marks unhealthy after `threshold`
    /// consecutive failures.
    pub fn record_failure(&self, addr: SocketAddr) {
        let mut f = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        let c = f.entry(addr).or_insert(0);
        *c += 1;
        self.any_failures.store(true, Ordering::Relaxed);
        if *c >= self.threshold && self.is_healthy(&addr) {
            tracing::warn!(upstream = %addr, failures = *c, "upstream marked unhealthy");
            self.unhealthy.rcu(|s| {
                let mut n = (**s).clone();
                n.insert(addr);
                n
            });
        }
    }

    /// Clears failure state. Cheap no-op when nothing has ever failed.
    pub fn record_success(&self, addr: SocketAddr) {
        if !self.any_failures.load(Ordering::Relaxed) {
            return;
        }
        let mut f = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        if f.remove(&addr).is_some() || !self.is_healthy(&addr) {
            if !self.is_healthy(&addr) {
                tracing::info!(upstream = %addr, "upstream recovered");
            }
            self.unhealthy.rcu(|s| {
                let mut n = (**s).clone();
                n.remove(&addr);
                n
            });
        }
        if f.is_empty() && self.unhealthy.load().is_empty() {
            self.any_failures.store(false, Ordering::Relaxed);
        }
    }

    /// Drop state for upstreams that are no longer routed.
    pub fn retain(&self, live: &HashSet<SocketAddr>) {
        let mut f = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        f.retain(|a, _| live.contains(a));
        if self.unhealthy.load().iter().any(|a| !live.contains(a)) {
            self.unhealthy.rcu(|s| s.iter().filter(|a| live.contains(a)).copied().collect::<HashSet<_>>());
        }
    }
}

/// One active probe. With a path: HTTP/1.1 GET, healthy on 2xx/3xx.
/// Without: TCP connect.
pub async fn probe(addr: SocketAddr, host: &str, path: Option<&str>, timeout: Duration) -> bool {
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        let Some(path) = path else { return Some(true) };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: AmbiDeploy-HealthCheck/1\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.ok()?;
        let mut buf = [0u8; 64];
        let mut n = 0;
        while n < 12 {
            let r = stream.read(&mut buf[n..]).await.ok()?;
            if r == 0 {
                break;
            }
            n += r;
        }
        let line = std::str::from_utf8(&buf[..n]).ok()?;
        let code: u16 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some((200..400).contains(&code))
    };
    matches!(tokio::time::timeout(timeout, fut).await, Ok(Some(true)))
}

/// Periodically probe every routed upstream.
pub async fn run_active_checks(table: SharedRoutingTable, health: Arc<HealthState>, interval: Duration) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let t = table.load();
        // (addr) -> (host, path) ; one probe per upstream per round.
        let mut targets: HashMap<SocketAddr, (String, Option<String>)> = HashMap::new();
        for route in t.all_routes() {
            let host = route.config.domain.trim_start_matches("*.").to_string();
            for a in &route.upstreams {
                targets
                    .entry(*a)
                    .or_insert_with(|| (host.clone(), route.config.health_check_path.clone()));
            }
        }
        health.retain(&targets.keys().copied().collect());
        let started = Instant::now();
        let mut set = tokio::task::JoinSet::new();
        let sem = Arc::new(tokio::sync::Semaphore::new(16));
        for (addr, (host, path)) in targets {
            let h = health.clone();
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                if probe(addr, &host, path.as_deref(), Duration::from_secs(3)).await {
                    h.record_success(addr);
                } else {
                    h.record_failure(addr);
                }
            });
        }
        while set.join_next().await.is_some() {}
        tracing::trace!(elapsed_ms = started.elapsed().as_millis() as u64, "health round done");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_and_recovery() {
        let h = HealthState::new(2);
        let a: SocketAddr = "10.0.0.1:80".parse().unwrap();
        assert!(h.is_healthy(&a));
        h.record_failure(a);
        assert!(h.is_healthy(&a));
        h.record_failure(a);
        assert!(!h.is_healthy(&a));
        h.record_success(a);
        assert!(h.is_healthy(&a));
        h.record_failure(a);
        assert!(h.is_healthy(&a), "consecutive counter reset on success");
    }

    #[tokio::test]
    async fn http_probe() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            for code in ["200 OK", "500 Internal Server Error"] {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                s.write_all(format!("HTTP/1.1 {code}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            }
        });
        assert!(probe(addr, "x", Some("/health"), Duration::from_secs(2)).await);
        assert!(!probe(addr, "x", Some("/health"), Duration::from_secs(2)).await);
        // closed port
        assert!(!probe("127.0.0.1:1".parse().unwrap(), "x", None, Duration::from_secs(1)).await);
    }
}
