//! Per-client limits on the proxy hot path: token-bucket rate limits,
//! in-flight request counts and the accept-time connection filter.
//!
//! State is sharded behind short-held mutexes and bounded: each shard keeps
//! at most [`SHARD_CAPACITY`] clients. A full shard drops entries idle for a
//! minute (at most one sweep per second), then evicts an arbitrary entry.
//! Memory and per-request work therefore stay bounded under
//! address-spraying floods, at the price of occasionally forgetting a
//! client's history.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use async_trait::async_trait;

use ambideploy_core::ipnet::{IpNet, client_key};
use ambideploy_core::routing::RateLimit;

use crate::metrics::Metrics;

const SHARDS: usize = 32;
pub const SHARD_CAPACITY: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Token buckets keyed by (scope, client). `scope` separates routes so that
/// one route's limit does not consume another's.
#[derive(Debug)]
pub struct RateLimiter {
    shards: Vec<Mutex<Shard>>,
}

#[derive(Debug)]
struct Shard {
    map: HashMap<(u64, IpAddr), Bucket>,
    last_sweep: Option<Instant>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS)
                .map(|_| {
                    Mutex::new(Shard {
                        map: HashMap::new(),
                        last_sweep: None,
                    })
                })
                .collect(),
        }
    }
}

fn shard_of<K: Hash>(k: &K) -> usize {
    let mut h = DefaultHasher::new();
    k.hash(&mut h);
    (h.finish() as usize) % SHARDS
}

pub fn scope_of(s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

impl RateLimiter {
    /// Take one token. Returns `Err(retry_after_secs)` when limited.
    pub fn check(&self, scope: u64, ip: IpAddr, limit: RateLimit) -> Result<(), u64> {
        self.check_at(scope, ip, limit, Instant::now())
    }

    fn check_at(&self, scope: u64, ip: IpAddr, limit: RateLimit, now: Instant) -> Result<(), u64> {
        let key = (scope, client_key(ip));
        let rate = f64::from(limit.requests_per_second.max(1));
        let burst = f64::from(limit.burst.max(1));
        let mut guard = self.shards[shard_of(&key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let shard = &mut *guard;
        if !shard.map.contains_key(&key) && shard.map.len() >= SHARD_CAPACITY {
            let sweep = shard
                .last_sweep
                .is_none_or(|t| now.saturating_duration_since(t).as_secs() >= 1);
            if sweep {
                shard.last_sweep = Some(now);
                shard
                    .map
                    .retain(|_, b| now.saturating_duration_since(b.last).as_secs() < 60);
            }
            if shard.map.len() >= SHARD_CAPACITY
                && let Some(k) = shard.map.keys().next().copied()
            {
                shard.map.remove(&k);
            }
        }
        let b = shard.map.entry(key).or_insert(Bucket {
            tokens: burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * rate).min(burst);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - b.tokens) / rate).ceil().max(1.0) as u64)
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap().map.len())
            .sum()
    }
}

/// In-flight requests per client.
#[derive(Debug)]
pub struct InFlight {
    shards: Vec<Mutex<HashMap<IpAddr, u32>>>,
}

impl Default for InFlight {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
        }
    }
}

impl InFlight {
    /// Count a request if the client is under `max`. A request admitted
    /// here must be released with [`InFlight::release`].
    pub fn acquire(&self, ip: IpAddr, max: u32) -> bool {
        let key = client_key(ip);
        let mut shard = self.shards[shard_of(&key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !shard.contains_key(&key) && shard.len() >= SHARD_CAPACITY {
            // Every entry is an in-flight request; refuse rather than forget
            // counts (an evicted client would get a fresh budget).
            return false;
        }
        let n = shard.entry(key).or_insert(0);
        if *n >= max {
            return false;
        }
        *n += 1;
        true
    }

    pub fn release(&self, ip: IpAddr) {
        let key = client_key(ip);
        let mut shard = self.shards[shard_of(&key)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(n) = shard.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                shard.remove(&key);
            }
        }
    }

    #[cfg(test)]
    fn count(&self, ip: IpAddr) -> u32 {
        let key = client_key(ip);
        self.shards[shard_of(&key)]
            .lock()
            .unwrap()
            .get(&key)
            .copied()
            .unwrap_or(0)
    }
}

/// Accept-time filter: deny list and per-client connection rate. Runs
/// before the TLS handshake, so refused clients cost no crypto.
#[derive(Debug)]
pub struct ConnFilter {
    pub deny: Vec<IpNet>,
    pub trusted: Vec<IpNet>,
    pub rate: Option<RateLimit>,
    pub limiter: RateLimiter,
    pub metrics: Arc<Metrics>,
}

const CONN_SCOPE: u64 = 0;

impl ConnFilter {
    pub fn accepts(&self, ip: IpAddr) -> bool {
        if self.deny.iter().any(|n| n.contains(ip)) {
            self.metrics.connections_denied_total.fetch_add(1, Relaxed);
            return false;
        }
        if let Some(rate) = self.rate
            && !self.trusted.iter().any(|n| n.contains(ip))
            && self.limiter.check(CONN_SCOPE, ip, rate).is_err()
        {
            self.metrics
                .connections_rate_limited_total
                .fetch_add(1, Relaxed);
            return false;
        }
        true
    }
}

#[async_trait]
impl pingora::listeners::ConnectionFilter for ConnFilter {
    async fn should_accept(&self, addr: Option<&SocketAddr>) -> bool {
        match addr {
            Some(a) => self.accepts(a.ip()),
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn token_bucket_refills_at_rate() {
        let l = RateLimiter::default();
        let lim = RateLimit {
            requests_per_second: 2,
            burst: 3,
        };
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(l.check_at(1, ip("1.2.3.4"), lim, t0).is_ok());
        }
        assert_eq!(l.check_at(1, ip("1.2.3.4"), lim, t0), Err(1));
        // Other clients and other scopes are independent.
        assert!(l.check_at(1, ip("1.2.3.5"), lim, t0).is_ok());
        assert!(l.check_at(2, ip("1.2.3.4"), lim, t0).is_ok());
        // Half a second refills one token.
        let t1 = t0 + Duration::from_millis(500);
        assert!(l.check_at(1, ip("1.2.3.4"), lim, t1).is_ok());
        assert!(l.check_at(1, ip("1.2.3.4"), lim, t1).is_err());
        // IPv6 addresses in one /64 share a bucket.
        let one = RateLimit {
            requests_per_second: 1,
            burst: 1,
        };
        assert!(l.check_at(3, ip("2001:db8::1"), one, t0).is_ok());
        assert!(l.check_at(3, ip("2001:db8::2"), one, t0).is_err());
    }

    #[test]
    fn memory_is_bounded_under_address_spraying() {
        let l = RateLimiter::default();
        let lim = RateLimit {
            requests_per_second: 1,
            burst: 1,
        };
        let t0 = Instant::now();
        for i in 0..(SHARDS * SHARD_CAPACITY * 2) as u32 {
            let _ = l.check_at(1, IpAddr::V4(i.into()), lim, t0);
        }
        assert!(l.len() <= SHARDS * SHARD_CAPACITY);
    }

    #[test]
    fn in_flight_counts_and_releases() {
        let f = InFlight::default();
        let a = ip("10.0.0.1");
        assert!(f.acquire(a, 2));
        assert!(f.acquire(a, 2));
        assert!(!f.acquire(a, 2));
        assert!(f.acquire(ip("10.0.0.2"), 2));
        f.release(a);
        assert_eq!(f.count(a), 1);
        assert!(f.acquire(a, 2));
        f.release(a);
        f.release(a);
        assert_eq!(f.count(a), 0);
        f.release(a); // extra release is harmless
        assert_eq!(f.count(a), 0);
    }

    #[test]
    fn connection_filter_denies_and_limits_but_exempts_trusted() {
        let f = ConnFilter {
            deny: vec![IpNet::parse("192.0.2.0/24").unwrap()],
            trusted: vec![IpNet::parse("10.9.9.9").unwrap()],
            rate: Some(RateLimit {
                requests_per_second: 1,
                burst: 2,
            }),
            limiter: RateLimiter::default(),
            metrics: Arc::new(Metrics::default()),
        };
        assert!(!f.accepts(ip("192.0.2.7")));
        assert!(f.accepts(ip("198.51.100.1")));
        assert!(f.accepts(ip("198.51.100.1")));
        assert!(!f.accepts(ip("198.51.100.1")));
        for _ in 0..10 {
            assert!(f.accepts(ip("10.9.9.9")));
        }
        assert_eq!(f.metrics.connections_denied_total.load(Relaxed), 1);
        assert_eq!(f.metrics.connections_rate_limited_total.load(Relaxed), 1);
    }
}
