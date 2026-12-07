//! Lock-free proxy counters rendered in Prometheus text format.

use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

const BUCKETS_MS: [u64; 11] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000];

#[derive(Debug, Default)]
pub struct Metrics {
    pub requests_total: AtomicU64,
    pub active_requests: AtomicI64,
    pub status_class: [AtomicU64; 5], // 1xx..5xx
    pub no_route_total: AtomicU64,
    pub upstream_connect_failures: AtomicU64,
    pub no_healthy_upstream_total: AtomicU64,
    pub body_too_large_total: AtomicU64,
    pub redirects_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub in_flight_limited_total: AtomicU64,
    pub ip_denied_total: AtomicU64,
    pub connections_denied_total: AtomicU64,
    pub connections_rate_limited_total: AtomicU64,
    latency_buckets: [AtomicU64; BUCKETS_MS.len()],
    latency_count: AtomicU64,
    latency_sum_us: AtomicU64,
    pub route_version: AtomicU64,
    pub route_update_failures: AtomicU64,
}

impl Metrics {
    pub fn observe(&self, status: u16, elapsed: Duration) {
        if (100..600).contains(&status) {
            self.status_class[(status / 100 - 1) as usize].fetch_add(1, Relaxed);
        }
        let ms = elapsed.as_millis() as u64;
        for (i, b) in BUCKETS_MS.iter().enumerate() {
            if ms <= *b {
                self.latency_buckets[i].fetch_add(1, Relaxed);
            }
        }
        self.latency_count.fetch_add(1, Relaxed);
        self.latency_sum_us
            .fetch_add(elapsed.as_micros() as u64, Relaxed);
    }

    pub fn render(&self, routes: usize, unhealthy: usize) -> String {
        let mut s = String::with_capacity(2048);
        let c = |s: &mut String, name: &str, help: &str, kind: &str, v: String| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}");
        };
        c(
            &mut s,
            "ambideploy_proxy_requests_total",
            "Requests received.",
            "counter",
            self.requests_total.load(Relaxed).to_string(),
        );
        c(
            &mut s,
            "ambideploy_proxy_active_requests",
            "In-flight requests.",
            "gauge",
            self.active_requests.load(Relaxed).to_string(),
        );
        let _ = writeln!(
            s,
            "# HELP ambideploy_proxy_responses_total Responses by status class.\n# TYPE ambideploy_proxy_responses_total counter"
        );
        for (i, v) in self.status_class.iter().enumerate() {
            let _ = writeln!(
                s,
                "ambideploy_proxy_responses_total{{class=\"{}xx\"}} {}",
                i + 1,
                v.load(Relaxed)
            );
        }
        c(
            &mut s,
            "ambideploy_proxy_no_route_total",
            "Requests for unknown hosts.",
            "counter",
            self.no_route_total.load(Relaxed).to_string(),
        );
        c(
            &mut s,
            "ambideploy_proxy_upstream_connect_failures_total",
            "Upstream connection failures.",
            "counter",
            self.upstream_connect_failures.load(Relaxed).to_string(),
        );
        c(
            &mut s,
            "ambideploy_proxy_no_healthy_upstream_total",
            "Requests answered 503 because no upstream was healthy.",
            "counter",
            self.no_healthy_upstream_total.load(Relaxed).to_string(),
        );
        c(
            &mut s,
            "ambideploy_proxy_body_too_large_total",
            "Requests rejected with 413.",
            "counter",
            self.body_too_large_total.load(Relaxed).to_string(),
        );
        c(
            &mut s,
            "ambideploy_proxy_redirects_total",
            "HTTP to HTTPS redirects.",
            "counter",
            self.redirects_total.load(Relaxed).to_string(),
        );
        for (name, help, v) in [
            (
                "ambideploy_proxy_rate_limited_total",
                "Requests answered 429 by a route or default rate limit.",
                &self.rate_limited_total,
            ),
            (
                "ambideploy_proxy_in_flight_limited_total",
                "Requests answered 429 because the client had too many in flight.",
                &self.in_flight_limited_total,
            ),
            (
                "ambideploy_proxy_ip_denied_total",
                "Requests answered 403 by a route IP rule.",
                &self.ip_denied_total,
            ),
            (
                "ambideploy_proxy_connections_denied_total",
                "Connections closed on accept by the deny list.",
                &self.connections_denied_total,
            ),
            (
                "ambideploy_proxy_connections_rate_limited_total",
                "Connections closed on accept by the connection rate limit.",
                &self.connections_rate_limited_total,
            ),
        ] {
            c(&mut s, name, help, "counter", v.load(Relaxed).to_string());
        }
        let _ = writeln!(
            s,
            "# HELP ambideploy_proxy_request_duration_seconds Request latency.\n# TYPE ambideploy_proxy_request_duration_seconds histogram"
        );
        for (i, b) in BUCKETS_MS.iter().enumerate() {
            let _ = writeln!(
                s,
                "ambideploy_proxy_request_duration_seconds_bucket{{le=\"{}\"}} {}",
                *b as f64 / 1000.0,
                self.latency_buckets[i].load(Relaxed)
            );
        }
        let count = self.latency_count.load(Relaxed);
        let _ = writeln!(
            s,
            "ambideploy_proxy_request_duration_seconds_bucket{{le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(
            s,
            "ambideploy_proxy_request_duration_seconds_sum {}",
            self.latency_sum_us.load(Relaxed) as f64 / 1e6
        );
        let _ = writeln!(s, "ambideploy_proxy_request_duration_seconds_count {count}");
        c(
            &mut s,
            "ambideploy_proxy_route_version",
            "Active routing table version.",
            "gauge",
            self.route_version.load(Relaxed).to_string(),
        );
        c(
            &mut s,
            "ambideploy_proxy_route_update_failures_total",
            "Rejected routing updates.",
            "counter",
            self.route_update_failures.load(Relaxed).to_string(),
        );
        c(
            &mut s,
            "ambideploy_proxy_routes",
            "Active routes.",
            "gauge",
            routes.to_string(),
        );
        c(
            &mut s,
            "ambideploy_proxy_unhealthy_upstreams",
            "Upstreams currently marked unhealthy.",
            "gauge",
            unhealthy.to_string(),
        );
        s
    }
}
