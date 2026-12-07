//! Proxy-wide limits against a real Pingora server: custom error pages,
//! in-flight requests per client and the accept-time connection rate.
//! One sequential test, because the limits are shared per client address.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener, TcpStream};
use std::time::{Duration, Instant};

use ambideploy_core::config::ProxyConfig;
use ambideploy_core::routing::{
    HeaderRules, LbPolicy, RateLimit, RouteConfig, RouteSnapshot, UpstreamConfig,
};
use ambideploy_proxy::{ProxyState, build_server, sync};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Answers every request after `delay`.
async fn slow_backend(listener: tokio::net::TcpListener, delay: Duration) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut seen = Vec::new();
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                seen.extend_from_slice(&buf[..n]);
            }
            let slow = String::from_utf8_lossy(&seen).contains("GET /slow");
            if slow {
                tokio::time::sleep(delay).await;
            }
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });
    }
}

fn route(id: &str, domain: &str, up: SocketAddr) -> RouteConfig {
    RouteConfig {
        id: id.into(),
        domain: domain.into(),
        path_prefix: "/".into(),
        application_id: None,
        upstreams: vec![UpstreamConfig {
            host: up.ip().to_string(),
            port: up.port(),
            weight: 1,
        }],
        lb_policy: LbPolicy::RoundRobin,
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

/// Status (0 when the connection was closed without a response) and text.
fn get(proxy: SocketAddr, host: &str, path: &str) -> (u16, String) {
    let Ok(mut s) = TcpStream::connect(proxy) else {
        return (0, String::new());
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).is_err() {
        return (0, String::new());
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, text)
}

#[test]
fn proxy_wide_limits_and_custom_pages() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap()).unwrap();
            slow_backend(l, Duration::from_millis(1500)).await;
        });
    });
    let backend = rx.recv().unwrap();

    let pages = std::env::temp_dir().join(format!("ambi-proxy-pages-{}", std::process::id()));
    std::fs::create_dir_all(&pages).unwrap();
    std::fs::write(pages.join("404.html"), "<h1>our own 404</h1>").unwrap();
    std::fs::write(pages.join("429.html"), "<h1>slow down please</h1>").unwrap();

    let port = free_port();
    let cfg = ProxyConfig {
        http_listen: format!("127.0.0.1:{port}").parse().unwrap(),
        https_listen: format!("127.0.0.1:{}", free_port()).parse().unwrap(),
        health_check_interval_secs: 3600,
        threads: 2,
        max_requests_per_ip: 2,
        connection_rate: Some(RateLimit {
            requests_per_second: 2,
            burst: 12,
        }),
        error_pages_dir: Some(pages.clone()),
        ..ProxyConfig::default()
    };
    let state = ProxyState::new(cfg);
    assert!(sync::apply(
        &state,
        &RouteSnapshot {
            version: 1,
            routes: vec![route("a", "app.limits.local", backend)],
        }
    ));
    let server = build_server(state.clone(), None, None);
    std::thread::spawn(move || server.run_forever());
    let proxy: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    // Probe with a bare connect; it counts against the connection budget
    // but the burst leaves room.
    while TcpStream::connect(proxy).is_err() {
        assert!(Instant::now() < deadline, "proxy did not start");
        std::thread::sleep(Duration::from_millis(50));
    }

    // Custom error page replaces the built-in one.
    let (status, text) = get(proxy, "unknown.limits.local", "/");
    assert_eq!(status, 404);
    assert!(text.ends_with("<h1>our own 404</h1>"), "{text}");

    // In-flight limit: two slow requests occupy the budget, a third is
    // refused with 429 (custom page), and the budget comes back afterwards.
    let slow: Vec<_> = (0..2)
        .map(|_| std::thread::spawn(move || get(proxy, "app.limits.local", "/slow").0))
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let (status, text) = get(proxy, "app.limits.local", "/");
    assert_eq!(status, 429, "{text}");
    assert!(text.contains("slow down please"), "{text}");
    assert!(
        text.to_ascii_lowercase().contains("retry-after: 1"),
        "{text}"
    );
    for h in slow {
        assert_eq!(h.join().unwrap(), 200);
    }
    assert_eq!(get(proxy, "app.limits.local", "/").0, 200);
    let m = state.metrics.render(0, 0);
    assert!(
        m.contains("ambideploy_proxy_in_flight_limited_total 1"),
        "{m}"
    );

    // Connection rate: a burst well beyond the budget gets connections
    // closed on accept, without a response.
    let mut answered = 0;
    let mut closed = 0;
    for _ in 0..40 {
        match get(proxy, "app.limits.local", "/").0 {
            200 => answered += 1,
            0 => closed += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert!(closed > 0, "answered {answered}, closed {closed}");
    assert!(answered <= 14, "answered {answered}, closed {closed}");
    let m = state.metrics.render(0, 0);
    assert!(
        !m.contains("ambideploy_proxy_connections_rate_limited_total 0\n"),
        "{m}"
    );
    // The bucket refills.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(get(proxy, "app.limits.local", "/").0, 200);

    let _ = std::fs::remove_dir_all(&pages);
}
