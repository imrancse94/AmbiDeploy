//! The proxy-wide deny list closes connections on accept, before any
//! request is read or a TLS handshake starts.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener, TcpStream};
use std::time::{Duration, Instant};

use ambideploy_core::config::ProxyConfig;
use ambideploy_proxy::{ProxyState, build_server};

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn denied_clients_are_disconnected_on_accept() {
    let port = free_port();
    let https = free_port();
    let state = ProxyState::new(ProxyConfig {
        http_listen: format!("127.0.0.1:{port}").parse().unwrap(),
        https_listen: format!("127.0.0.1:{https}").parse().unwrap(),
        health_check_interval_secs: 3600,
        threads: 1,
        deny_ips: vec!["127.0.0.0/8".into()],
        ..ProxyConfig::default()
    });
    let server = build_server(state.clone(), None, None);
    std::thread::spawn(move || server.run_forever());

    let deadline = Instant::now() + Duration::from_secs(10);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut s = loop {
        if let Ok(s) = TcpStream::connect(addr) {
            break s;
        }
        assert!(Instant::now() < deadline, "proxy did not start");
        std::thread::sleep(Duration::from_millis(50));
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));

    // HTTPS is refused the same way, before the handshake.
    let mut t = TcpStream::connect(format!("127.0.0.1:{https}")).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = t.write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 1, 0, 0, 1, 0]);
    let mut out = Vec::new();
    let _ = t.read_to_end(&mut out);
    assert!(out.is_empty());

    // Wait for the metrics to include both refusals.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let m = state.metrics.render(0, 0);
        if m.contains("ambideploy_proxy_connections_denied_total 2")
            || m.contains("ambideploy_proxy_connections_denied_total 3")
        {
            break;
        }
        assert!(Instant::now() < deadline, "{m}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
