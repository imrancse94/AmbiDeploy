//! End-to-end tests: a real Pingora server in-process, real TCP backends.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ambideploy_core::config::ProxyConfig;
use ambideploy_core::routing::{
    HeaderRules, HeaderValue, LbPolicy, RateLimit, RouteConfig, RouteSnapshot, UpstreamConfig,
};
use ambideploy_core::tls::{AcmeChallenge, TlsCertificate, TlsSnapshot};
use ambideploy_proxy::{ProxyState, build_server, sync};
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Fixture {
    proxy: SocketAddr,
    https: SocketAddr,
    state: Arc<ProxyState>,
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Raw backend: echoes selected request headers; supports `/sse`
/// (chunked, delayed) and WebSocket-style upgrade (101 + byte echo).
async fn backend(id: &'static str, listener: tokio::net::TcpListener) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let head_end = loop {
                let n = s.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let mut lines = head.split("\r\n");
            let reqline = lines.next().unwrap_or("").to_string();
            let path = reqline.split(' ').nth(1).unwrap_or("/").to_string();
            let mut h: HashMap<String, String> = HashMap::new();
            for l in lines {
                if let Some((k, v)) = l.split_once(':') {
                    h.entry(k.trim().to_ascii_lowercase())
                        .and_modify(|e| {
                            e.push_str(" | ");
                            e.push_str(v.trim())
                        })
                        .or_insert_with(|| v.trim().to_string());
                }
            }
            if h.get("upgrade")
                .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
            {
                let _ = s
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;
                let mut rest = buf[head_end..].to_vec();
                loop {
                    if !rest.is_empty() {
                        let _ = s.write_all(&rest).await;
                        rest.clear();
                    }
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    rest.extend_from_slice(&tmp[..n]);
                }
            }
            if path == "/sse" {
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                    .await;
                for i in 0..3 {
                    let ev = format!("data: {i}\n\n");
                    let _ = s
                        .write_all(format!("{:x}\r\n{ev}\r\n", ev.len()).as_bytes())
                        .await;
                    let _ = s.flush().await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let _ = s.write_all(b"0\r\n\r\n").await;
                return;
            }
            // drain body by content-length
            let cl: usize = h
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut have = buf.len() - head_end;
            while have < cl {
                let n = s.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                have += n;
            }
            let g = |k: &str| h.get(k).cloned().unwrap_or_default();
            let body = format!(
                "id={id}\npath={path}\nxff={}\nxrealip={}\nproto={}\nfhost={}\nforwarded={}\nproxyauth={}\ncustom={}\ncookie={}\nbody={have}\n",
                g("x-forwarded-for"),
                g("x-real-ip"),
                g("x-forwarded-proto"),
                g("x-forwarded-host"),
                g("forwarded"),
                g("proxy-authorization"),
                g("x-custom"),
                g("cookie"),
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Powered-By: backend\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        });
    }
}

fn route(id: &str, domain: &str, path: &str, ups: &[(SocketAddr, u32)]) -> RouteConfig {
    RouteConfig {
        id: id.into(),
        domain: domain.into(),
        path_prefix: path.into(),
        application_id: None,
        upstreams: ups
            .iter()
            .map(|(a, w)| UpstreamConfig {
                host: a.ip().to_string(),
                port: a.port(),
                weight: *w,
            })
            .collect(),
        lb_policy: LbPolicy::WeightedRoundRobin,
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

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        // Backends on their own runtime thread.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut addrs = Vec::new();
                for id in ["a", "b"] {
                    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    addrs.push(l.local_addr().unwrap());
                    tokio::spawn(backend(id, l));
                }
                tx.send(addrs).unwrap();
                std::future::pending::<()>().await;
            });
        });
        let backends = rx.recv().unwrap();
        let (a, b) = (backends[0], backends[1]);
        let dead: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();

        let port = free_port();
        let https_port = free_port();
        let cfg = ProxyConfig {
            http_listen: format!("127.0.0.1:{port}").parse().unwrap(),
            https_listen: format!("127.0.0.1:{https_port}").parse().unwrap(),
            max_body_bytes: 1024,
            health_check_interval_secs: 3600,
            health_check_failures: 1,
            trusted_proxies: vec!["10.9.9.9".into()],
            threads: 2,
            // Tests open many connections at once from one address.
            connection_rate: None,
            ..ProxyConfig::default()
        };
        let state = ProxyState::new(cfg);
        let mut redirect = route("redir", "secure.test.local", "/", &[(a, 1)]);
        redirect.redirect_https = true;
        let mut pending = route("pending", "pending.test.local", "/", &[(a, 1)]);
        pending.redirect_https = true;
        let mut maint = route("maint", "maint.test.local", "/", &[(a, 1)]);
        maint.maintenance = true;
        let mut nows = route("nows", "nows.test.local", "/", &[(a, 1)]);
        nows.websocket_enabled = false;
        let mut big = route("big", "big.test.local", "/", &[(a, 1)]);
        big.max_body_bytes = Some(10 * 1024 * 1024);
        let mut denied = route("denied", "denied.test.local", "/", &[(a, 1)]);
        denied.ip_deny = vec!["127.0.0.0/8".into()];
        let mut allow_other = route("allow-other", "allow-other.test.local", "/", &[(a, 1)]);
        allow_other.ip_allow = vec!["10.0.0.0/8".into()];
        let mut allow_me = route("allow-me", "allow-me.test.local", "/", &[(a, 1)]);
        allow_me.ip_allow = vec!["10.0.0.0/8".into(), "127.0.0.1".into()];
        let mut limited = route("limited", "limited.test.local", "/", &[(a, 1)]);
        limited.rate_limit = Some(RateLimit {
            requests_per_second: 1,
            burst: 3,
        });
        let mut headers = route("headers", "headers.test.local", "/", &[(a, 1)]);
        headers.request_headers = HeaderRules {
            set: vec![HeaderValue {
                name: "X-Custom".into(),
                value: "from-proxy".into(),
            }],
            remove: vec!["cookie".into()],
        };
        headers.response_headers = HeaderRules {
            set: vec![HeaderValue {
                name: "Strict-Transport-Security".into(),
                value: "max-age=63072000".into(),
            }],
            remove: vec!["x-powered-by".into()],
        };
        let snap = RouteSnapshot {
            version: 1,
            routes: vec![
                route("a", "app.test.local", "/", &[(a, 1)]),
                route("api", "app.test.local", "/api", &[(b, 1)]),
                route("wild", "*.wild.test.local", "/", &[(b, 1)]),
                route("lb", "lb.test.local", "/", &[(a, 1), (b, 1)]),
                route("down", "down.test.local", "/", &[(dead, 1)]),
                route("failover", "failover.test.local", "/", &[(dead, 1), (a, 1)]),
                route("empty", "empty.test.local", "/", &[]),
                redirect,
                pending,
                route("rotate", "rotate.test.local", "/", &[(a, 1)]),
                maint,
                nows,
                big,
                denied,
                allow_other,
                allow_me,
                limited,
                headers,
            ],
        };
        assert!(sync::apply(&state, &snap));
        state.certs.apply(&tls_snapshot(1, "rotate-1"));
        let server = build_server(state.clone(), None, None);
        std::thread::spawn(move || server.run_forever());
        let proxy: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(proxy).is_err() {
            assert!(Instant::now() < deadline, "proxy did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        let https: SocketAddr = format!("127.0.0.1:{https_port}").parse().unwrap();
        while TcpStream::connect(https).is_err() {
            assert!(Instant::now() < deadline, "HTTPS listener did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        Fixture {
            proxy,
            https,
            state,
        }
    })
}

/// Send raw bytes, return (status, full response text).
fn raw(req: &str) -> (u16, String) {
    raw_bytes(req.as_bytes())
}

fn raw_bytes(req: &[u8]) -> (u16, String) {
    let f = fixture();
    let mut s = TcpStream::connect(f.proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(req).unwrap();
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

fn get(host: &str, path: &str) -> (u16, String) {
    raw(&format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    ))
}

#[test]
fn routes_by_host_and_longest_prefix() {
    let (s, body) = get("app.test.local", "/");
    assert_eq!(s, 200, "{body}");
    assert!(body.contains("id=a"));
    let (_, body) = get("APP.test.local:80", "/api/users");
    assert!(body.contains("id=b"), "{body}");
    let (_, body) = get("app.test.local", "/apix");
    assert!(body.contains("id=a"), "/apix must not match /api: {body}");
}

#[test]
fn wildcard_routing() {
    let (s, body) = get("foo.wild.test.local", "/");
    assert_eq!(s, 200);
    assert!(body.contains("id=b"));
    assert_eq!(get("a.b.wild.test.local", "/").0, 404);
}

#[test]
fn unknown_host_gets_safe_404_without_reflection() {
    let (s, body) = get("evil-<script>.example", "/");
    assert_eq!(s, 404);
    assert!(!body.contains("<script>"));
    let (s, body) = get("unknown.example.com", "/secret");
    assert_eq!(s, 404);
    assert!(!body.contains("unknown.example.com") && !body.contains("/secret"));
    // IP literal host never routes
    assert_eq!(get("127.0.0.1", "/").0, 404);
}

#[test]
fn missing_and_duplicate_host_headers() {
    let (s, _) = raw(
        "GET / HTTP/1.1\r\nHost: app.test.local\r\nHost: evil.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(s, 400);
    let (s, _) = raw("GET / HTTP/1.0\r\n\r\n");
    assert_eq!(s, 404);
}

#[test]
fn absolute_form_cannot_target_other_hosts() {
    // Open-proxy attempt: absolute URI to an external host with a routed Host header.
    let (s, body) = raw(
        "GET http://169.254.169.254/latest HTTP/1.1\r\nHost: app.test.local\r\nConnection: close\r\n\r\n",
    );
    assert!(s == 400 || s == 404, "status {s}: {body}");
    assert!(!body.contains("id="));
}

#[test]
fn request_smuggling_cl_te_rejected() {
    // CL.TE: Pingora treats Transfer-Encoding as authoritative (RFC 9112
    // 6.3), drops Content-Length and disables keep-alive, so the smuggled
    // second request is never parsed. Note: no `Connection: close` here.
    let req = "POST / HTTP/1.1\r\nHost: app.test.local\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: app.test.local\r\n\r\n";
    let (_, text) = raw(req);
    assert_eq!(
        text.matches("HTTP/1.1 ").count(),
        1,
        "smuggled request was processed: {text}"
    );
    assert!(!text.contains("path=/admin"), "{text}");
    // The backend saw exactly one request, for `/` (TE framing won; the
    // trailing bytes were never interpreted as a second request).
    assert!(text.contains("path=/\n"), "{text}");
    assert_eq!(text.matches("id=").count(), 1, "{text}");
    let req = "POST / HTTP/1.1\r\nHost: app.test.local\r\nContent-Length: 4\r\nContent-Length: 40\r\nConnection: close\r\n\r\nabcd";
    assert_eq!(raw(req).0, 400);
    let req = "POST / HTTP/1.1\r\nHost: app.test.local\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\nabcd";
    assert_eq!(raw(req).0, 400);
}

#[test]
fn forwarded_headers_are_sanitized() {
    let (_, body) = raw(
        "GET / HTTP/1.1\r\nHost: app.test.local\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\nX-Forwarded-Proto: https\r\nForwarded: for=6.6.6.6\r\nX-Forwarded-Host: evil.com\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nConnection: close\r\n\r\n",
    );
    assert!(body.contains("xff=127.0.0.1\n"), "{body}");
    assert!(body.contains("xrealip=127.0.0.1\n"), "{body}");
    assert!(body.contains("proto=http\n"), "{body}");
    assert!(body.contains("fhost=app.test.local\n"), "{body}");
    assert!(body.contains("forwarded=\n"), "{body}");
    assert!(body.contains("proxyauth=\n"), "{body}");
}

#[test]
fn https_redirect_waits_for_a_certificate() {
    // redirect_https is set, but no certificate covers this host yet: keep
    // serving HTTP rather than sending visitors to a failing handshake.
    let (s, text) = get("pending.test.local", "/");
    assert_eq!(s, 200, "{text}");
}

#[test]
fn https_redirect_uses_normalized_host() {
    let (s, text) = get("Secure.Test.Local", "/path?q=1");
    assert_eq!(s, 308);
    assert!(
        text.to_ascii_lowercase()
            .contains("location: https://secure.test.local/path?q=1"),
        "{text}"
    );
    // ACME challenges are not redirected
    let (s, _) = get("secure.test.local", "/.well-known/acme-challenge/abc");
    assert_eq!(s, 200);
}

// ------------------------------------------------------------------ TLS

struct TestCa {
    pem: String,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

fn test_ca() -> &'static TestCa {
    static CA: OnceLock<TestCa> = OnceLock::new();
    CA.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "AmbiDeploy test CA");
        let cert = p.self_signed(&key).unwrap();
        TestCa {
            pem: cert.pem(),
            issuer: rcgen::Issuer::new(p, key),
        }
    })
}

/// A certificate for `names` issued by the test CA.
fn leaf(id: &str, names: &[&str]) -> TlsCertificate {
    let key = rcgen::KeyPair::generate().unwrap();
    let p = rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        .unwrap();
    let cert = p.signed_by(&key, &test_ca().issuer).unwrap();
    TlsCertificate {
        id: id.into(),
        names: names.iter().map(|s| s.to_string()).collect(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        not_after: i64::MAX,
    }
}

const TOKEN: &str = "tok_LoqXcYV8q5ONbJQxbmR7SC";

/// Base certificate set; `rotate` names the certificate id for
/// rotate.test.local so tests can hot-replace it.
fn tls_snapshot(generation: u64, rotate: &str) -> TlsSnapshot {
    static BASE: OnceLock<Vec<TlsCertificate>> = OnceLock::new();
    static ROTATE: OnceLock<std::sync::Mutex<HashMap<String, TlsCertificate>>> = OnceLock::new();
    let mut certs = BASE
        .get_or_init(|| {
            vec![
                leaf("app", &["app.test.local"]),
                leaf("secure", &["secure.test.local"]),
                leaf("wild", &["*.wild.test.local"]),
            ]
        })
        .clone();
    let mut rot = ROTATE.get_or_init(Default::default).lock().unwrap();
    certs.push(
        rot.entry(rotate.to_string())
            .or_insert_with(|| leaf(rotate, &["rotate.test.local"]))
            .clone(),
    );
    TlsSnapshot {
        generation,
        certificates: certs,
        challenges: vec![AcmeChallenge {
            token: TOKEN.into(),
            key_authorization: format!("{TOKEN}.thumbprint"),
        }],
    }
}

fn client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let ca = rustls::pki_types::CertificateDer::from_pem_slice(test_ca().pem.as_bytes()).unwrap();
    roots.add(ca).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

/// TLS-connect with `sni`, send one HTTP/1.1 request, return
/// (leaf certificate DER, status, response).
fn https_get(sni: &str, host: &str, path: &str) -> std::io::Result<(Vec<u8>, u16, String)> {
    let f = fixture();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let tcp = tokio::net::TcpStream::connect(f.https).await?;
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"http/1.1"]));
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let mut tls = connector.connect(name, tcp).await?;
        let leaf = tls.get_ref().1.peer_certificates().unwrap()[0].to_vec();
        tls.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).to_string();
        let status = text
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        Ok((leaf, status, text))
    })
}

fn der_of(c: &TlsCertificate) -> Vec<u8> {
    rustls::pki_types::CertificateDer::from_pem_slice(c.cert_pem.as_bytes())
        .unwrap()
        .to_vec()
}

#[test]
fn https_selects_certificate_by_sni_and_proxies() {
    let snap = tls_snapshot(0, "rotate-1");
    let (cert, status, text) = https_get("app.test.local", "app.test.local", "/").unwrap();
    assert_eq!(
        cert,
        der_of(&snap.certificates[0]),
        "served the app certificate"
    );
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("id=a"), "{text}");
    assert!(text.contains("proto=https"), "{text}");

    let (cert, status, _) = https_get("x.wild.test.local", "x.wild.test.local", "/").unwrap();
    assert_eq!(cert, der_of(&snap.certificates[2]), "wildcard certificate");
    assert_eq!(status, 200);

    // A route that redirects HTTP must not redirect HTTPS.
    let (_, status, _) = https_get("secure.test.local", "secure.test.local", "/").unwrap();
    assert_eq!(status, 200);
}

#[test]
fn unknown_sni_fails_the_handshake() {
    assert!(https_get("nope.test.local", "nope.test.local", "/").is_err());
    // A name routed over HTTP but without a certificate.
    assert!(https_get("pending.test.local", "pending.test.local", "/").is_err());
    // An IP address sends no SNI.
    assert!(https_get("127.0.0.1", "app.test.local", "/").is_err());
    assert!(
        fixture()
            .state
            .certs
            .unknown_sni_total
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 3
    );
}

#[test]
fn https_host_header_must_have_a_route() {
    // SNI selects the certificate, but routing still uses the Host header:
    // an unknown Host gets the safe 404, never another site's upstream.
    let (_, status, text) = https_get("app.test.local", "unknown.test.local", "/").unwrap();
    assert_eq!(status, 404, "{text}");
}

#[test]
fn certificates_are_hot_replaced() {
    let f = fixture();
    let first = tls_snapshot(0, "rotate-1");
    let (cert, _, _) = https_get("rotate.test.local", "rotate.test.local", "/").unwrap();
    assert_eq!(cert, der_of(&first.certificates[3]));

    let second = tls_snapshot(2, "rotate-2");
    f.state.certs.apply(&second);
    let (cert, status, _) = https_get("rotate.test.local", "rotate.test.local", "/").unwrap();
    assert_eq!(
        cert,
        der_of(&second.certificates[3]),
        "new handshakes get the new certificate"
    );
    assert_eq!(status, 200);
    // Restore for other tests.
    f.state.certs.apply(&tls_snapshot(3, "rotate-1"));
}

#[test]
fn acme_http01_challenge_is_answered_on_http_only() {
    let (s, text) = get(
        "any-host.test.local",
        &format!("/.well-known/acme-challenge/{TOKEN}"),
    );
    assert_eq!(s, 200, "{text}");
    assert!(text.ends_with(&format!("{TOKEN}.thumbprint")), "{text}");
    // Unknown tokens go to the application like any other path.
    let (s, text) = get(
        "app.test.local",
        "/.well-known/acme-challenge/unknown_token_123456",
    );
    assert_eq!(s, 200);
    assert!(text.contains("id=a"), "{text}");
    // Over HTTPS the token is not served by the proxy.
    let (_, _, text) = https_get(
        "app.test.local",
        "app.test.local",
        &format!("/.well-known/acme-challenge/{TOKEN}"),
    )
    .unwrap();
    assert!(text.contains("id=a"), "{text}");
}

#[test]
fn http2_is_negotiated_and_proxied() {
    let f = fixture();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let tcp = tokio::net::TcpStream::connect(f.https).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"h2", b"http/1.1"]));
        let name = rustls::pki_types::ServerName::try_from("app.test.local").unwrap();
        let tls = connector.connect(name, tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (mut send, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(tls),
        )
        .await
        .unwrap();
        tokio::spawn(conn);
        let req = http::Request::builder()
            .uri("https://app.test.local/h2")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = send.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("id=a") && body.contains("path=/h2"), "{body}");
    });
}

#[test]
fn maintenance_and_no_upstreams() {
    let (s, body) = get("maint.test.local", "/");
    assert_eq!(s, 503);
    assert!(body.contains("maintenance"));
    assert_eq!(get("empty.test.local", "/").0, 503);
}

#[test]
fn dead_upstream_gives_502_then_503() {
    // threshold=1: first failure marks it unhealthy -> subsequent 503.
    let (s1, _) = get("down.test.local", "/");
    assert!(s1 == 502 || s1 == 503, "{s1}");
    let (s2, _) = get("down.test.local", "/");
    assert_eq!(s2, 503);
}

#[test]
fn failover_to_healthy_upstream() {
    for _ in 0..6 {
        let (s, body) = get("failover.test.local", "/");
        assert_eq!(s, 200, "{body}");
        assert!(body.contains("id=a"));
    }
}

#[test]
fn round_robin_load_balancing() {
    let mut seen = HashMap::new();
    for _ in 0..10 {
        let (_, body) = get("lb.test.local", "/");
        let id = body
            .lines()
            .find(|l| l.starts_with("id="))
            .unwrap()
            .to_string();
        *seen.entry(id).or_insert(0) += 1;
    }
    assert_eq!(seen.get("id=a"), Some(&5), "{seen:?}");
    assert_eq!(seen.get("id=b"), Some(&5), "{seen:?}");
}

#[test]
fn body_limits() {
    let big = "x".repeat(2048);
    let (s, _) = raw(&format!(
        "POST / HTTP/1.1\r\nHost: app.test.local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
        big.len()
    ));
    assert_eq!(s, 413);
    // chunked body exceeding limit is cut off while streaming
    let chunk = "x".repeat(800);
    let (s, _) = raw(&format!(
        "POST / HTTP/1.1\r\nHost: app.test.local\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n320\r\n{chunk}\r\n320\r\n{chunk}\r\n0\r\n\r\n"
    ));
    assert_eq!(s, 413);
    // per-route override allows larger bodies
    let (s, body) = raw(&format!(
        "POST / HTTP/1.1\r\nHost: big.test.local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
        big.len()
    ));
    assert_eq!(s, 200, "{body}");
    assert!(body.contains("body=2048"));
}

#[test]
fn websocket_upgrade_is_forwarded() {
    let f = fixture();
    let mut s = TcpStream::connect(f.proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET /ws HTTP/1.1\r\nHost: app.test.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        .unwrap();
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).unwrap();
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    s.write_all(b"ping-frame").unwrap();
    let mut got = Vec::new();
    while got.len() < 10 {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(&got, b"ping-frame");
}

#[test]
fn websocket_can_be_disabled_per_route() {
    let (s, _) = raw(
        "GET / HTTP/1.1\r\nHost: nows.test.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
    assert_eq!(s, 403);
}

#[test]
fn sse_is_streamed_not_buffered() {
    let f = fixture();
    let mut s = TcpStream::connect(f.proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET /sse HTTP/1.1\r\nHost: app.test.local\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n")
        .unwrap();
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    let mut acc = String::new();
    let mut first_event_at = None;
    loop {
        let n = s.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        acc.push_str(&String::from_utf8_lossy(&buf[..n]));
        if first_event_at.is_none() && acc.contains("data: 0") {
            first_event_at = Some(start.elapsed());
        }
    }
    let total = start.elapsed();
    assert!(acc.contains("data: 2"), "{acc}");
    let first = first_event_at.expect("first event");
    assert!(
        first < Duration::from_millis(250),
        "first event took {first:?}"
    );
    assert!(
        total >= Duration::from_millis(600),
        "stream finished too early: {total:?}"
    );
}

#[test]
fn route_update_is_atomic_and_invalid_update_is_rejected() {
    let f = fixture();
    let before = f.state.table.version();
    let bad = RouteSnapshot {
        version: before + 100,
        routes: vec![route("x", "bad..host", "/", &[])],
    };
    assert!(!sync::apply(&f.state, &bad));
    assert_eq!(f.state.table.version(), before);
    assert_eq!(get("app.test.local", "/").0, 200);
}

#[test]
fn ip_rules_per_route() {
    let (status, body) = get("denied.test.local", "/");
    assert_eq!(status, 403);
    assert!(
        body.contains("Forbidden") && !body.contains("id="),
        "{body}"
    );
    assert_eq!(get("allow-other.test.local", "/").0, 403);
    assert_eq!(get("allow-me.test.local", "/").0, 200);
}

#[test]
fn rate_limit_per_route_answers_429_with_retry_after() {
    let mut codes = Vec::new();
    let mut retry = None;
    for _ in 0..6 {
        let (status, text) = get("limited.test.local", "/");
        if status == 429 {
            retry = text.lines().find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("retry-after: ")
                    .map(str::to_string)
            });
        }
        codes.push(status);
    }
    assert_eq!(&codes[..3], &[200, 200, 200], "{codes:?}");
    assert!(codes[3..].contains(&429), "{codes:?}");
    assert_eq!(retry.as_deref(), Some("1"));
    // The limit is per route: other routes are unaffected.
    assert_eq!(get("app.test.local", "/").0, 200);
    let m = fixture().state.metrics.render(0, 0);
    assert!(m.contains("ambideploy_proxy_rate_limited_total "), "{m}");
}

#[test]
fn header_rules_apply_to_request_and_response() {
    let (status, text) = raw(
        "GET / HTTP/1.1\r\nHost: headers.test.local\r\nCookie: session=secret\r\nX-Custom: from-client\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("custom=from-proxy\n"), "{text}");
    assert!(text.contains("cookie=\n"), "{text}");
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("strict-transport-security: max-age=63072000"),
        "{text}"
    );
    assert!(!lower.contains("x-powered-by"), "{text}");
    // Routes without rules pass the backend's headers through.
    let (_, other) = get("app.test.local", "/");
    assert!(
        other.to_ascii_lowercase().contains("x-powered-by: backend"),
        "{other}"
    );
}
