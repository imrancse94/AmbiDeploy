//! The dashboard over HTTPS for browsers on other machines
//! (`core.remote_listen`).
//!
//! The certificate is self-signed: the browser warns once, and the installer
//! prints the fingerprint to compare. A domain with a real certificate goes
//! through the proxy instead.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderValue, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use ambideploy_security::{pki, write_secret_file};

/// Key and certificate, in the data directory.
pub const IDENTITY_FILE: &str = "dashboard-tls.pem";
const MAX_CONNECTIONS: usize = 512;
const TIMEOUT: Duration = Duration::from_secs(15);

/// The address of the interface that reaches the internet. Connecting a UDP
/// socket only chooses a route; nothing is sent.
pub fn primary_ip() -> Option<std::net::IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

fn identity(data_dir: &Path) -> Result<String, String> {
    let path = data_dir.join(IDENTITY_FILE);
    if let Ok(pem) = std::fs::read_to_string(&path) {
        return Ok(pem);
    }
    let mut names = vec!["localhost".to_string()];
    names.extend(primary_ip().map(|ip| ip.to_string()));
    let new = pki::self_signed(names).map_err(|e| e.to_string())?;
    let pem = format!("{}{}", new.key_pem, new.cert_pem);
    write_secret_file(&path, pem.as_bytes()).map_err(|e| e.to_string())?;
    Ok(pem)
}

/// Cookies set over this listener must never travel over plain HTTP.
async fn secure_cookies(mut req: Request, next: Next) -> Response {
    // Only the proxy on this machine may name another client address.
    req.headers_mut().remove("x-real-ip");
    let mut resp = next.run(req).await;
    let cookies: Vec<HeaderValue> = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| match v.to_str() {
            Ok(s) if !s.contains("; Secure") => {
                HeaderValue::from_str(&format!("{s}; Secure")).unwrap_or_else(|_| v.clone())
            }
            _ => v.clone(),
        })
        .collect();
    if !cookies.is_empty() {
        resp.headers_mut().remove(header::SET_COOKIE);
        for c in cookies {
            resp.headers_mut().append(header::SET_COOKIE, c);
        }
    }
    resp
}

/// Serve `app` over TLS until the task is dropped.
pub async fn serve(app: Router, listener: TcpListener, data_dir: &Path) -> Result<(), String> {
    ambideploy_acme::install_crypto_provider();
    let pem = identity(data_dir)?;
    let cert = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|e| e.to_string())?;
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| e.to_string())?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(|e| e.to_string())?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let app = app.layer(middleware::from_fn(secure_cookies));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        tokio::spawn(connection(
            acceptor.clone(),
            app.clone(),
            stream,
            peer,
            slot,
        ));
    }
}

async fn connection(
    acceptor: tokio_rustls::TlsAcceptor,
    app: Router,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    _slot: tokio::sync::OwnedSemaphorePermit,
) {
    let Ok(Ok(tls)) = tokio::time::timeout(TIMEOUT, acceptor.accept(stream)).await else {
        return;
    };
    let service = TowerToHyperService::new(app.layer(axum::Extension(ConnectInfo(peer))));
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(TIMEOUT)
        .serve_connection(TokioIo::new(tls), service)
        .with_upgrades()
        .await;
}
