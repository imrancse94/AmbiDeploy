//! Private admin endpoint on a Unix socket (never on a public port):
//! `GET /metrics` (Prometheus) and `GET /status` (JSON). Requires the proxy
//! bearer token.

use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::UnixListener;

use crate::ProxyState;

pub async fn serve(socket: PathBuf, state: Arc<ProxyState>, token: String) {
    let _ = std::fs::remove_file(&socket);
    let listener = match UnixListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(path = %socket.display(), error = %e, "cannot bind proxy admin socket");
            return;
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660));
    }
    let token = Arc::new(Some(token).filter(|t| !t.is_empty()));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let state = state.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let state = state.clone();
                let token = token.clone();
                async move { Ok::<_, std::convert::Infallible>(handle(req, &state, &token)) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

fn handle(
    req: Request<hyper::body::Incoming>,
    state: &ProxyState,
    token: &Option<String>,
) -> Response<Full<Bytes>> {
    let authorized = match token {
        Some(t) => req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|v| ambideploy_core_ct_eq(v.as_bytes(), t.as_bytes())),
        None => false,
    };
    let resp = |code: u16, ct: &str, body: String| {
        Response::builder()
            .status(code)
            .header("content-type", ct)
            .body(Full::new(Bytes::from(body)))
            .expect("static response")
    };
    if !authorized {
        return resp(401, "text/plain", "unauthorized".into());
    }
    let table = state.table.load();
    let unhealthy = state.health.unhealthy_set();
    match req.uri().path() {
        "/metrics" => {
            let mut body = state.metrics.render(table.len(), unhealthy.len());
            let c = &state.certs;
            use std::sync::atomic::Ordering::Relaxed;
            body.push_str(&format!(
                "# HELP ambideploy_proxy_tls_certificates Certificates being served.\n# TYPE ambideploy_proxy_tls_certificates gauge\nambideploy_proxy_tls_certificates {}\n\
                 # HELP ambideploy_proxy_tls_handshakes_total TLS handshakes that reached certificate selection.\n# TYPE ambideploy_proxy_tls_handshakes_total counter\nambideploy_proxy_tls_handshakes_total {}\n\
                 # HELP ambideploy_proxy_tls_unknown_sni_total Handshakes refused because no certificate matched the SNI name.\n# TYPE ambideploy_proxy_tls_unknown_sni_total counter\nambideploy_proxy_tls_unknown_sni_total {}\n\
                 # HELP ambideploy_proxy_tls_rejected_certificates_total Certificates skipped as invalid.\n# TYPE ambideploy_proxy_tls_rejected_certificates_total counter\nambideploy_proxy_tls_rejected_certificates_total {}\n",
                c.certificate_count(),
                c.handshakes_total.load(Relaxed),
                c.unknown_sni_total.load(Relaxed),
                c.rejected_total.load(Relaxed),
            ));
            resp(200, "text/plain; version=0.0.4", body)
        }
        "/status" => {
            let routes: Vec<_> = table
                .all_routes()
                .map(|r| {
                    serde_json::json!({
                        "id": r.config.id,
                        "domain": r.config.domain,
                        "path_prefix": r.config.path_prefix,
                        "application_id": r.config.application_id,
                        "maintenance": r.config.maintenance,
                        "upstreams": r.upstreams.iter().map(|u| serde_json::json!({
                            "address": u.to_string(),
                            "healthy": !unhealthy.contains(u),
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            let body = serde_json::json!({
                "version": table.version,
                "routes": routes,
                "tls": {
                    "generation": state.certs.generation(),
                    "certificates": state.certs.certificate_count(),
                },
            });
            resp(200, "application/json", body.to_string())
        }
        _ => resp(404, "text/plain", "not found".into()),
    }
}

fn ambideploy_core_ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
