//! Internal endpoints on the routes Unix socket (proxy -> core), plus the
//! client used to query the proxy's admin socket (core -> proxy).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use crate::state::AppState;

#[derive(Clone)]
struct InternalState {
    app: AppState,
    token: Arc<String>,
}

#[derive(Deserialize)]
struct RoutesQuery {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    wait: u64,
}

async fn auth(State(st): State<InternalState>, req: Request, next: Next) -> Response {
    let ok = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| ambideploy_security::constant_time_eq(t.as_bytes(), st.token.as_bytes()));
    if ok {
        next.run(req).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

/// Long-poll: 200 + snapshot when a version newer than `after` exists,
/// otherwise wait up to `wait` seconds (max 30) and answer 204.
async fn routes(State(st): State<InternalState>, Query(q): Query<RoutesQuery>) -> Response {
    let mut rx = st.app.routes_tx.subscribe();
    let wait = Duration::from_secs(q.wait.min(30));
    if *rx.borrow() <= q.after {
        let _ = tokio::time::timeout(wait, rx.wait_for(|v| *v > q.after)).await;
    }
    match st.app.db.latest_route_snapshot().await {
        Ok(Some(snap)) if snap.version > q.after || q.after > snap.version => {
            // `after > version` means the proxy's cache is from a different
            // database (e.g. restored backup): always resend.
            st.app.proxy_seen.send_if_modified(|v| {
                if snap.version > *v {
                    *v = snap.version;
                    true
                } else {
                    false
                }
            });
            Json(snap).into_response()
        }
        Ok(Some(snap)) => {
            st.app.proxy_seen.send_if_modified(|v| {
                if snap.version > *v {
                    *v = snap.version;
                    true
                } else {
                    false
                }
            });
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "cannot load route snapshot");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct TlsQuery {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    wait: u64,
}

/// Long-poll for TLS material: 200 + snapshot when the generation differs
/// from `after`, otherwise wait up to `wait` seconds and answer 204. Asking
/// with `after = current` acknowledges that the proxy applied it.
async fn tls(State(st): State<InternalState>, Query(q): Query<TlsQuery>) -> Response {
    let hub = &st.app.tls;
    let mut rx = hub.generation.subscribe();
    if *rx.borrow() == q.after {
        hub.acknowledge(q.after);
        let wait = Duration::from_secs(q.wait.min(30));
        let _ = tokio::time::timeout(wait, rx.wait_for(|g| *g != q.after)).await;
    }
    if hub.current() == q.after {
        return StatusCode::NO_CONTENT.into_response();
    }
    match crate::tls::snapshot(&st.app).await {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "cannot build TLS snapshot");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub async fn serve_routes_socket(
    socket: &Path,
    app: AppState,
    token: String,
) -> std::io::Result<()> {
    if let Some(dir) = socket.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(socket);
    let listener = tokio::net::UnixListener::bind(socket)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))?;
    }
    let st = InternalState {
        app,
        token: Arc::new(token),
    };
    let router = Router::new()
        .route("/internal/v1/routes", get(routes))
        .route("/internal/v1/tls", get(tls))
        .layer(middleware::from_fn_with_state(st.clone(), auth))
        .with_state(st);
    tracing::info!(socket = %socket.display(), "route sync socket listening");
    axum::serve(listener, router).await
}

/// Query the proxy admin socket. Returns `None` if unreachable.
pub async fn proxy_get(state: &AppState, path: &str) -> Option<String> {
    let (sock, token) = state.proxy_admin.as_ref()?;
    let r = ambideploy_core::ipc::request(sock, "GET", path, token, None, Duration::from_secs(3))
        .await
        .ok()?;
    r.is_success()
        .then(|| String::from_utf8_lossy(&r.body).to_string())
}

/// Parse simple (unlabelled + labelled) Prometheus samples into pairs.
pub fn parse_metrics(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter(|l| !l.contains("_bucket"))
        .filter_map(|l| {
            l.rsplit_once(' ')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect()
}
