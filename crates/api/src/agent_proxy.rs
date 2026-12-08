//! The agent's side of its server's proxy: a local socket that looks to the
//! proxy like a control plane, relaying to the real one.
//!
//! The proxy runs as its own user with access to this directory only. It
//! never sees the agent's identity or Docker.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;

use crate::agents::SyncRequest;

pub const SOCKET: &str = "sync.sock";
pub const TOKEN: &str = "token";

#[derive(Clone)]
struct Relay {
    agent_dir: Arc<PathBuf>,
    token: Arc<String>,
}

#[derive(Deserialize)]
struct After {
    #[serde(default)]
    after: u64,
}

async fn auth(State(r): State<Relay>, req: Request, next: Next) -> Response {
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| ambideploy_security::constant_time_eq(t.as_bytes(), r.token.as_bytes()));
    if ok {
        next.run(req).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

async fn forward(relay: &Relay, path: &str, after: u64) -> Response {
    let body = SyncRequest { after };
    match crate::agent_client::call(&relay.agent_dir, path, &body).await {
        Ok(b) if b.as_ref() == b"null" => StatusCode::NO_CONTENT.into_response(),
        Ok(b) => ([(header::CONTENT_TYPE, "application/json")], b).into_response(),
        Err(e) => {
            tracing::debug!(error = %e, "cannot fetch proxy configuration");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

/// The shared secret, readable by the proxy's group.
fn token(dir: &Path) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let path = dir.join(TOKEN);
    let t = match std::fs::read_to_string(&path) {
        Ok(t) => t.trim().to_string(),
        Err(_) => {
            let t = ambideploy_security::random_token(32);
            ambideploy_security::write_secret_file(&path, t.as_bytes())
                .map_err(|e| e.to_string())?;
            t
        }
    };
    // The directory may have been given to the proxy's group after the
    // token was first written.
    let group = std::fs::metadata(dir).map_err(|e| e.to_string())?.gid();
    std::os::unix::fs::chown(&path, None, Some(group)).map_err(|e| e.to_string())?;
    mode(&path, 0o640)?;
    Ok(t)
}

fn mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Serve the proxy in `proxy_dir` until the task is dropped.
pub async fn serve(agent_dir: PathBuf, proxy_dir: PathBuf) -> Result<(), String> {
    std::fs::create_dir_all(&proxy_dir).map_err(|e| e.to_string())?;
    let token = token(&proxy_dir)?;
    let socket = proxy_dir.join(SOCKET);
    let _ = std::fs::remove_file(&socket);
    let listener = tokio::net::UnixListener::bind(&socket).map_err(|e| e.to_string())?;
    mode(&socket, 0o660)?;
    let relay = Relay {
        agent_dir: Arc::new(agent_dir),
        token: Arc::new(token),
    };
    let app = Router::new()
        .route(
            "/internal/v1/routes",
            get(
                |State(r): State<Relay>, Query(q): Query<After>| async move {
                    forward(&r, "/agent/v1/routes", q.after).await
                },
            ),
        )
        .route(
            "/internal/v1/tls",
            get(
                |State(r): State<Relay>, Query(q): Query<After>| async move {
                    forward(&r, "/agent/v1/tls", q.after).await
                },
            ),
        )
        .layer(middleware::from_fn_with_state(relay.clone(), auth))
        .with_state(relay);
    axum::serve(listener, app).await.map_err(|e| e.to_string())
}
