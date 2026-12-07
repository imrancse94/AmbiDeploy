//! Privileged Docker worker.
//!
//! The only AmbiDeploy process with Docker socket access. It listens on a
//! Unix socket (mode 0660, group-restricted) and requires a bearer token on
//! every request. Its API is intentionally narrow (see
//! `ambideploy_core::worker_api`).

pub mod docker;

use std::path::Path;
use std::sync::Arc;

use axum::extract::{Path as AxPath, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;

use ambideploy_core::worker_api::{
    LogsResponse, PullRequest, RunRequest, StopRequest, WorkerError,
};

use crate::docker::{DockerOps, WorkerOpError};

#[derive(Clone)]
pub struct WorkerState {
    pub docker: DockerOps,
    pub token: Arc<String>,
}

impl IntoResponse for WorkerOpError {
    fn into_response(self) -> Response {
        let code = match self {
            WorkerOpError::NotFound => StatusCode::NOT_FOUND,
            WorkerOpError::Invalid(_) => StatusCode::BAD_REQUEST,
            WorkerOpError::Docker(_) => StatusCode::BAD_GATEWAY,
        };
        (
            code,
            Json(WorkerError {
                error: self.to_string(),
            }),
        )
            .into_response()
    }
}

async fn auth(State(st): State<WorkerState>, req: Request, next: Next) -> Response {
    let ok = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| {
            use subtle::ConstantTimeEq;
            t.len() == st.token.len() && bool::from(t.as_bytes().ct_eq(st.token.as_bytes()))
        });
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(WorkerError {
                error: "unauthorized".into(),
            }),
        )
            .into_response();
    }
    next.run(req).await
}

#[derive(Deserialize)]
struct ListQuery {
    app_id: Option<String>,
}

#[derive(Deserialize)]
struct LogsQuery {
    tail: Option<u32>,
}

pub fn router(state: WorkerState) -> Router {
    Router::new()
        .route("/v1/system", get(|State(s): State<WorkerState>| async move { s.docker.system_info().await.map(Json) }))
        .route(
            "/v1/images/pull",
            post(|State(s): State<WorkerState>, Json(r): Json<PullRequest>| async move { s.docker.pull(&r).await.map(Json) }),
        )
        .route(
            "/v1/containers",
            get(|State(s): State<WorkerState>, Query(q): Query<ListQuery>| async move {
                s.docker.list_managed(q.app_id.as_deref()).await.map(Json)
            })
            .post(|State(s): State<WorkerState>, Json(r): Json<RunRequest>| async move { s.docker.run(&r).await.map(Json) }),
        )
        .route(
            "/v1/containers/{id}",
            get(|State(s): State<WorkerState>, AxPath(id): AxPath<String>| async move {
                s.docker.inspect_managed(&id).await.map(Json)
            })
            .delete(|State(s): State<WorkerState>, AxPath(id): AxPath<String>| async move {
                s.docker.remove(&id).await.map(|_| StatusCode::NO_CONTENT)
            }),
        )
        .route(
            "/v1/containers/{id}/stop",
            post(|State(s): State<WorkerState>, AxPath(id): AxPath<String>, Json(r): Json<StopRequest>| async move {
                s.docker.stop(&id, r.timeout_secs).await.map(|_| StatusCode::NO_CONTENT)
            }),
        )
        .route(
            "/v1/containers/{id}/logs",
            get(|State(s): State<WorkerState>, AxPath(id): AxPath<String>, Query(q): Query<LogsQuery>| async move {
                s.docker.logs(&id, q.tail.unwrap_or(200)).await.map(|lines| Json(LogsResponse { lines }))
            }),
        )
        .layer(middleware::from_fn_with_state(state.clone(), auth))
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(state)
}

/// Bind the Unix socket with restrictive permissions and serve forever.
pub async fn serve(socket: &Path, state: WorkerState) -> std::io::Result<()> {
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
    tracing::info!(socket = %socket.display(), "worker listening");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}
