//! Privileged Docker worker.
//!
//! The only AmbiDeploy process with Docker socket access. It listens on a
//! Unix socket (mode 0660, group-restricted) and requires a bearer token on
//! every request. Its API is intentionally narrow (see
//! `ambideploy_core::worker_api`).

pub mod build;
pub mod compose;
pub mod database;
pub mod docker;
pub mod session;

use std::path::Path;
use std::sync::Arc;

use axum::extract::{Path as AxPath, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tokio::sync::mpsc;

mod bytes_crate {
    pub use axum::body::Bytes;
}

use ambideploy_core::worker_api::{
    BuildEvent, BuildRequest, ComposeRequest, DatabaseRequest, LogsResponse, PruneImagesRequest,
    PullRequest, RunRequest, StopRequest, WorkerError,
};

use crate::docker::{DockerOps, WorkerOpError};

#[derive(Clone)]
pub struct WorkerState {
    pub docker: DockerOps,
    pub token: Arc<String>,
    pub build: Arc<build::BuildEnv>,
    /// Bounds concurrent builds (CPU and disk heavy).
    pub build_slots: Arc<tokio::sync::Semaphore>,
    pub sessions: session::Limits,
}

/// Stream a long-running operation as newline-delimited JSON events. The
/// operation runs in its own task; if the client disconnects the event
/// channel closes and subprocesses are killed.
pub fn ndjson_stream<F, Fut>(f: F) -> Response
where
    F: FnOnce(mpsc::Sender<BuildEvent>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = BuildEvent> + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<BuildEvent>(64);
    tokio::spawn(async move {
        let done_tx = tx.clone();
        let fin = f(tx).await;
        let _ = done_tx.send(fin).await;
    });
    let stream = tokio_stream_lines(rx);
    Response::builder()
        .header("content-type", "application/x-ndjson")
        .body(axum::body::Body::from_stream(stream))
        .expect("static response")
}

fn tokio_stream_lines(
    rx: mpsc::Receiver<BuildEvent>,
) -> impl futures_util::Stream<Item = Result<bytes_crate::Bytes, std::io::Error>> {
    futures_util::stream::unfold(rx, |mut rx| async move {
        let ev = rx.recv().await?;
        let mut line = serde_json::to_vec(&ev).unwrap_or_default();
        line.push(b'\n');
        Some((Ok(bytes_crate::Bytes::from(line)), rx))
    })
}

async fn compose_handler(State(s): State<WorkerState>, Json(r): Json<ComposeRequest>) -> Response {
    if let Err(e) = r.validate() {
        return WorkerOpError::Invalid(e.to_string()).into_response();
    }
    ndjson_stream(move |tx| async move {
        let _slot = match s.build_slots.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return BuildEvent::Error("worker shutting down".into()),
        };
        compose::deploy(&s.build, &s.docker, r, tx).await
    })
}

async fn build_handler(State(s): State<WorkerState>, Json(r): Json<BuildRequest>) -> Response {
    if let Err(e) = r.validate() {
        return WorkerOpError::Invalid(e.to_string()).into_response();
    }
    ndjson_stream(move |tx| async move {
        let _slot = match s.build_slots.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                build::log(&tx, "waiting for a free build slot…").await;
                match s.build_slots.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => return BuildEvent::Error("worker shutting down".into()),
                }
            }
        };
        build::build(&s.build, r, tx).await
    })
}

impl WorkerState {
    pub fn new(
        docker: DockerOps,
        token: String,
        build: build::BuildEnv,
        build_slots: usize,
    ) -> Self {
        Self {
            docker,
            token: Arc::new(token),
            build: Arc::new(build),
            build_slots: Arc::new(tokio::sync::Semaphore::new(build_slots.clamp(1, 8))),
            sessions: session::Limits::default(),
        }
    }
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

async fn database_dump(State(s): State<WorkerState>, AxPath(id): AxPath<String>) -> Response {
    let (tx, rx) = mpsc::channel::<bytes_crate::Bytes>(16);
    tokio::spawn(async move { s.docker.dump_database(&id, tx).await });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let b = rx.recv().await?;
        Some((Ok::<_, std::io::Error>(b), rx))
    });
    Response::builder()
        .header("content-type", "application/octet-stream")
        .body(axum::body::Body::from_stream(stream))
        .expect("static response")
}

async fn database_restore(
    State(s): State<WorkerState>,
    AxPath(id): AxPath<String>,
    body: axum::body::Body,
) -> Response {
    match s
        .docker
        .restore_database(&id, body.into_data_stream())
        .await
    {
        Ok(r) => Json(r).into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct PurgeQuery {
    #[serde(default)]
    purge: bool,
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
        .route("/v1/builds", post(build_handler))
        .route("/v1/containers/{id}/follow", get(session::follow_logs))
        .route("/v1/containers/{id}/shell", get(session::shell))
        .route("/v1/compose", post(compose_handler))
        .route(
            "/v1/images/prune",
            post(|State(s): State<WorkerState>, Json(r): Json<PruneImagesRequest>| async move {
                s.docker.prune_images(&r).await.map(|n| Json(serde_json::json!({ "removed": n })))
            }),
        )
        .route(
            "/v1/databases",
            post(|State(s): State<WorkerState>, Json(r): Json<DatabaseRequest>| async move {
                s.docker.ensure_database(&r).await.map(Json)
            }),
        )
        .route(
            "/v1/databases/{id}",
            get(|State(s): State<WorkerState>, AxPath(id): AxPath<String>| async move {
                s.docker.database_status(&id).await.map(Json)
            })
            .delete(|State(s): State<WorkerState>, AxPath(id): AxPath<String>, Query(q): Query<PurgeQuery>| async move {
                s.docker.remove_database(&id, q.purge).await.map(|_| StatusCode::NO_CONTENT)
            }),
        )
        .route(
            "/v1/databases/{id}/start",
            post(|State(s): State<WorkerState>, AxPath(id): AxPath<String>| async move {
                s.docker.start_database(&id).await.map(Json)
            }),
        )
        .route(
            "/v1/databases/{id}/stop",
            post(|State(s): State<WorkerState>, AxPath(id): AxPath<String>| async move {
                s.docker.stop_database(&id).await.map(Json)
            }),
        )
        .route("/v1/databases/{id}/dump", post(database_dump))
        .route("/v1/databases/{id}/restore", post(database_restore))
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
