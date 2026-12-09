//! AmbiDeploy control plane: Axum REST API, Leptos SSR dashboard, deployment
//! engine and route publication. Has no Docker socket access; container
//! operations go to the privileged worker.

pub mod access;
pub mod agent_client;
pub mod agent_exec;
pub mod agent_proxy;
pub mod agents;
pub mod api_v1;
pub mod auth;
pub mod backup;
pub mod databases;
pub mod edge;
pub mod engine;
pub mod error;
pub mod internal;
pub mod monitor;
pub mod notifications;
pub mod openapi;
pub mod remote;
pub mod remote_dashboard;
pub mod service;
pub mod state;
pub mod tls;
pub mod tokens;
pub mod tunnel;
pub mod two_factor;
pub mod ui;
pub mod ui_account;
pub mod ui_data;
pub mod ui_notifications;
pub mod ui_routing;
pub mod ui_servers;
pub mod ui_updates;
pub mod ui_users;
pub mod updates;
pub mod users;
pub mod webhook;
pub mod worker_client;
pub mod ws;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use tokio::sync::{Notify, watch};

use ambideploy_core::config::Config;
use ambideploy_database::Db;
use ambideploy_security::SecretBox;

pub use state::AppState;
use state::Inner;
use worker_client::WorkerClient;

/// Security headers on every response.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    resp
}

/// Cross-origin state-changing requests are refused outright.
async fn origin_guard(req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && !auth::same_origin(req.headers()) {
        return (StatusCode::FORBIDDEN, "cross-origin request refused").into_response();
    }
    next.run(req).await
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .merge(ui::router())
        .merge(ui_account::router())
        .merge(ui_data::router())
        .merge(ui_notifications::router())
        .merge(ui_routing::router())
        .merge(ui_servers::router())
        .merge(ui_updates::router())
        .merge(ui_users::router())
        .nest("/api/v1", api_v1::router())
        .layer(middleware::from_fn(origin_guard))
        .layer(middleware::from_fn(security_headers))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .with_state(state)
}

pub struct CoreOptions {
    pub config: Config,
    pub worker_token: String,
    pub proxy_token: String,
    pub secret_box: SecretBox,
}

/// Build the shared state (used by `serve` and by tests).
pub async fn make_state(
    db: Db,
    opts: CoreOptions,
) -> Result<AppState, ambideploy_database::DbError> {
    let cfg = opts.config;
    let latest = db
        .latest_route_snapshot()
        .await?
        .map(|s| s.version)
        .unwrap_or(0);
    Ok(AppState(Arc::new(Inner {
        db,
        worker: WorkerClient::new(cfg.worker.socket.clone(), opts.worker_token),
        agents: Default::default(),
        edges: Default::default(),
        routes_changed: watch::channel(0).0,
        routes_tx: watch::channel(latest).0,
        proxy_seen: watch::channel(0).0,
        engine_wake: Notify::new(),
        proxy_admin: Some((cfg.proxy.admin_socket.clone(), opts.proxy_token)),
        // Secure cookies only when the dashboard itself is served over
        // HTTPS; an SSH-tunnelled http://127.0.0.1 dashboard needs plain ones.
        secure_cookies: (cfg.core.public_domain.is_none() || cfg.core.public_dashboard)
            && cfg
                .core
                .public_url
                .as_deref()
                .is_some_and(|u| u.starts_with("https://")),
        max_drain_secs: 300,
        tls: tls::TlsHub::default(),
        secrets: opts.secret_box,
        cfg,
    })))
}

/// Run the control plane: migrations, deployment engine, route sync socket,
/// periodic cleanup and the HTTP server. Returns when the server stops.
pub async fn serve(opts: CoreOptions) -> anyhow_lite::Result<()> {
    let cfg = opts.config.clone();
    std::fs::create_dir_all(cfg.data_dir())?;
    let db = Db::open(&cfg.database_path()).await?;
    let proxy_token = opts.proxy_token.clone();
    let state = make_state(db, opts).await?;

    tokio::spawn(engine::run(state.clone()));
    tokio::spawn(tls::run(state.clone()));
    tokio::spawn(backup::scheduler(state.clone()));
    tokio::spawn(notifications::run(state.clone()));
    tokio::spawn(updates::run(state.clone()));
    if let Some(addr) = cfg.agents.listen {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!(%addr, "agent listener");
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = agents::serve(st, listener).await {
                tracing::error!(error = %e, "agent listener failed");
            }
        });
    }
    {
        let st = state.clone();
        tokio::spawn(async move { databases::reconcile(&st).await });
    }
    {
        let st = state.clone();
        let sock = cfg.proxy.routes_socket.clone();
        let token = proxy_token.clone();
        tokio::spawn(async move {
            if let Err(e) = internal::serve_routes_socket(&sock, st, token).await {
                tracing::error!(error = %e, "route sync socket failed");
            }
        });
    }
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(600));
            loop {
                t.tick().await;
                if let Err(e) = st.db.purge_expired().await {
                    tracing::warn!(error = %e, "purge failed");
                }
            }
        });
    }

    if let Some(addr) = cfg.core.remote_listen {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!(%addr, "dashboard over HTTPS");
        let (app, data) = (router(state.clone()), cfg.data_dir());
        tokio::spawn(async move {
            if let Err(e) = remote_dashboard::serve(app, listener, &data).await {
                tracing::error!(error = %e, "HTTPS dashboard failed");
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(cfg.core.listen).await?;
    tracing::info!(addr = %cfg.core.listen, "control plane listening");
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

/// Tiny boxed-error result so the binary can use `?` on mixed errors.
pub mod anyhow_lite {
    pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
}
