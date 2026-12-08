//! Remote agents: enrollment and heartbeats over mutual TLS.
//!
//! The listener is off unless `[agents]` is configured. Agents connect
//! out to it; the control plane never connects to them. A join code carries
//! the CA certificate, so the agent knows whom it is talking to before it
//! sends the one-time token. Afterwards the client certificate is the
//! identity, and deleting the server revokes it.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use ambideploy_database::RemoteServer;
use ambideploy_security::{self as sec, pki};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::AppState;
use crate::tunnel::{Task, TaskResult};

pub const JOIN_PREFIX: &str = "ambi-join.";
const JOIN_TTL_SECS: i64 = 15 * 60;
/// Without a heartbeat for this long, a server counts as offline.
pub const OFFLINE_AFTER_SECS: i64 = 90;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_LIMIT: Duration = Duration::from_secs(60);
const MAX_CONNECTIONS: usize = 256;
/// How long a poll for work is held open (under the connection limit).
const POLL_WAIT: Duration = Duration::from_secs(25);
const MAX_RESULT_BODY: usize = 3 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct JoinCode {
    pub url: String,
    pub token: String,
    pub ca_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    pub csr_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CertificateReply {
    pub cert_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RenewRequest {
    pub csr_pem: String,
}

/// A remote proxy asking for configuration newer than `after`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SyncRequest {
    pub after: u64,
}

/// What an agent reports about its server.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Heartbeat {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub cpu_percent: f32,
    pub memory_used: u64,
    pub memory_total: u64,
    pub disk_used: u64,
    pub disk_total: u64,
}

const CA_CERT: &str = "agent_ca_cert";
const CA_KEY: &str = "agent_ca_key_enc";

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::Internal(e.to_string())
}

/// `(certificate, private key)` of the agent CA, created on first use.
async fn ca(st: &AppState) -> Result<(String, String), ApiError> {
    static CREATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = CREATE.lock().await;
    if let (Some(cert), Some(enc)) = (
        st.db.get_setting(CA_CERT).await?,
        st.db.get_setting(CA_KEY).await?,
    ) {
        let key = st.secrets.decrypt_string(&enc, CA_KEY).map_err(internal)?;
        return Ok((cert, key));
    }
    let new = pki::generate_ca().map_err(internal)?;
    let enc = st
        .secrets
        .encrypt(new.key_pem.as_bytes(), CA_KEY)
        .map_err(internal)?;
    st.db.set_setting(CA_KEY, &enc).await?;
    st.db.set_setting(CA_CERT, &new.cert_pem).await?;
    Ok((new.cert_pem, new.key_pem))
}

/// The address agents are told to connect to.
fn public_url(st: &AppState) -> Result<String, ApiError> {
    let a = &st.cfg.agents;
    let (Some(listen), Some(host)) = (a.listen, a.host.as_deref()) else {
        return Err(ApiError::Conflict(
            "agent connections are off: set [agents] listen and host in the configuration".into(),
        ));
    };
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Ok(format!("https://{host}:{}", listen.port()))
}

async fn audit(st: &AppState, user: Option<&str>, action: &str, target: &str) {
    let _ = st.db.audit(user, action, Some(target), None, None).await;
}

pub async fn list(st: &AppState, u: &AuthUser) -> Result<Vec<RemoteServer>, ApiError> {
    u.require_admin()?;
    Ok(st.db.list_remote_servers().await?)
}

/// Register a server; returns `(id, join code)`. The code is shown once and
/// works once, for 15 minutes.
pub async fn add(st: &AppState, u: &AuthUser, name: &str) -> Result<(String, String), ApiError> {
    u.require_admin()?;
    // A join code grants a machine identity: signed-in administrators only.
    if u.via_token {
        return Err(ApiError::Forbidden);
    }
    let name = name.trim();
    ambideploy_core::source::validate_volume_name(name)
        .map_err(|_| ApiError::BadRequest("server name must be letters, digits and '-'".into()))?;
    let url = public_url(st)?;
    let (ca_pem, _) = ca(st).await?;
    let token = sec::random_token(32);
    let id = st
        .db
        .add_remote_server(name, &sec::sha256_hex(token.as_bytes()), JOIN_TTL_SECS)
        .await?;
    let code = serde_json::to_vec(&JoinCode { url, token, ca_pem }).map_err(internal)?;
    audit(st, Some(&u.user.id), "server.add", name).await;
    Ok((id, format!("{JOIN_PREFIX}{}", URL_SAFE_NO_PAD.encode(code))))
}

/// Remove a server; its certificate stops being accepted at once.
pub async fn delete(st: &AppState, u: &AuthUser, id: &str) -> Result<(), ApiError> {
    u.require_admin()?;
    let apps = st.db.list_applications(None).await?;
    let used: Vec<&str> = apps
        .iter()
        .filter(|a| a.server_id.as_deref() == Some(id))
        .map(|a| a.name.as_str())
        .collect();
    if !used.is_empty() {
        return Err(ApiError::Conflict(format!(
            "delete these applications first: {}",
            used.join(", ")
        )));
    }
    if !st.db.delete_remote_server(id).await? {
        return Err(ApiError::NotFound);
    }
    st.agents.forget(id);
    st.edges.forget(id);
    audit(st, Some(&u.user.id), "server.delete", id).await;
    Ok(())
}

// ------------------------------------------------------------ listener side

/// SHA-256 of the client certificate of this connection, if one was sent.
/// The TLS layer has already checked that the agent CA signed it.
#[derive(Clone)]
struct Peer(Option<String>);

async fn enroll(
    State(st): State<AppState>,
    Json(r): Json<EnrollRequest>,
) -> Result<Json<CertificateReply>, ApiError> {
    let hash = sec::sha256_hex(r.token.as_bytes());
    let id = st
        .db
        .server_for_join_token(&hash)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let (_, key) = ca(&st).await?;
    let cert_pem = pki::sign_agent(&key, &r.csr_pem, &id)
        .map_err(|_| ApiError::BadRequest("invalid certificate request".into()))?;
    let print = pki::fingerprint(&cert_pem).map_err(internal)?;
    if !st.db.enroll_server(&hash, &print).await? {
        return Err(ApiError::Unauthorized);
    }
    audit(&st, None, "server.enrolled", &id).await;
    Ok(Json(CertificateReply { cert_pem }))
}

async fn server_id(st: &AppState, peer: &Peer) -> Result<String, ApiError> {
    let print = peer.0.as_deref().ok_or(ApiError::Unauthorized)?;
    st.db
        .server_for_certificate(print)
        .await?
        .ok_or(ApiError::Unauthorized)
}

async fn heartbeat(
    State(st): State<AppState>,
    Extension(peer): Extension<Peer>,
    Json(mut h): Json<Heartbeat>,
) -> Result<(), ApiError> {
    let id = server_id(&st, &peer).await?;
    for s in [&mut h.version, &mut h.os, &mut h.arch] {
        *s = s.chars().filter(|c| !c.is_control()).take(64).collect();
    }
    let info = serde_json::to_string(&h).map_err(internal)?;
    st.db.record_heartbeat(&id, &info).await?;
    Ok(())
}

async fn renew(
    State(st): State<AppState>,
    Extension(peer): Extension<Peer>,
    Json(r): Json<RenewRequest>,
) -> Result<Json<CertificateReply>, ApiError> {
    let id = server_id(&st, &peer).await?;
    let (_, key) = ca(&st).await?;
    let cert_pem = pki::sign_agent(&key, &r.csr_pem, &id)
        .map_err(|_| ApiError::BadRequest("invalid certificate request".into()))?;
    let print = pki::fingerprint(&cert_pem).map_err(internal)?;
    st.db.set_next_certificate(&id, &print).await?;
    Ok(Json(CertificateReply { cert_pem }))
}

async fn next_task(
    State(st): State<AppState>,
    Extension(peer): Extension<Peer>,
) -> Result<Json<Option<Task>>, ApiError> {
    let id = server_id(&st, &peer).await?;
    Ok(Json(st.agents.poll(&id, POLL_WAIT).await))
}

async fn task_result(
    State(st): State<AppState>,
    Extension(peer): Extension<Peer>,
    Path(task): Path<String>,
    body: axum::body::Body,
) -> Result<(), ApiError> {
    // Identify the agent before reading a large body.
    let id = server_id(&st, &peer).await?;
    let bytes = axum::body::to_bytes(body, MAX_RESULT_BODY)
        .await
        .map_err(|_| ApiError::BadRequest("result too large".into()))?;
    let result: TaskResult = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::BadRequest("invalid result".into()))?;
    if !st.agents.complete(&id, &task, result) {
        return Err(ApiError::NotFound);
    }
    Ok(())
}

async fn proxy_routes(
    State(st): State<AppState>,
    Extension(peer): Extension<Peer>,
    Json(r): Json<SyncRequest>,
) -> Result<Json<Option<ambideploy_core::routing::RouteSnapshot>>, ApiError> {
    let id = server_id(&st, &peer).await?;
    Ok(Json(
        crate::edge::poll_routes(&st, &id, r.after, POLL_WAIT).await?,
    ))
}

async fn proxy_tls(
    State(st): State<AppState>,
    Extension(peer): Extension<Peer>,
    Json(r): Json<SyncRequest>,
) -> Result<Json<Option<ambideploy_core::tls::TlsSnapshot>>, ApiError> {
    let id = server_id(&st, &peer).await?;
    Ok(Json(
        crate::edge::poll_tls(&st, &id, r.after, POLL_WAIT).await?,
    ))
}

async fn tls_config(st: &AppState) -> Result<rustls::ServerConfig, ApiError> {
    ambideploy_acme::install_crypto_provider();
    let host = st
        .cfg
        .agents
        .host
        .clone()
        .ok_or_else(|| internal("agents.host is not set"))?;
    let (ca_pem, ca_key) = ca(st).await?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).map_err(internal)?)
        .map_err(internal)?;
    // Enrollment has no certificate yet; every other request requires one.
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()
        .map_err(internal)?;
    let server = pki::server_certificate(&ca_key, &host).map_err(internal)?;
    let chain = vec![CertificateDer::from_pem_slice(server.cert_pem.as_bytes()).map_err(internal)?];
    let key = PrivateKeyDer::from_pem_slice(server.key_pem.as_bytes()).map_err(internal)?;
    rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(internal)
}

/// Serve agents on `listener` until the task is dropped.
pub async fn serve(st: AppState, listener: TcpListener) -> Result<(), ApiError> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config(&st).await?));
    let app = Router::new()
        .route("/agent/v1/enroll", post(enroll))
        .route("/agent/v1/heartbeat", post(heartbeat))
        .route("/agent/v1/renew", post(renew))
        .route("/agent/v1/routes", post(proxy_routes))
        .route("/agent/v1/tls", post(proxy_tls))
        .route("/agent/v1/tasks", post(next_task))
        .route("/agent/v1/tasks/{id}", post(task_result))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(st);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (acceptor, app) = (acceptor.clone(), app.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let Ok(Ok(tls)) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
            else {
                return;
            };
            let peer = Peer(
                tls.get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| sec::sha256_hex(c)),
            );
            let service = TowerToHyperService::new(app.layer(Extension(peer)));
            let conn = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(tls), service);
            let _ = tokio::time::timeout(CONNECTION_LIMIT, conn).await;
        });
    }
}
