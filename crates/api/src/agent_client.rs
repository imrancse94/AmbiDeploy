//! The agent side: join a control plane, send heartbeats and, if allowed to
//! use Docker, run the deployment tasks queued for this server.

use std::path::Path;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use tokio::sync::Semaphore;

use ambideploy_security::{pki, write_secret_file};

use crate::agent_exec::Executor;
use crate::tunnel::Task;

use crate::agents::{
    CertificateReply, EnrollRequest, Heartbeat, JOIN_PREFIX, JoinCode, RenewRequest,
};

const INTERVAL: Duration = Duration::from_secs(30);
const TIMEOUT: Duration = Duration::from_secs(40);
const PARALLEL_TASKS: usize = 4;
/// Renew this long before the certificate expires.
const RENEW_BEFORE: Duration = Duration::from_secs(60 * 86_400);

/// Key and certificate share one file, so a renewal replaces both at once.
const IDENTITY: &str = "identity.pem";
const CA: &str = "ca.crt";
const URL: &str = "server.url";

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn read(dir: &Path, name: &str) -> Result<String, String> {
    let p = dir.join(name);
    std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
}

/// POST JSON, verifying the server against the CA from the join code only.
async fn post(
    url: &str,
    ca_pem: &str,
    identity: Option<(&str, &str)>,
    body: &impl Serialize,
) -> Result<Bytes, String> {
    ambideploy_acme::install_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).map_err(err)?)
        .map_err(err)?;
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let tls = match identity {
        Some((cert, key)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).map_err(err)?],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(err)?,
            )
            .map_err(err)?,
        None => builder.with_no_client_auth(),
    };
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new()).build(connector);
    let req = hyper::Request::post(url)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(body).map_err(err)?,
        )))
        .map_err(err)?;
    let send = async {
        let resp = client.request(req).await.map_err(|e| {
            let cause = std::error::Error::source(&e).map(|s| format!(": {s}"));
            format!("{e}{}", cause.unwrap_or_default())
        })?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), 4 * 1024 * 1024)
            .collect()
            .await
            .map_err(err)?
            .to_bytes();
        if status.is_success() {
            Ok(body)
        } else {
            Err(format!(
                "the control plane answered HTTP {}",
                status.as_u16()
            ))
        }
    };
    tokio::time::timeout(TIMEOUT, send)
        .await
        .map_err(|_| "timed out".to_string())?
}

fn store(dir: &Path, key: &str, cert: &str) -> Result<(), String> {
    write_secret_file(&dir.join(IDENTITY), format!("{key}{cert}").as_bytes()).map_err(err)
}

fn certificate(body: &Bytes) -> Result<String, String> {
    Ok(serde_json::from_slice::<CertificateReply>(body)
        .map_err(err)?
        .cert_pem)
}

/// Enroll with a join code and store the identity in `dir`.
pub async fn join(code: &str, dir: &Path) -> Result<(), String> {
    if dir.join(IDENTITY).exists() {
        return Err(format!(
            "{} already holds an agent identity; remove it to join again",
            dir.display()
        ));
    }
    let raw = code
        .trim()
        .strip_prefix(JOIN_PREFIX)
        .ok_or("not a join code")?;
    let code: JoinCode =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(raw).map_err(err)?).map_err(err)?;
    std::fs::create_dir_all(dir).map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(err)?;
    }
    let (key, csr_pem) = pki::agent_request().map_err(err)?;
    let reply = post(
        &format!("{}/agent/v1/enroll", code.url),
        &code.ca_pem,
        None,
        &EnrollRequest {
            token: code.token.clone(),
            csr_pem,
        },
    )
    .await?;
    let cert = certificate(&reply)?;
    std::fs::write(dir.join(CA), &code.ca_pem).map_err(err)?;
    std::fs::write(dir.join(URL), &code.url).map_err(err)?;
    store(dir, &key, &cert)
}

pub(crate) async fn call(dir: &Path, path: &str, body: &impl Serialize) -> Result<Bytes, String> {
    let identity = read(dir, IDENTITY)?;
    post(
        &format!("{}{path}", read(dir, URL)?.trim()),
        &read(dir, CA)?,
        Some((&identity, &identity)),
        body,
    )
    .await
}

pub async fn heartbeat(dir: &Path) -> Result<(), String> {
    let host = tokio::task::spawn_blocking(crate::monitor::snapshot)
        .await
        .map_err(err)?;
    let beat = Heartbeat {
        version: ambideploy_core::VERSION.into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        cpu_percent: host.cpu_pct,
        memory_used: host.mem_used,
        memory_total: host.mem_total,
        disk_used: host.disk_used,
        disk_total: host.disk_total,
    };
    call(dir, "/agent/v1/heartbeat", &beat).await.map(drop)
}

/// Replace the key and certificate. The old pair keeps working until the
/// new one is first used.
pub async fn renew(dir: &Path) -> Result<(), String> {
    let (key, csr_pem) = pki::agent_request().map_err(err)?;
    let reply = call(dir, "/agent/v1/renew", &RenewRequest { csr_pem }).await?;
    let cert = certificate(&reply)?;
    store(dir, &key, &cert)
}

fn needs_renewal(dir: &Path) -> bool {
    // Certificates are written when issued, so the file's age tells.
    let lifetime = Duration::from_secs(pki::AGENT_CERT_DAYS as u64 * 86_400);
    std::fs::metadata(dir.join(IDENTITY))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age + RENEW_BEFORE > lifetime)
}

/// Fetch one task, if any arrives, and run it in the background.
pub async fn work_once(
    dir: &Path,
    executor: &Executor,
    slots: &std::sync::Arc<Semaphore>,
) -> Result<(), String> {
    let slot = slots.clone().acquire_owned().await.map_err(err)?;
    let body = call(dir, "/agent/v1/tasks", &()).await?;
    let Some(task) = serde_json::from_slice::<Option<Task>>(&body).map_err(err)? else {
        return Ok(());
    };
    let (dir, executor) = (dir.to_path_buf(), executor.clone());
    tokio::spawn(async move {
        let _slot = slot;
        let result = executor.run(&task).await;
        let path = format!("/agent/v1/tasks/{}", task.id);
        if let Err(e) = call(&dir, &path, &result).await {
            tracing::warn!(error = %e, "cannot report a task result");
        }
    });
    Ok(())
}

async fn work(dir: std::path::PathBuf, executor: Executor) {
    let slots = std::sync::Arc::new(Semaphore::new(PARALLEL_TASKS));
    loop {
        if let Err(e) = work_once(&dir, &executor, &slots).await {
            tracing::warn!(error = %e, "cannot fetch work");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

/// Heartbeat forever and, with an executor, take on deployment work.
pub async fn run(dir: &Path, executor: Option<Executor>) -> Result<(), String> {
    read(dir, IDENTITY)?;
    if let Some(executor) = executor {
        tokio::spawn(work(dir.to_path_buf(), executor));
    }
    let mut tick = tokio::time::interval(INTERVAL);
    loop {
        tick.tick().await;
        if needs_renewal(dir)
            && let Err(e) = renew(dir).await
        {
            tracing::warn!(error = %e, "certificate renewal failed");
        }
        if let Err(e) = heartbeat(dir).await {
            tracing::warn!(error = %e, "heartbeat failed");
        }
    }
}
