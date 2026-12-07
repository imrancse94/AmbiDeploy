//! Minimal authenticated HTTP/1.1 client over Unix domain sockets.
//!
//! Used for the narrowly scoped internal channels:
//! * core  -> worker (`worker.sock`): container operations
//! * proxy -> core   (`routes.sock`): route snapshot sync
//!
//! Every request carries a bearer token read from a 0600 secret file; the
//! socket file itself is additionally protected by filesystem permissions.

use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;

/// Upper bound for any IPC response body.
pub const MAX_IPC_RESPONSE: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct IpcResponse {
    pub status: u16,
    pub body: Bytes,
}

impl IpcResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("cannot connect to {0}: {1}")]
    Connect(String, std::io::Error),
    #[error("ipc http error: {0}")]
    Http(String),
    #[error("ipc request timed out")]
    Timeout,
}

/// Send one request. `body` is sent as JSON when present.
pub async fn request(
    socket: &Path,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<IpcResponse, IpcError> {
    let fut = async {
        let stream = UnixStream::connect(socket)
            .await
            .map_err(|e| IpcError::Connect(socket.display().to_string(), e))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| IpcError::Http(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let has_body = body.is_some();
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "ambideploy.internal")
            .header("authorization", format!("Bearer {token}"));
        if has_body {
            req = req.header("content-type", "application/json");
        }
        let req = req
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| IpcError::Http(e.to_string()))?;
        let resp = sender.send_request(req).await.map_err(|e| IpcError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = Limited::new(resp.into_body(), MAX_IPC_RESPONSE)
            .collect()
            .await
            .map_err(|e| IpcError::Http(e.to_string()))?
            .to_bytes();
        Ok(IpcResponse { status, body })
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| IpcError::Timeout)?
}

/// Read a token file, trimming whitespace.
pub fn read_token(path: &Path) -> std::io::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}
