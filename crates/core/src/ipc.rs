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
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| IpcError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        let body = Limited::new(resp.into_body(), MAX_IPC_RESPONSE)
            .collect()
            .await
            .map_err(|e| IpcError::Http(e.to_string()))?
            .to_bytes();
        Ok(IpcResponse { status, body })
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| IpcError::Timeout)?
}

/// Upper bound for one line of a streamed response.
pub const MAX_STREAM_LINE: usize = 64 * 1024;

/// Send one JSON request and read a newline-delimited response, calling
/// `on_line` for each line as it arrives. A non-2xx status is returned as
/// an `IpcResponse` with the (bounded) body for the caller to decode.
/// Dropping the future closes the connection, which the worker treats as
/// cancellation.
pub async fn request_lines(
    socket: &Path,
    method: &str,
    path: &str,
    token: &str,
    body: Vec<u8>,
    timeout: Duration,
    mut on_line: impl FnMut(&str),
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
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "ambideploy.internal")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| IpcError::Http(e.to_string()))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| IpcError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        let mut body = resp.into_body();
        if !(200..300).contains(&status) {
            let b = Limited::new(body, MAX_IPC_RESPONSE)
                .collect()
                .await
                .map_err(|e| IpcError::Http(e.to_string()))?
                .to_bytes();
            return Ok(IpcResponse { status, body: b });
        }
        let mut buf: Vec<u8> = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| IpcError::Http(e.to_string()))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            buf.extend_from_slice(&data);
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&line[..line.len() - 1]);
                if !text.trim().is_empty() {
                    on_line(&text);
                }
            }
            if buf.len() > MAX_STREAM_LINE {
                return Err(IpcError::Http("streamed line too long".into()));
            }
        }
        if !buf.is_empty() {
            on_line(&String::from_utf8_lossy(&buf));
        }
        Ok(IpcResponse {
            status,
            body: Bytes::new(),
        })
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| IpcError::Timeout)?
}

/// Send a request with a streaming body and return the response with its
/// body unread, for binary streams (database dumps and restores). The
/// caller bounds the time; dropping the response closes the connection.
pub async fn request_stream<B>(
    socket: &Path,
    method: &str,
    path: &str,
    token: &str,
    content_type: &str,
    body: B,
) -> Result<hyper::Response<hyper::body::Incoming>, IpcError>
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|e| IpcError::Connect(socket.display().to_string(), e))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| IpcError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "ambideploy.internal")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", content_type)
        .body(body)
        .map_err(|e| IpcError::Http(e.to_string()))?;
    sender
        .send_request(req)
        .await
        .map_err(|e| IpcError::Http(e.to_string()))
}

/// Read a bounded error body from a streamed response.
pub async fn read_bounded(body: hyper::body::Incoming) -> Bytes {
    Limited::new(body, 64 * 1024)
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default()
}

/// Read a token file, trimming whitespace.
pub fn read_token(path: &Path) -> std::io::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

/// Active health probe. With `path`: HTTP/1.1 GET, healthy on 2xx/3xx.
/// Without: TCP connect succeeds.
pub async fn http_probe(
    addr: std::net::SocketAddr,
    host: &str,
    path: Option<&str>,
    timeout: Duration,
) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fut = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
        let Some(path) = path else { return Some(true) };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: AmbiDeploy-HealthCheck/1\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.ok()?;
        let mut buf = [0u8; 64];
        let mut n = 0;
        while n < 12 {
            let r = stream.read(&mut buf[n..]).await.ok()?;
            if r == 0 {
                break;
            }
            n += r;
        }
        let line = std::str::from_utf8(&buf[..n]).ok()?;
        let code: u16 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some((200..400).contains(&code))
    };
    matches!(tokio::time::timeout(timeout, fut).await, Ok(Some(true)))
}
