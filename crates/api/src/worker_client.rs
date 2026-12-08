//! Typed client for the privileged worker's Unix-socket API.

use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use ambideploy_core::ipc;
use ambideploy_core::worker_api::*;

use crate::agent_exec::{PROBE_PATH, ProbeReply, ProbeRequest};

#[derive(Debug, thiserror::Error)]
pub enum WorkerClientError {
    #[error("worker unreachable: {0}")]
    Unreachable(String),
    #[error("worker rejected request ({status}): {message}")]
    Rejected { status: u16, message: String },
    #[error("invalid worker response: {0}")]
    Decode(String),
}

impl WorkerClientError {
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable(_))
    }
}

#[derive(Clone, Debug)]
pub struct WorkerClient {
    socket: PathBuf,
    token: String,
    /// Set when the requests go to a remote server's agent instead.
    remote: Option<(crate::tunnel::Hub, String)>,
}

impl WorkerClient {
    pub fn new(socket: PathBuf, token: String) -> Self {
        Self {
            socket,
            token,
            remote: None,
        }
    }

    /// A client for the worker inside a remote server's agent. Only the
    /// operations of image deployments work there.
    pub fn remote(&self, hub: crate::tunnel::Hub, server_id: &str) -> Self {
        Self {
            // No local socket: anything not tunnelled must fail, not run here.
            socket: PathBuf::new(),
            token: String::new(),
            remote: Some((hub, server_id.to_string())),
        }
    }

    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }

    /// Health probe of a container, from the machine it runs on.
    pub async fn probe(
        &self,
        container_id: &str,
        addr: std::net::SocketAddr,
        path: Option<&str>,
    ) -> Result<bool, WorkerClientError> {
        if !self.is_remote() {
            let timeout = Duration::from_secs(3);
            return Ok(ipc::http_probe(addr, "localhost", path, timeout).await);
        }
        let req = ProbeRequest {
            container_id: container_id.into(),
            path: path.map(str::to_string),
        };
        Ok(self
            .call::<ProbeReply>("POST", PROBE_PATH, Some(&req), Duration::from_secs(30))
            .await?
            .is_some_and(|r| r.healthy))
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&impl Serialize>,
        timeout: Duration,
    ) -> Result<Option<T>, WorkerClientError> {
        let body = body.map(|b| serde_json::to_vec(b).expect("serializable"));
        let r = match &self.remote {
            None => ipc::request(&self.socket, method, path, &self.token, body, timeout)
                .await
                .map(|r| (r.status, r.body.to_vec()))
                .map_err(|e| WorkerClientError::Unreachable(e.to_string()))?,
            Some((hub, server)) => {
                let body = body.map(|b| String::from_utf8_lossy(&b).into_owned());
                hub.call(server, method, path, body, timeout)
                    .await
                    .map(|r| (r.status, r.body.into_bytes()))
                    .map_err(WorkerClientError::Unreachable)?
            }
        };
        let (status, bytes) = r;
        if !(200..300).contains(&status) {
            let message = serde_json::from_slice::<WorkerError>(&bytes)
                .map(|e| e.error)
                .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).chars().take(300).collect());
            return Err(WorkerClientError::Rejected { status, message });
        }
        if status == 204 || bytes.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| WorkerClientError::Decode(e.to_string()))
    }

    pub async fn system(&self) -> Result<SystemInfo, WorkerClientError> {
        self.call::<SystemInfo>("GET", "/v1/system", None::<&()>, Duration::from_secs(10))
            .await?
            .ok_or_else(|| WorkerClientError::Decode("empty".into()))
    }

    pub async fn pull(&self, req: &PullRequest) -> Result<PullResponse, WorkerClientError> {
        self.call(
            "POST",
            "/v1/images/pull",
            Some(req),
            Duration::from_secs(1800),
        )
        .await?
        .ok_or_else(|| WorkerClientError::Decode("empty".into()))
    }

    pub async fn run(&self, req: &RunRequest) -> Result<RunResponse, WorkerClientError> {
        self.call(
            "POST",
            "/v1/containers",
            Some(req),
            Duration::from_secs(300),
        )
        .await?
        .ok_or_else(|| WorkerClientError::Decode("empty".into()))
    }

    /// Run a streamed worker operation (build), forwarding each event to
    /// `events`. Returns the final event. Dropping the future cancels the
    /// operation in the worker.
    pub async fn stream(
        &self,
        path: &str,
        body: &impl Serialize,
        events: tokio::sync::mpsc::UnboundedSender<BuildEvent>,
    ) -> Result<BuildEvent, WorkerClientError> {
        let body = serde_json::to_vec(body).expect("serializable");
        let mut last: Option<BuildEvent> = None;
        let mut decode_err: Option<String> = None;
        let r = ipc::request_lines(
            &self.socket,
            "POST",
            path,
            &self.token,
            body,
            Duration::from_secs(2 * 3600),
            |line| match serde_json::from_str::<BuildEvent>(line) {
                Ok(BuildEvent::Log(l)) => {
                    let _ = events.send(BuildEvent::Log(l));
                }
                Ok(other) => last = Some(other),
                Err(e) => decode_err = Some(e.to_string()),
            },
        )
        .await
        .map_err(|e| WorkerClientError::Unreachable(e.to_string()))?;
        if !r.is_success() {
            let message = serde_json::from_slice::<WorkerError>(&r.body)
                .map(|e| e.error)
                .unwrap_or_else(|_| String::from_utf8_lossy(&r.body).chars().take(300).collect());
            return Err(WorkerClientError::Rejected {
                status: r.status,
                message,
            });
        }
        if let Some(e) = decode_err {
            return Err(WorkerClientError::Decode(e));
        }
        last.ok_or_else(|| {
            WorkerClientError::Decode("worker closed the stream without a result".into())
        })
    }

    pub async fn prune_images(&self, req: &PruneImagesRequest) -> Result<(), WorkerClientError> {
        self.call::<serde_json::Value>(
            "POST",
            "/v1/images/prune",
            Some(req),
            Duration::from_secs(300),
        )
        .await
        .map(|_| ())
    }

    pub async fn inspect(&self, id: &str) -> Result<ContainerStatus, WorkerClientError> {
        self.call::<ContainerStatus>(
            "GET",
            &format!("/v1/containers/{}", enc(id)),
            None::<&()>,
            Duration::from_secs(30),
        )
        .await?
        .ok_or_else(|| WorkerClientError::Decode("empty".into()))
    }

    pub async fn list(
        &self,
        app_id: Option<&str>,
    ) -> Result<Vec<ContainerStatus>, WorkerClientError> {
        let path = match app_id {
            Some(a) => format!("/v1/containers?app_id={}", enc(a)),
            None => "/v1/containers".into(),
        };
        Ok(self
            .call("GET", &path, None::<&()>, Duration::from_secs(30))
            .await?
            .unwrap_or_default())
    }

    pub async fn stop(&self, id: &str, timeout_secs: u32) -> Result<(), WorkerClientError> {
        self.call::<serde_json::Value>(
            "POST",
            &format!("/v1/containers/{}/stop", enc(id)),
            Some(&StopRequest { timeout_secs }),
            Duration::from_secs(u64::from(timeout_secs) + 60),
        )
        .await
        .map(|_| ())
    }

    pub async fn remove(&self, id: &str) -> Result<(), WorkerClientError> {
        match self
            .call::<serde_json::Value>(
                "DELETE",
                &format!("/v1/containers/{}", enc(id)),
                None::<&()>,
                Duration::from_secs(120),
            )
            .await
        {
            Ok(_) => Ok(()),
            // Already gone: removal is idempotent.
            Err(WorkerClientError::Rejected { status: 404, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn logs(&self, id: &str, tail: u32) -> Result<Vec<String>, WorkerClientError> {
        let r: Option<LogsResponse> = self
            .call(
                "GET",
                &format!("/v1/containers/{}/logs?tail={tail}", enc(id)),
                None::<&()>,
                Duration::from_secs(60),
            )
            .await?;
        Ok(r.map(|r| r.lines).unwrap_or_default())
    }
}

impl WorkerClient {
    pub async fn ensure_database(
        &self,
        req: &DatabaseRequest,
    ) -> Result<DatabaseStatus, WorkerClientError> {
        // Includes pulling the image on first use.
        self.call(
            "POST",
            "/v1/databases",
            Some(req),
            Duration::from_secs(1800),
        )
        .await?
        .ok_or_else(|| WorkerClientError::Decode("empty".into()))
    }

    pub async fn database_status(&self, id: &str) -> Result<DatabaseStatus, WorkerClientError> {
        self.call(
            "GET",
            &format!("/v1/databases/{}", enc(id)),
            None::<&()>,
            Duration::from_secs(30),
        )
        .await?
        .ok_or_else(|| WorkerClientError::Decode("empty".into()))
    }

    /// `action` is `start` or `stop`.
    pub async fn database_action(
        &self,
        id: &str,
        action: &str,
    ) -> Result<DatabaseStatus, WorkerClientError> {
        let action = if action == "start" { "start" } else { "stop" };
        self.call(
            "POST",
            &format!("/v1/databases/{}/{action}", enc(id)),
            None::<&()>,
            Duration::from_secs(180),
        )
        .await?
        .ok_or_else(|| WorkerClientError::Decode("empty".into()))
    }

    pub async fn remove_database(&self, id: &str, purge: bool) -> Result<(), WorkerClientError> {
        self.call::<serde_json::Value>(
            "DELETE",
            &format!("/v1/databases/{}?purge={purge}", enc(id)),
            None::<&()>,
            Duration::from_secs(180),
        )
        .await
        .map(|_| ())
    }

    /// Start a dump; the response body is the framed stream (see
    /// `worker_api::frame`).
    pub async fn dump_database(
        &self,
        id: &str,
    ) -> Result<hyper::body::Incoming, WorkerClientError> {
        let r = ipc::request_stream(
            &self.socket,
            "POST",
            &format!("/v1/databases/{}/dump", enc(id)),
            &self.token,
            "application/json",
            http_body_util::Empty::<bytes::Bytes>::new(),
        )
        .await
        .map_err(|e| WorkerClientError::Unreachable(e.to_string()))?;
        self.stream_ok(r).await
    }

    /// Stream a plaintext dump into the database's restore tool.
    pub async fn restore_database<B>(
        &self,
        id: &str,
        body: B,
    ) -> Result<RestoreResult, WorkerClientError>
    where
        B: hyper::body::Body<Data = bytes::Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let r = ipc::request_stream(
            &self.socket,
            "POST",
            &format!("/v1/databases/{}/restore", enc(id)),
            &self.token,
            "application/octet-stream",
            body,
        )
        .await
        .map_err(|e| WorkerClientError::Unreachable(e.to_string()))?;
        let body = self.stream_ok(r).await?;
        let bytes = ipc::read_bounded(body).await;
        serde_json::from_slice(&bytes).map_err(|e| WorkerClientError::Decode(e.to_string()))
    }

    async fn stream_ok(
        &self,
        r: hyper::Response<hyper::body::Incoming>,
    ) -> Result<hyper::body::Incoming, WorkerClientError> {
        let status = r.status().as_u16();
        let body = r.into_body();
        if (200..300).contains(&status) {
            return Ok(body);
        }
        let b = ipc::read_bounded(body).await;
        let message = serde_json::from_slice::<WorkerError>(&b)
            .map(|e| e.error)
            .unwrap_or_else(|_| String::from_utf8_lossy(&b).chars().take(300).collect());
        Err(WorkerClientError::Rejected { status, message })
    }
}

/// Container ids/names are `[A-Za-z0-9_.-]`; anything else is rejected by
/// replacing it so it can never alter the request path.
fn enc(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// A WebSocket to the worker (log following and shells).
pub type WorkerSocket = tokio_tungstenite::WebSocketStream<tokio::net::UnixStream>;

impl WorkerClient {
    pub async fn follow_logs(&self, id: &str) -> Result<WorkerSocket, WorkerClientError> {
        self.open_socket(&format!("/v1/containers/{}/follow", enc(id)))
            .await
    }

    pub async fn shell(&self, id: &str) -> Result<WorkerSocket, WorkerClientError> {
        self.open_socket(&format!("/v1/containers/{}/shell", enc(id)))
            .await
    }

    async fn open_socket(&self, path: &str) -> Result<WorkerSocket, WorkerClientError> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let fail = |e: String| WorkerClientError::Decode(format!("worker session: {e}"));
        let mut req = format!("ws://ambideploy.internal{path}")
            .into_client_request()
            .map_err(|e| fail(e.to_string()))?;
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {}", self.token)
                .parse()
                .map_err(|_| fail("bad token".into()))?,
        );
        let open = async {
            let stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|e| fail(e.to_string()))?;
            tokio_tungstenite::client_async(req, stream)
                .await
                .map(|(s, _)| s)
                .map_err(|e| fail(e.to_string()))
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), open)
            .await
            .map_err(|_| fail("timed out".into()))?
    }
}
