//! Running tasks on the agent's server.
//!
//! The agent decides what it will do: only the container operations an image
//! deployment needs are passed to the local worker. Builds, Compose,
//! databases and shells are refused whatever the control plane asks.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http_body_util::{BodyExt, Limited};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;

use ambideploy_core::worker_api::{RunRequest, RunResponse};

use crate::tunnel::{Task, TaskResult};

pub const PROBE_PATH: &str = "/agent/probe";
const MAX_RESULT: usize = 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub struct ProbeRequest {
    pub container_id: String,
    pub path: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ProbeReply {
    pub healthy: bool,
}

#[derive(Clone)]
pub struct Executor {
    worker: Router,
    token: String,
    /// Addresses of containers this agent started, for health probes.
    upstreams: Arc<Mutex<HashMap<String, SocketAddr>>>,
}

fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn allowed(method: &str, path: &str) -> bool {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let query_ok = query.is_empty()
        || query
            .split_once('=')
            .is_some_and(|(k, v)| matches!(k, "app_id" | "tail") && plain(v));
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    query_ok
        && match (method, parts.as_slice()) {
            ("GET", ["v1", "system"]) => true,
            ("POST", ["v1", "images", "pull"]) => true,
            ("GET" | "POST", ["v1", "containers"]) => true,
            ("GET" | "DELETE", ["v1", "containers", id]) => plain(id),
            ("POST", ["v1", "containers", id, "stop"]) => plain(id),
            ("GET", ["v1", "containers", id, "logs"]) => plain(id),
            _ => false,
        }
}

fn reply(status: u16, body: impl Into<String>) -> TaskResult {
    TaskResult {
        status,
        body: body.into(),
    }
}

fn refusal(status: u16, message: &str) -> TaskResult {
    reply(status, serde_json::json!({ "error": message }).to_string())
}

impl Executor {
    /// `worker` is the local worker's router and `token` its bearer token.
    pub fn new(worker: Router, token: String) -> Self {
        Self {
            worker,
            token,
            upstreams: Arc::default(),
        }
    }

    pub async fn run(&self, task: &Task) -> TaskResult {
        if task.method == "POST" && task.path == PROBE_PATH {
            return self.probe(task.body.as_deref().unwrap_or_default()).await;
        }
        if !allowed(&task.method, &task.path) {
            return refusal(403, "this agent does not run that operation");
        }
        let request = axum::http::Request::builder()
            .method(task.method.as_str())
            .uri(&task.path)
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .body(Body::from(task.body.clone().unwrap_or_default()));
        let Ok(request) = request else {
            return refusal(400, "invalid request");
        };
        let response = match self.worker.clone().oneshot(request).await {
            Ok(r) => r,
            Err(never) => match never {},
        };
        let status = response.status().as_u16();
        let Ok(body) = Limited::new(response.into_body(), MAX_RESULT)
            .collect()
            .await
        else {
            return refusal(502, "the answer is too large");
        };
        let body = String::from_utf8_lossy(&body.to_bytes()).into_owned();
        if task.method == "POST"
            && task.path == "/v1/containers"
            && status == 200
            && let Ok(r) = serde_json::from_str::<RunResponse>(&body)
            && let Ok(addr) = format!("{}:{}", r.upstream_host, r.upstream_port).parse()
        {
            let replica = task
                .body
                .as_deref()
                .and_then(|b| serde_json::from_str::<RunRequest>(b).ok());
            tracing::info!(
                container = %r.container_name,
                image = replica.as_ref().map(|q| q.image.as_str()).unwrap_or_default(),
                "started container"
            );
            self.upstreams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(r.container_id, addr);
        }
        reply(status, body)
    }

    async fn probe(&self, body: &str) -> TaskResult {
        let Ok(q) = serde_json::from_str::<ProbeRequest>(body) else {
            return refusal(400, "invalid probe");
        };
        let addr = self
            .upstreams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&q.container_id)
            .copied();
        let Some(addr) = addr else {
            return refusal(404, "this agent did not start that container");
        };
        let healthy = ambideploy_core::ipc::http_probe(
            addr,
            "localhost",
            q.path.as_deref(),
            Duration::from_secs(3),
        )
        .await;
        reply(
            200,
            serde_json::to_string(&ProbeReply { healthy }).unwrap_or_default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::allowed;

    #[test]
    fn only_container_operations_are_allowed() {
        for (m, p) in [
            ("GET", "/v1/system"),
            ("POST", "/v1/images/pull"),
            ("POST", "/v1/containers"),
            ("GET", "/v1/containers?app_id=a-1"),
            ("DELETE", "/v1/containers/abc"),
            ("GET", "/v1/containers/abc/logs?tail=30"),
        ] {
            assert!(allowed(m, p), "{m} {p}");
        }
        for (m, p) in [
            ("POST", "/v1/builds"),
            ("POST", "/v1/compose"),
            ("POST", "/v1/databases"),
            ("GET", "/v1/containers/abc/shell"),
            ("GET", "/v1/containers/abc/follow"),
            ("DELETE", "/v1/containers/.."),
            ("DELETE", "/v1/containers/a%2F.."),
            ("GET", "/v1/containers?x=1"),
            ("PUT", "/v1/containers/abc"),
        ] {
            assert!(!allowed(m, p), "{m} {p}");
        }
    }
}
