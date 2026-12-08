//! Work handed to agents.
//!
//! Agents only connect out, so the control plane queues each worker request
//! for a server and the agent collects it with a long poll, runs it and
//! posts the answer back.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, oneshot};

/// An agent that has not asked for work for this long is not available.
const AGENT_GONE: Duration = Duration::from_secs(60);
const MAX_QUEUED: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub method: String,
    pub path: String,
    pub body: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TaskResult {
    pub status: u16,
    pub body: String,
}

#[derive(Default)]
struct Server {
    queue: VecDeque<Task>,
    waiting: HashMap<String, oneshot::Sender<TaskResult>>,
    last_poll: Option<Instant>,
    wake: Arc<Notify>,
}

#[derive(Clone, Default)]
pub struct Hub {
    servers: Arc<Mutex<HashMap<String, Server>>>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hub")
    }
}

/// Withdraws the task if the caller stops waiting.
struct Pending<'a> {
    hub: &'a Hub,
    server: &'a str,
    id: String,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.hub.with(self.server, |s| {
            s.waiting.remove(&self.id);
            s.queue.retain(|t| t.id != self.id);
        });
    }
}

impl Hub {
    fn with<T>(&self, server: &str, f: impl FnOnce(&mut Server) -> T) -> T {
        let mut all = self.servers.lock().unwrap_or_else(|e| e.into_inner());
        f(all.entry(server.to_string()).or_default())
    }

    pub async fn call(
        &self,
        server: &str,
        method: &str,
        path: &str,
        body: Option<String>,
        timeout: Duration,
    ) -> Result<TaskResult, String> {
        let id = ambideploy_security::random_token(24);
        let (tx, rx) = oneshot::channel();
        let task = Task {
            id: id.clone(),
            method: method.into(),
            path: path.into(),
            body,
        };
        self.with(server, |s| {
            if s.last_poll.is_none_or(|t| t.elapsed() > AGENT_GONE) {
                return Err("the server's agent is not connected for deployments".to_string());
            }
            if s.waiting.len() >= MAX_QUEUED {
                return Err("too much work is waiting for this server".to_string());
            }
            s.waiting.insert(id.clone(), tx);
            s.queue.push_back(task);
            s.wake.notify_one();
            Ok(())
        })?;
        let _pending = Pending {
            hub: self,
            server,
            id,
        };
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(_)) => Err("the agent disconnected".into()),
            Err(_) => Err("the agent did not answer in time".into()),
        }
    }

    /// The next task for `server`, waiting up to `wait` for one.
    pub async fn poll(&self, server: &str, wait: Duration) -> Option<Task> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let (task, wake) = self.with(server, |s| {
                s.last_poll = Some(Instant::now());
                (s.queue.pop_front(), s.wake.clone())
            });
            if task.is_some() {
                return task;
            }
            if tokio::time::timeout_at(deadline, wake.notified())
                .await
                .is_err()
            {
                return None;
            }
        }
    }

    /// Deliver an answer. Only the server the task was queued for can.
    pub fn complete(&self, server: &str, id: &str, result: TaskResult) -> bool {
        self.with(server, |s| s.waiting.remove(id))
            .is_some_and(|tx| tx.send(result).is_ok())
    }

    pub fn forget(&self, server: &str) {
        self.servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(server);
    }
}
