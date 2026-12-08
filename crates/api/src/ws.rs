//! WebSocket streams: deployment progress and server monitoring.
//!
//! Clients authenticate like the REST API (session cookie or bearer token).
//! A browser on another origin is refused, streams are limited per user and
//! in total, and access is checked again while a stream is open, so logging
//! out, revoking a token or removing a project member ends it.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use serde_json::{Value, json};

use ambideploy_core::model::DeploymentStatus;

use crate::access;
use crate::auth::{self, ApiUser, AuthUser};
use crate::error::ApiError;
use crate::state::AppState;

const MAX_PER_USER: usize = 8;
const MAX_TOTAL: usize = 128;
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const RECHECK: Duration = Duration::from_secs(5);
const LOG_POLL: Duration = Duration::from_secs(1);
const MONITOR_POLL: Duration = Duration::from_secs(5);
const LOG_BATCH: i64 = 500;
/// "Policy violation": access ended.
const CLOSE_POLICY: u16 = 1008;

static OPEN: Mutex<Option<HashMap<String, usize>>> = Mutex::new(None);

/// One open stream of a user; released on drop.
struct Slot(String);

impl Slot {
    fn take(user_id: &str) -> Result<Self, ApiError> {
        let mut guard = OPEN.lock().unwrap_or_else(|p| p.into_inner());
        let open = guard.get_or_insert_default();
        if open.values().sum::<usize>() >= MAX_TOTAL
            || open.get(user_id).copied().unwrap_or(0) >= MAX_PER_USER
        {
            return Err(ApiError::RateLimited);
        }
        *open.entry(user_id.to_string()).or_default() += 1;
        Ok(Self(user_id.to_string()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut guard = OPEN.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(open) = guard.as_mut()
            && let Some(n) = open.get_mut(&self.0)
        {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.0);
            }
        }
    }
}

/// Checks every stream needs before upgrading.
fn admit(headers: &HeaderMap, u: &AuthUser) -> Result<Slot, ApiError> {
    // Upgrades are GET requests, which the origin guard lets through.
    if !auth::same_origin(headers) {
        return Err(ApiError::Forbidden);
    }
    Slot::take(&u.user.id)
}

async fn send(socket: &mut WebSocket, v: &Value) -> bool {
    let msg = Message::Text(v.to_string().into());
    matches!(
        tokio::time::timeout(SEND_TIMEOUT, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn close(mut socket: WebSocket, code: u16, reason: &'static str) {
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    let _ = tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Close(Some(frame)))).await;
}

/// Wait for the next tick; false when the client has gone. Anything the
/// client sends besides closing is ignored.
async fn wait(socket: &mut WebSocket, tick: &mut tokio::time::Interval) -> bool {
    loop {
        tokio::select! {
            _ = tick.tick() => return true,
            msg = socket.recv() => match msg {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return false,
                Some(Ok(_)) => {}
            },
        }
    }
}

/// `{"type":"log",...}` lines and `{"type":"status",...}` changes; closes
/// after the deployment finishes.
pub async fn deployment(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    headers: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let slot = admit(&headers, &u)?;
    access::deployment(&st, &u, &id).await?;
    Ok(ws
        .max_message_size(4096)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            stream_deployment(st, u, id, socket).await;
        }))
}

async fn stream_deployment(st: AppState, u: AuthUser, id: String, mut socket: WebSocket) {
    let mut tick = tokio::time::interval(LOG_POLL);
    let mut checked = tokio::time::Instant::now();
    let mut user = u;
    let (mut after, mut status) = (0, String::new());
    while wait(&mut socket, &mut tick).await {
        if checked.elapsed() >= RECHECK {
            checked = tokio::time::Instant::now();
            match auth::revalidate(&st, &user).await {
                Ok(fresh) => user = fresh,
                Err(_) => return close(socket, CLOSE_POLICY, "access ended").await,
            }
        }
        // Status first: lines written before it finished are then included.
        let Ok((d, _)) = access::deployment(&st, &user, &id).await else {
            return close(socket, CLOSE_POLICY, "access ended").await;
        };
        loop {
            let Ok(lines) = st.db.deployment_logs_after(&id, after, LOG_BATCH).await else {
                return close(socket, 1011, "internal error").await;
            };
            let full = lines.len() as i64 == LOG_BATCH;
            for l in lines {
                after = l.id;
                let v = json!({ "type": "log", "id": l.id, "at": l.at, "line": l.line });
                if !send(&mut socket, &v).await {
                    return;
                }
            }
            if !full {
                break;
            }
        }
        if d.status != status {
            status = d.status.clone();
            let v = json!({ "type": "status", "status": d.status, "error": d.error });
            if !send(&mut socket, &v).await {
                return;
            }
        }
        if DeploymentStatus::parse(&d.status).is_some_and(|s| s.is_terminal()) {
            return close(socket, 1000, "finished").await;
        }
    }
}

/// Host figures every few seconds; administrators also get proxy counters.
pub async fn monitoring(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let slot = admit(&headers, &u)?;
    Ok(ws
        .max_message_size(4096)
        .on_upgrade(move |mut socket| async move {
            let _slot = slot;
            let mut tick = tokio::time::interval(MONITOR_POLL);
            let mut user = u;
            while wait(&mut socket, &mut tick).await {
                match auth::revalidate(&st, &user).await {
                    Ok(fresh) => user = fresh,
                    Err(_) => return close(socket, CLOSE_POLICY, "access ended").await,
                }
                let Ok(host) = tokio::task::spawn_blocking(crate::monitor::snapshot).await else {
                    return;
                };
                let mut v = json!({
                    "type": "system",
                    "cpu_percent": host.cpu_pct,
                    "memory_used": host.mem_used,
                    "memory_total": host.mem_total,
                    "disk_used": host.disk_used,
                    "disk_total": host.disk_total,
                    "load": [host.load.0, host.load.1, host.load.2],
                    "uptime_secs": host.uptime_secs,
                });
                if user.is_admin()
                    && let Some(m) = crate::internal::proxy_get(&st, "/metrics").await
                {
                    v["proxy"] = crate::internal::parse_metrics(&m)
                        .into_iter()
                        .map(|(k, val)| (k, Value::String(val)))
                        .collect::<serde_json::Map<_, _>>()
                        .into();
                }
                if !send(&mut socket, &v).await {
                    return;
                }
            }
        }))
}
