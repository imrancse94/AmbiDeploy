//! Long-lived container sessions: following logs and an interactive shell.
//!
//! Both are WebSockets on the worker socket, behind the same bearer token as
//! every other call, and only reach containers AmbiDeploy owns.
//!
//! Shell protocol: binary frames are terminal bytes in both directions; a
//! text frame `{"resize":[cols,rows]}` changes the terminal size.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use bollard::container::LogOutput;
use bollard::exec::{StartExecOptions, StartExecResults};
use bollard::models::ExecConfig;
use bollard::query_parameters::{LogsOptionsBuilder, ResizeExecOptionsBuilder};
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::WorkerState;
use crate::docker::WorkerOpError;

pub const MAX_LOG_FOLLOWERS: usize = 64;
pub const MAX_SHELLS: usize = 8;
const SHELL_IDLE: Duration = Duration::from_secs(15 * 60);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LINE: usize = 8 * 1024;

#[derive(Clone)]
pub struct Limits {
    pub logs: Arc<Semaphore>,
    pub shells: Arc<Semaphore>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            logs: Arc::new(Semaphore::new(MAX_LOG_FOLLOWERS)),
            shells: Arc::new(Semaphore::new(MAX_SHELLS)),
        }
    }
}

fn slot(s: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, WorkerOpError> {
    s.clone()
        .try_acquire_owned()
        .map_err(|_| WorkerOpError::Invalid("too many open sessions".into()))
}

async fn send(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(
        tokio::time::timeout(SEND_TIMEOUT, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

#[derive(Deserialize)]
pub struct FollowQuery {
    tail: Option<u32>,
}

/// One text frame per log line, until the container stops or the caller
/// disconnects.
pub async fn follow_logs(
    State(s): State<WorkerState>,
    Path(id): Path<String>,
    Query(q): Query<FollowQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let opened = async {
        let permit = slot(&s.sessions.logs)?;
        let c = s.docker.inspect_managed(&id).await?;
        Ok::<_, WorkerOpError>((permit, c.id))
    }
    .await;
    let (permit, id) = match opened {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let opts = LogsOptionsBuilder::default()
        .follow(true)
        .stdout(true)
        .stderr(true)
        .timestamps(true)
        .tail(&q.tail.unwrap_or(200).clamp(0, 5000).to_string())
        .build();
    let stream = s.docker.docker.logs(&id, Some(opts));
    ws.max_message_size(1024)
        .on_upgrade(move |mut socket| async move {
            let _permit = permit;
            let mut stream = stream;
            loop {
                tokio::select! {
                    item = stream.next() => {
                        let Some(Ok(chunk)) = item else { break };
                        for line in chunk.to_string().lines() {
                            let mut line = line.to_string();
                            if line.len() > MAX_LINE {
                                let mut end = MAX_LINE;
                                while !line.is_char_boundary(end) {
                                    end -= 1;
                                }
                                line.truncate(end);
                            }
                            if !send(&mut socket, Message::Text(line.into())).await {
                                return;
                            }
                        }
                    }
                    msg = socket.recv() => match msg {
                        None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                        Some(Ok(_)) => {}
                    },
                }
            }
            send(&mut socket, Message::Close(None)).await;
        })
}

#[derive(Deserialize)]
struct Control {
    resize: (u16, u16),
}

/// An interactive `/bin/sh` in the container, as the image's user.
pub async fn shell(
    State(s): State<WorkerState>,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let opened = async {
        let permit = slot(&s.sessions.shells)?;
        let c = s.docker.inspect_managed(&id).await?;
        let config = ExecConfig {
            cmd: Some(vec!["/bin/sh".into()]),
            attach_stdin: Some(true),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            tty: Some(true),
            env: Some(vec!["TERM=xterm-256color".into()]),
            ..Default::default()
        };
        let exec = s.docker.docker.create_exec(&c.id, config).await?;
        let options = StartExecOptions {
            tty: true,
            ..Default::default()
        };
        match s.docker.docker.start_exec(&exec.id, Some(options)).await? {
            StartExecResults::Attached { output, input } => Ok((permit, exec.id, output, input)),
            StartExecResults::Detached => {
                Err(WorkerOpError::Invalid("shell did not attach".into()))
            }
        }
    }
    .await;
    let (permit, exec_id, output, input) = match opened {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            run_shell(s, exec_id, output, input, socket).await;
        })
}

async fn run_shell<O, I>(
    s: WorkerState,
    exec_id: String,
    mut output: O,
    mut input: I,
    mut socket: WebSocket,
) where
    O: Stream<Item = Result<LogOutput, bollard::errors::Error>> + Unpin,
    I: AsyncWrite + Unpin,
{
    let idle = tokio::time::sleep(SHELL_IDLE);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            item = output.next() => {
                let Some(Ok(chunk)) = item else { break };
                if !send(&mut socket, Message::Binary(chunk.into_bytes())).await {
                    break;
                }
            }
            msg = socket.recv() => match msg {
                Some(Ok(Message::Binary(b))) => {
                    if input.write_all(&b).await.is_err() || input.flush().await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Text(t))) => {
                    if let Ok(c) = serde_json::from_str::<Control>(&t) {
                        let size = ResizeExecOptionsBuilder::default()
                            .w(i32::from(c.resize.0.clamp(1, 1000)))
                            .h(i32::from(c.resize.1.clamp(1, 1000)))
                            .build();
                        let _ = s.docker.docker.resize_exec(&exec_id, size).await;
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
            },
            () = &mut idle => break,
        }
        idle.as_mut()
            .reset(tokio::time::Instant::now() + SHELL_IDLE);
    }
    // Docker leaves an exec running when its client goes away, so ask the
    // shell to stop: interrupt, then end of input.
    let _ = tokio::time::timeout(SEND_TIMEOUT, async {
        let _ = input.write_all(b"\x03\nexit\n\x04").await;
        let _ = input.flush().await;
    })
    .await;
    send(&mut socket, Message::Close(None)).await;
}
