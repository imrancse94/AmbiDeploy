//! Durable deployment engine.
//!
//! Jobs live in SQLite (`deployment_jobs`). A bounded pool of workers claims
//! jobs (one running job per application) and drives each deployment through
//! the state machine. HTTP handlers only enqueue; they never block on a
//! deployment.
//!
//! Zero-downtime flow for image deployments:
//! pull -> start new containers (old keep serving) -> health check ->
//! register -> atomically switch the route snapshot -> wait for the proxy to
//! pick it up -> drain -> stop/remove old containers -> SUCCESS.
//! On failure before the switch the previous deployment keeps serving; on a
//! failure after the switch the previous deployment is restored.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use ambideploy_core::model::DeploymentStatus as S;
use ambideploy_core::worker_api::{PullRequest, RunRequest};
use ambideploy_database::{Application, Deployment, DeploymentContainer, DeploymentJob};

use crate::state::AppState;

const HEALTH_TIMEOUT: Duration = Duration::from_secs(120);
const DEPLOY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_WORKER_RETRIES: i64 = 5;

#[derive(Debug)]
enum Outcome {
    Failed(String),
    Cancelled,
}

impl From<crate::worker_client::WorkerClientError> for Outcome {
    fn from(e: crate::worker_client::WorkerClientError) -> Self {
        Outcome::Failed(e.to_string())
    }
}

impl From<ambideploy_database::DbError> for Outcome {
    fn from(e: ambideploy_database::DbError) -> Self {
        Outcome::Failed(format!("database: {e}"))
    }
}

impl From<crate::error::ApiError> for Outcome {
    fn from(e: crate::error::ApiError) -> Self {
        Outcome::Failed(match e {
            crate::error::ApiError::Internal(d) => d,
            other => other.to_string(),
        })
    }
}

/// Main loop. Runs until the process exits.
pub async fn run(state: AppState) {
    if let Err(e) = recover(&state).await {
        tracing::error!(error = %e, "deployment recovery failed");
    }
    let sem = Arc::new(Semaphore::new(
        state.cfg.core.deploy_concurrency.clamp(1, 16),
    ));
    loop {
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore never closed");
        match state.db.claim_next_job().await {
            Ok(Some(job)) => {
                let st = state.clone();
                tokio::spawn(async move {
                    execute(&st, job).await;
                    drop(permit);
                    st.engine_wake.notify_one();
                });
            }
            Ok(None) => {
                drop(permit);
                tokio::select! {
                    _ = state.engine_wake.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
            Err(e) => {
                drop(permit);
                tracing::error!(error = %e, "cannot claim deployment job");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

/// Crash recovery: finish jobs that were running when the process stopped.
async fn recover(state: &AppState) -> Result<(), ambideploy_database::DbError> {
    for job in state.db.take_interrupted_jobs().await? {
        let Some(dep) = state.db.get_deployment(&job.deployment_id).await? else {
            state.db.finish_job(&job.id).await?;
            continue;
        };
        let app = state.db.get_application(&dep.app_id).await?;
        let is_current = app
            .as_ref()
            .and_then(|a| a.current_deployment_id.as_deref())
            == Some(dep.id.as_str());
        let note = "control plane restarted during this deployment";
        if is_current {
            // Traffic already switched: the new version is live. Finish draining.
            let _ = state
                .db
                .append_deployment_log(
                    &dep.id,
                    &format!("{note}; traffic had already switched, completing"),
                )
                .await;
            if let Some(app) = &app {
                cleanup_stale(state, app, &dep.id).await;
            }
            let _ = state
                .db
                .transition_deployment(&dep.id, S::Success, None)
                .await;
        } else {
            let _ = state
                .db
                .append_deployment_log(
                    &dep.id,
                    &format!("{note}; marking failed and removing its containers"),
                )
                .await;
            remove_containers(state, &dep.id).await;
            let _ = state
                .db
                .transition_deployment(&dep.id, S::Failed, Some(note))
                .await;
        }
        state.db.finish_job(&job.id).await?;
    }
    if let Err(e) = state.publish_routes().await {
        tracing::error!(error = %e, "cannot publish routes at startup");
    }
    Ok(())
}

struct Ctx<'a> {
    state: &'a AppState,
    dep: Deployment,
    secrets: Vec<String>,
}

impl Ctx<'_> {
    async fn log(&self, line: impl AsRef<str>) {
        let refs: Vec<&str> = self.secrets.iter().map(String::as_str).collect();
        let clean = ambideploy_security::redact(line.as_ref(), &refs);
        if let Err(e) = self
            .state
            .db
            .append_deployment_log(&self.dep.id, &clean)
            .await
        {
            tracing::warn!(error = %e, "cannot write deployment log");
        }
    }

    async fn stage(&self, s: S) -> Result<(), Outcome> {
        if self.state.db.cancel_requested(&self.dep.id).await? {
            return Err(Outcome::Cancelled);
        }
        self.state
            .db
            .transition_deployment(&self.dep.id, s, None)
            .await
            .map_err(|e| Outcome::Failed(e.to_string()))?;
        self.log(format!("==> {s}")).await;
        Ok(())
    }
}

async fn execute(state: &AppState, job: DeploymentJob) {
    let Ok(Some(dep)) = state.db.get_deployment(&job.deployment_id).await else {
        let _ = state.db.finish_job(&job.id).await;
        return;
    };
    if S::parse(&dep.status).is_some_and(|s| s.is_terminal()) {
        // e.g. cancelled while still queued
        let _ = state.db.finish_job(&job.id).await;
        return;
    }
    let Ok(Some(app)) = state.db.get_application(&dep.app_id).await else {
        let _ = state
            .db
            .transition_deployment(&dep.id, S::Failed, Some("application no longer exists"))
            .await;
        let _ = state.db.finish_job(&job.id).await;
        return;
    };

    // Worker availability: retry with exponential backoff before starting.
    if let Err(e) = state.worker.system().await {
        if e.is_unreachable() && job.attempts < MAX_WORKER_RETRIES {
            let delay = 5 * (1i64 << job.attempts.clamp(0, 6));
            let _ = state
                .db
                .append_deployment_log(
                    &dep.id,
                    &format!("worker unavailable ({e}); retrying in {delay}s"),
                )
                .await;
            let _ = state.db.retry_job(&job.id, delay).await;
            return;
        }
        let msg = format!("worker unavailable: {e}");
        let _ = state.db.append_deployment_log(&dep.id, &msg).await;
        let _ = state
            .db
            .transition_deployment(&dep.id, S::Failed, Some(&msg))
            .await;
        let _ = state.db.finish_job(&job.id).await;
        return;
    }

    let mut ctx = Ctx {
        state,
        dep: dep.clone(),
        secrets: Vec::new(),
    };
    let previous = app.current_deployment_id.clone();
    let result = match tokio::time::timeout(DEPLOY_TIMEOUT, pipeline(&mut ctx, &app)).await {
        Ok(r) => r,
        Err(_) => Err(Outcome::Failed("deployment timed out".into())),
    };

    match result {
        Ok(()) => {
            let _ = state
                .db
                .transition_deployment(&dep.id, S::Success, None)
                .await;
            ctx.log("deployment succeeded").await;
            let _ = state
                .db
                .audit(
                    dep.created_by.as_deref(),
                    "deployment.success",
                    Some(&dep.id),
                    None,
                    None,
                )
                .await;
        }
        Err(outcome) => {
            let (status, msg) = match &outcome {
                Outcome::Failed(m) => (S::Failed, m.clone()),
                Outcome::Cancelled => (S::Cancelled, "cancelled by user".to_string()),
            };
            ctx.log(format!("error: {msg}")).await;
            // Was traffic already switched to this deployment? Restore.
            let switched = state
                .db
                .get_application(&app.id)
                .await
                .ok()
                .flatten()
                .is_some_and(|a| a.current_deployment_id.as_deref() == Some(dep.id.as_str()));
            if switched {
                ctx.log("restoring previous deployment").await;
                let _ = state
                    .db
                    .set_current_deployment(&app.id, previous.as_deref())
                    .await;
                if let Some(p) = &previous {
                    let _ = state.db.set_containers_state(p, "running").await;
                }
                if let Err(e) = state.publish_routes().await {
                    ctx.log(format!("failed to restore routes: {e}")).await;
                }
            }
            ctx.log("removing containers of this deployment").await;
            remove_containers(state, &dep.id).await;
            let _ = state
                .db
                .transition_deployment(&dep.id, status, Some(&msg))
                .await;
            if switched && status == S::Failed {
                let _ = state
                    .db
                    .transition_deployment(&dep.id, S::RolledBack, None)
                    .await;
            }
            let _ = state
                .db
                .audit(
                    dep.created_by.as_deref(),
                    "deployment.failed",
                    Some(&dep.id),
                    None,
                    Some(&msg),
                )
                .await;
        }
    }
    let _ = state.db.finish_job(&job.id).await;
}

async fn pipeline(ctx: &mut Ctx<'_>, app: &Application) -> Result<(), Outcome> {
    let state = ctx.state;
    ctx.stage(S::Preparing).await?;
    let mut env = Vec::new();
    for row in state.db.list_env_vars(&app.id).await? {
        let v = state
            .secrets
            .decrypt_string(&row.value_enc, &env_aad(&app.id, &row.key))
            .map_err(|_| {
                Outcome::Failed(format!("cannot decrypt environment variable {}", row.key))
            })?;
        if row.is_secret && v.len() >= 4 {
            ctx.secrets.push(v.clone());
        }
        env.push((row.key, v));
    }
    ctx.log(format!(
        "application {} · image {} · {} replica(s)",
        app.name, ctx.dep.image, app.replicas
    ))
    .await;

    ctx.stage(S::Pulling).await?;
    let pulled = state
        .worker
        .pull(&PullRequest {
            image: ctx.dep.image.clone(),
            auth: None,
        })
        .await?;
    for l in &pulled.log {
        ctx.log(l).await;
    }
    let immutable = pulled
        .repo_digest
        .clone()
        .unwrap_or_else(|| pulled.image_id.clone());
    state
        .db
        .set_deployment_digest(&ctx.dep.id, &immutable)
        .await?;
    ctx.log(format!("image id {} ({})", pulled.image_id, immutable))
        .await;

    ctx.stage(S::Starting).await?;
    let project = state
        .db
        .get_project(&app.project_id)
        .await?
        .ok_or(Outcome::Failed("project missing".into()))?;
    let mut started = Vec::new();
    for replica in 0..app.replicas.clamp(1, 32) as u32 {
        let req = RunRequest {
            project_id: project.id.clone(),
            app_id: app.id.clone(),
            app_name: app.name.clone(),
            deployment_id: ctx.dep.id.clone(),
            replica,
            image: pulled.image_id.clone(),
            env: env.clone(),
            internal_port: app.internal_port as u16,
            cpu_millis: app.cpu_limit_millis.map(|v| v as u32),
            memory_mb: app.memory_limit_mb.map(|v| v as u32),
            restart_policy: app.restart_policy.clone(),
        };
        let r = state.worker.run(&req).await?;
        ctx.log(format!(
            "started {} at {}:{}",
            r.container_name, r.upstream_host, r.upstream_port
        ))
        .await;
        let row = DeploymentContainer {
            deployment_id: ctx.dep.id.clone(),
            container_id: r.container_id.clone(),
            container_name: r.container_name.clone(),
            replica: i64::from(replica),
            upstream_host: Some(r.upstream_host.clone()),
            upstream_port: Some(i64::from(r.upstream_port)),
            state: "starting".into(),
        };
        state.db.upsert_container(&row).await?;
        started.push(r);
    }

    ctx.stage(S::HealthCheck).await?;
    let path = app
        .health_check_path
        .clone()
        .filter(|p| !p.trim().is_empty());
    for r in &started {
        let addr: SocketAddr = format!("{}:{}", r.upstream_host, r.upstream_port)
            .parse()
            .map_err(|_| Outcome::Failed("invalid upstream address from worker".into()))?;
        wait_healthy(ctx, &r.container_id, addr, path.as_deref()).await?;
        ctx.log(format!("{} is healthy", r.container_name)).await;
    }

    ctx.stage(S::RegisteringUpstream).await?;
    state
        .db
        .set_containers_state(&ctx.dep.id, "running")
        .await?;

    ctx.stage(S::SwitchingTraffic).await?;
    let previous = state
        .db
        .get_application(&app.id)
        .await?
        .and_then(|a| a.current_deployment_id);
    state
        .db
        .set_current_deployment(&app.id, Some(&ctx.dep.id))
        .await?;
    if let Some(p) = &previous {
        state.db.set_containers_state(p, "draining").await?;
    }
    let version = state.publish_routes().await?;
    if state.wait_proxy_ack(version, Duration::from_secs(15)).await {
        ctx.log(format!("proxy switched to routing table v{version}"))
            .await;
    } else {
        ctx.log(format!("routing table v{version} published; proxy has not confirmed yet (it will apply it on reconnect)")).await;
    }

    ctx.stage(S::DrainingOldUpstream).await?;
    if previous.is_some() {
        let drain = (app.drain_timeout_secs.max(0) as u64).min(state.max_drain_secs);
        ctx.log(format!("draining previous containers for {drain}s"))
            .await;
        tokio::time::sleep(Duration::from_secs(drain)).await;
    }
    cleanup_stale(state, app, &ctx.dep.id).await;
    ctx.log("previous containers stopped and removed").await;
    Ok(())
}

async fn wait_healthy(
    ctx: &Ctx<'_>,
    container_id: &str,
    addr: SocketAddr,
    path: Option<&str>,
) -> Result<(), Outcome> {
    let deadline = tokio::time::Instant::now() + HEALTH_TIMEOUT;
    let mut last_note = tokio::time::Instant::now();
    loop {
        if ctx.state.db.cancel_requested(&ctx.dep.id).await? {
            return Err(Outcome::Cancelled);
        }
        let st = ctx.state.worker.inspect(container_id).await?;
        if !st.running {
            let logs = ctx
                .state
                .worker
                .logs(container_id, 30)
                .await
                .unwrap_or_default();
            for l in logs {
                ctx.log(format!("[container] {l}")).await;
            }
            return Err(Outcome::Failed(format!(
                "container exited during health check (state {}, exit code {})",
                st.state,
                st.exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "?".into())
            )));
        }
        if ambideploy_core::ipc::http_probe(addr, "localhost", path, Duration::from_secs(3)).await {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Outcome::Failed(format!(
                "health check did not pass within {}s ({})",
                HEALTH_TIMEOUT.as_secs(),
                path.map(|p| format!("GET {p}"))
                    .unwrap_or_else(|| "TCP connect".into())
            )));
        }
        if last_note.elapsed() > Duration::from_secs(10) {
            ctx.log(format!("waiting for {addr} to become healthy…"))
                .await;
            last_note = tokio::time::Instant::now();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Stop and remove every container of `app` that is not part of `keep`.
pub async fn cleanup_stale(state: &AppState, app: &Application, keep: &str) {
    let Ok(stale) = state.db.stale_containers(&app.id, keep).await else {
        return;
    };
    let mut deployments: Vec<String> = Vec::new();
    for c in stale {
        if let Err(e) = state.worker.stop(&c.container_id, 10).await {
            tracing::warn!(container = %c.container_name, error = %e, "stop failed");
        }
        if let Err(e) = state.worker.remove(&c.container_id).await {
            tracing::warn!(container = %c.container_name, error = %e, "remove failed");
            continue;
        }
        if !deployments.contains(&c.deployment_id) {
            deployments.push(c.deployment_id.clone());
        }
    }
    for d in deployments {
        let _ = state.db.set_containers_state(&d, "removed").await;
    }
}

async fn remove_containers(state: &AppState, deployment_id: &str) {
    if let Ok(list) = state.db.list_containers(deployment_id).await {
        for c in list.iter().filter(|c| c.state != "removed") {
            let _ = state.worker.remove(&c.container_id).await;
        }
    }
    let _ = state
        .db
        .set_containers_state(deployment_id, "removed")
        .await;
}

/// Associated data binding an env ciphertext to its app and key.
pub fn env_aad(app_id: &str, key: &str) -> String {
    format!("env:{app_id}:{key}")
}
