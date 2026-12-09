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
use ambideploy_core::worker_api::{
    BuildEvent, BuildRequest, BuildSource, ComposeRequest, ComposeSource, GitAuth, GitSource,
    PruneImagesRequest, PullRequest, RegistryAuth, RunRequest, VolumeMount,
};
use ambideploy_database::{Application, Deployment, DeploymentContainer, DeploymentJob};

use crate::state::AppState;

const HEALTH_TIMEOUT: Duration = Duration::from_secs(120);
const DEPLOY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_WORKER_RETRIES: i64 = 5;

#[derive(Debug)]
pub enum Outcome {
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
            if app.as_ref().is_some_and(|a| a.source_type == "compose") {
                let _ = state.db.set_containers_state(&dep.id, "removed").await;
            } else {
                if let Some(app) = &app {
                    remove_containers(state, app, &dep.id).await;
                }
            }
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
    if let Err(e) = state.worker_for(&app).system().await {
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
            if app.source_type == "compose" {
                // Compose replaces containers in place: nothing to restore.
                let _ = state.db.set_containers_state(&dep.id, "removed").await;
            } else {
                ctx.log("removing containers of this deployment").await;
                remove_containers(state, &app, &dep.id).await;
            }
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
    if app.source_type == "compose" {
        return compose_pipeline(ctx, app, env).await;
    }
    let volumes: Vec<VolumeMount> = state
        .db
        .list_volumes(&app.id)
        .await?
        .into_iter()
        .map(|v| VolumeMount {
            volume: ambideploy_core::source::app_volume_name(&app.id, &v.name),
            mount_path: v.mount_path,
        })
        .collect();

    // Rollbacks and redeploys of a recorded image never rebuild.
    let prebuilt = ctx.dep.rollback_of.is_some() || ctx.dep.image.starts_with("sha256:");
    let image_id = if matches!(app.source_type.as_str(), "git" | "dockerfile") && !prebuilt {
        build_image(ctx, app).await?
    } else {
        ctx.log(format!(
            "application {} · image {} · {} replica(s)",
            app.name, ctx.dep.image, app.replicas
        ))
        .await;
        ctx.stage(S::Pulling).await?;
        let auth = registry_auth(state, app.registry_id.as_deref()).await?;
        if let Some(a) = &auth {
            ctx.secrets.push(a.password.clone());
            ctx.log(format!("using registry credentials for {}", a.server))
                .await;
        }
        let pulled = state
            .worker_for(app)
            .pull(&PullRequest {
                image: ctx.dep.image.clone(),
                auth,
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
        pulled.image_id
    };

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
            image: image_id.clone(),
            env: env.clone(),
            internal_port: app.internal_port as u16,
            cpu_millis: app.cpu_limit_millis.map(|v| v as u32),
            memory_mb: app.memory_limit_mb.map(|v| v as u32),
            restart_policy: app.restart_policy.clone(),
            volumes: volumes.clone(),
        };
        let r = state.worker_for(app).run(&req).await?;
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
        wait_healthy(ctx, app, &r.container_id, addr, path.as_deref()).await?;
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
    if let Some(server) = &app.server_id {
        let wanted = crate::edge::routes(state, server).await?.version;
        let applied = state
            .edges
            .wait_routes(server, wanted, Duration::from_secs(15))
            .await;
        ctx.log(if applied {
            "the server's proxy switched to the new containers"
        } else {
            "the server's proxy has not confirmed the switch (is it running?)"
        })
        .await;
    } else if state.wait_proxy_ack(version, Duration::from_secs(15)).await {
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
    prune_built_images(state, app, &image_id).await;
    Ok(())
}

/// Number of earlier successful builds kept for rollbacks.
const KEEP_BUILDS: i64 = 5;

async fn prune_built_images(state: &AppState, app: &Application, current: &str) {
    if !matches!(app.source_type.as_str(), "git" | "dockerfile") {
        return;
    }
    let mut keep = state
        .db
        .recent_success_images(&app.id, KEEP_BUILDS)
        .await
        .unwrap_or_default();
    keep.push(current.to_string());
    if let Err(e) = state
        .worker
        .prune_images(&PruneImagesRequest {
            app_id: app.id.clone(),
            keep,
        })
        .await
    {
        tracing::warn!(app = %app.name, error = %e, "image pruning failed");
    }
}

/// Decrypt the registry credentials an application pulls with.
pub async fn registry_auth(
    state: &AppState,
    registry_id: Option<&str>,
) -> Result<Option<RegistryAuth>, Outcome> {
    let Some(id) = registry_id else {
        return Ok(None);
    };
    let Some(r) = state.db.get_registry(id).await? else {
        return Ok(None);
    };
    let password = state
        .secrets
        .decrypt_string(&r.password_enc, &format!("registry:{}", r.id))
        .map_err(|_| {
            Outcome::Failed(format!("cannot decrypt credentials of registry {}", r.name))
        })?;
    Ok(Some(RegistryAuth {
        server: r.server,
        username: r.username,
        password,
    }))
}

async fn all_registry_auths(state: &AppState) -> Result<Vec<RegistryAuth>, Outcome> {
    let mut out = Vec::new();
    for r in state.db.list_registries().await? {
        if let Some(a) = registry_auth(state, Some(&r.id)).await? {
            out.push(a);
        }
    }
    Ok(out)
}

/// The application's repository with decrypted credentials. Logs the
/// source and enters CLONING.
async fn git_source(ctx: &mut Ctx<'_>, app: &Application) -> Result<GitSource, Outcome> {
    let state = ctx.state;
    let url = app
        .git_url
        .clone()
        .ok_or(Outcome::Failed("application has no repository URL".into()))?;
    let mut cred_name = None;
    let auth = match &app.git_credential_id {
        None => None,
        Some(id) => {
            let c = state
                .db
                .get_git_credential(id)
                .await?
                .ok_or(Outcome::Failed(
                    "the application's Git credential was deleted".into(),
                ))?;
            let secret = state
                .secrets
                .decrypt_string(&c.secret_enc, &format!("git-credential:{}", c.id))
                .map_err(|_| {
                    Outcome::Failed(format!("cannot decrypt Git credential {}", c.name))
                })?;
            ctx.secrets.push(secret.clone());
            cred_name = Some(c.name.clone());
            Some(if c.kind == "ssh" {
                GitAuth::Ssh {
                    private_key: secret,
                    known_hosts: c.known_hosts,
                }
            } else {
                GitAuth::Token {
                    username: c.username,
                    token: secret,
                }
            })
        }
    };
    let branch = ctx.dep.source_ref.clone().or(app.git_branch.clone());
    ctx.log(format!(
        "application {} · {}{}{}",
        app.name,
        url,
        branch
            .as_ref()
            .map(|b| format!(" ({b})"))
            .unwrap_or_default(),
        ctx.dep
            .commit_sha
            .as_ref()
            .map(|c| format!(" at {c}"))
            .unwrap_or_default(),
    ))
    .await;
    ctx.log(match &cred_name {
        Some(n) => format!("Git credential: {n}"),
        None => "Git credential: none (public repository)".to_string(),
    })
    .await;
    ctx.stage(S::Cloning).await?;
    Ok(GitSource {
        url,
        branch,
        commit: ctx.dep.commit_sha.clone(),
        auth,
    })
}

/// Compose applications: `docker compose up` in the worker, then health
/// check the routed service and switch traffic to it. Compose recreates
/// changed services in place, so there is no side-by-side start and no
/// zero-downtime guarantee.
async fn compose_pipeline(
    ctx: &mut Ctx<'_>,
    app: &Application,
    env: Vec<(String, String)>,
) -> Result<(), Outcome> {
    let state = ctx.state;
    let service = app.compose_service.clone().ok_or(Outcome::Failed(
        "application has no routed Compose service".into(),
    ))?;
    let source = match &app.compose_inline {
        Some(content) => {
            ctx.log(format!(
                "application {} · inline Compose file · service {service}",
                app.name
            ))
            .await;
            ComposeSource::Inline {
                content: content.clone(),
            }
        }
        None => ComposeSource::Git {
            git: git_source(ctx, app).await?,
            path: app.compose_file.clone(),
        },
    };
    let registries = all_registry_auths(state).await?;
    for r in &registries {
        ctx.secrets.push(r.password.clone());
    }
    let req = ComposeRequest {
        project_id: app.project_id.clone(),
        app_id: app.id.clone(),
        app_name: app.name.clone(),
        deployment_id: ctx.dep.id.clone(),
        source,
        service,
        internal_port: app.internal_port as u16,
        env,
        registries,
    };
    req.validate().map_err(|e| Outcome::Failed(e.to_string()))?;
    let inline = app.compose_inline.is_some();
    if inline {
        ctx.stage(S::Starting).await?;
    }
    let r = match stream_op(ctx, "/v1/compose", &req, !inline).await? {
        BuildEvent::Started { upstream, commit } => {
            if let Some(c) = &commit {
                state.db.set_deployment_commit(&ctx.dep.id, c).await?;
            }
            upstream
        }
        BuildEvent::Error(e) => return Err(Outcome::Failed(e)),
        _ => return Err(Outcome::Failed("unexpected compose result".into())),
    };
    state
        .db
        .upsert_container(&DeploymentContainer {
            deployment_id: ctx.dep.id.clone(),
            container_id: r.container_id.clone(),
            container_name: r.container_name.clone(),
            replica: 0,
            upstream_host: Some(r.upstream_host.clone()),
            upstream_port: Some(i64::from(r.upstream_port)),
            state: "starting".into(),
        })
        .await?;

    ctx.stage(S::HealthCheck).await?;
    let addr: SocketAddr = format!("{}:{}", r.upstream_host, r.upstream_port)
        .parse()
        .map_err(|_| Outcome::Failed("invalid upstream address from worker".into()))?;
    let path = app
        .health_check_path
        .clone()
        .filter(|p| !p.trim().is_empty());
    wait_healthy(ctx, app, &r.container_id, addr, path.as_deref()).await?;
    ctx.log(format!("{} is healthy", r.container_name)).await;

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
    let version = state.publish_routes().await?;
    if state.wait_proxy_ack(version, Duration::from_secs(15)).await {
        ctx.log(format!("proxy switched to routing table v{version}"))
            .await;
    }
    // Compose already replaced the old containers; only the records change.
    if let Some(p) = previous
        && p != ctx.dep.id
    {
        state.db.set_containers_state(&p, "removed").await?;
    }
    Ok(())
}

/// Run a streamed worker operation, copying its log into the deployment
/// log and moving to BUILDING when the build starts. Cancellation drops the
/// stream, which makes the worker kill git and docker.
async fn stream_op(
    ctx: &mut Ctx<'_>,
    path: &str,
    req: &(impl serde::Serialize + Sync),
    cloning: bool,
) -> Result<BuildEvent, Outcome> {
    let state = ctx.state;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<BuildEvent>();
    let worker = state.worker.clone();
    let call = worker.stream(path, req, tx);
    tokio::pin!(call);
    let mut building = !cloning;
    let mut cancel_check = tokio::time::interval(Duration::from_secs(2));
    let result = loop {
        tokio::select! {
            r = &mut call => {
                while let Ok(BuildEvent::Log(l)) = rx.try_recv() {
                    ctx.log(l).await;
                }
                break r;
            }
            Some(ev) = rx.recv() => {
                if let BuildEvent::Log(l) = ev {
                    if !building && (l.starts_with("$ docker build") || l.starts_with("$ docker compose")) {
                        building = true;
                        ctx.stage(S::Building).await?;
                    }
                    ctx.log(l).await;
                }
            }
            _ = cancel_check.tick() => {
                if state.db.cancel_requested(&ctx.dep.id).await? {
                    return Err(Outcome::Cancelled);
                }
            }
        }
    };
    Ok(result?)
}

/// Clone and build the application's image in the worker, streaming the
/// build log into the deployment log. Returns the local image id.
async fn build_image(ctx: &mut Ctx<'_>, app: &Application) -> Result<String, Outcome> {
    let state = ctx.state;
    let source = if app.source_type == "git" {
        BuildSource::Git(git_source(ctx, app).await?)
    } else {
        let dockerfile = app
            .dockerfile_inline
            .clone()
            .ok_or(Outcome::Failed("application has no Dockerfile".into()))?;
        ctx.log(format!(
            "application {} · inline Dockerfile · {} replica(s)",
            app.name, app.replicas
        ))
        .await;
        BuildSource::Inline { dockerfile }
    };
    let build_args = app.build_arg_list();
    for (_, v) in &build_args {
        if v.len() >= 6 {
            ctx.secrets.push(v.clone());
        }
    }
    let registries = all_registry_auths(state).await?;
    for r in &registries {
        ctx.secrets.push(r.password.clone());
    }
    let req = BuildRequest {
        project_id: app.project_id.clone(),
        app_id: app.id.clone(),
        app_name: app.name.clone(),
        deployment_id: ctx.dep.id.clone(),
        source,
        context: if app.source_type == "git" {
            app.build_context.clone()
        } else {
            ".".into()
        },
        dockerfile: if app.source_type == "git" {
            app.dockerfile_path.clone()
        } else {
            "Dockerfile".into()
        },
        build_args,
        registries,
    };
    req.validate().map_err(|e| Outcome::Failed(e.to_string()))?;
    if app.source_type != "git" {
        ctx.stage(S::Building).await?;
    }

    let result = stream_op(ctx, "/v1/builds", &req, app.source_type == "git").await;
    match result? {
        BuildEvent::Started { .. } => Err(Outcome::Failed("unexpected build result".into())),
        BuildEvent::Built {
            image_id, commit, ..
        } => {
            if let Some(c) = &commit {
                state.db.set_deployment_commit(&ctx.dep.id, c).await?;
            }
            state
                .db
                .set_deployment_digest(&ctx.dep.id, &image_id)
                .await?;
            Ok(image_id)
        }
        BuildEvent::Error(e) => Err(Outcome::Failed(e)),
        BuildEvent::Log(_) => Err(Outcome::Failed("unexpected build result".into())),
    }
}

async fn wait_healthy(
    ctx: &Ctx<'_>,
    app: &Application,
    container_id: &str,
    addr: SocketAddr,
    path: Option<&str>,
) -> Result<(), Outcome> {
    let deadline = tokio::time::Instant::now() + HEALTH_TIMEOUT;
    let mut last_note = tokio::time::Instant::now();
    let worker = ctx.state.worker_for(app);
    loop {
        if ctx.state.db.cancel_requested(&ctx.dep.id).await? {
            return Err(Outcome::Cancelled);
        }
        let st = worker.inspect(container_id).await?;
        if !st.running {
            let logs = worker.logs(container_id, 30).await.unwrap_or_default();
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
        if worker.probe(container_id, addr, path).await? {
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
    if app.source_type == "compose" {
        // Compose manages its own containers; a service container can be
        // shared by several deployments, so never remove it from here.
        for c in stale {
            let _ = state
                .db
                .set_containers_state(&c.deployment_id, "removed")
                .await;
        }
        return;
    }
    let mut deployments: Vec<String> = Vec::new();
    for c in stale {
        if let Err(e) = state.worker_for(app).stop(&c.container_id, 10).await {
            tracing::warn!(container = %c.container_name, error = %e, "stop failed");
        }
        if let Err(e) = state.worker_for(app).remove(&c.container_id).await {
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

async fn remove_containers(state: &AppState, app: &Application, deployment_id: &str) {
    if let Ok(list) = state.db.list_containers(deployment_id).await {
        for c in list.iter().filter(|c| c.state != "removed") {
            let _ = state.worker_for(app).remove(&c.container_id).await;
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
