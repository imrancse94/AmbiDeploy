//! Operations shared by the JSON API and the dashboard. All input
//! validation and authorization-relevant checks happen here.

use serde::Deserialize;

use ambideploy_core::domain::HostPattern;
use ambideploy_core::model::{
    validate_env_key, validate_env_value, validate_image_ref, validate_resource_name,
};
use ambideploy_core::routing::normalize_path_prefix;
use ambideploy_database::repo::{NewApplication, NewDomain};
use ambideploy_database::{Application, Deployment, Domain, Project};

use crate::auth::AuthUser;
use crate::engine::env_aad;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ProjectInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct AppInput {
    pub project_id: Option<String>,
    pub name: Option<String>,
    pub image: String,
    pub internal_port: i64,
    #[serde(default = "one")]
    pub replicas: i64,
    #[serde(default)]
    pub cpu_limit_millis: Option<i64>,
    #[serde(default)]
    pub memory_limit_mb: Option<i64>,
    #[serde(default)]
    pub health_check_path: Option<String>,
    #[serde(default = "default_restart")]
    pub restart_policy: String,
}

fn one() -> i64 {
    1
}
fn default_restart() -> String {
    "unless-stopped".into()
}

#[derive(Debug, Deserialize)]
pub struct EnvInput {
    pub key: String,
    pub value: String,
    #[serde(default = "yes")]
    pub secret: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct DomainInput {
    pub domain: String,
    #[serde(default = "root")]
    pub path_prefix: String,
    /// Serve HTTPS with an automatic (ACME) or uploaded certificate.
    #[serde(default = "yes")]
    pub ssl_enabled: bool,
    /// Redirect HTTP to HTTPS once a certificate is being served.
    #[serde(default)]
    pub redirect_https: bool,
    #[serde(default = "yes")]
    pub websocket_enabled: bool,
}

fn root() -> String {
    "/".into()
}

pub(crate) async fn audit(state: &AppState, u: &AuthUser, action: &str, target: &str) {
    let _ = state
        .db
        .audit(
            Some(&u.user.id),
            action,
            Some(target),
            u.ip_string().as_deref(),
            None,
        )
        .await;
}

pub async fn create_project(
    state: &AppState,
    u: &AuthUser,
    input: ProjectInput,
) -> ApiResult<Project> {
    u.require_write()?;
    let name = input.name.trim();
    validate_resource_name(name)?;
    if input.description.len() > 200 {
        return Err(ApiError::BadRequest(
            "description must be at most 200 characters".into(),
        ));
    }
    let p = state
        .db
        .create_project(name, input.description.trim())
        .await?;
    audit(state, u, "project.create", &p.id).await;
    Ok(p)
}

pub async fn delete_project(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    u.require_admin()?;
    state.db.delete_project(id).await?;
    audit(state, u, "project.delete", id).await;
    Ok(())
}

fn app_fields(input: &AppInput) -> ApiResult<(String, Option<String>)> {
    let image = input.image.trim().to_string();
    validate_image_ref(&image)?;
    if !(1..=65535).contains(&input.internal_port) {
        return Err(ApiError::BadRequest("internal port must be 1-65535".into()));
    }
    if !(1..=32).contains(&input.replicas) {
        return Err(ApiError::BadRequest("replicas must be 1-32".into()));
    }
    if input
        .cpu_limit_millis
        .is_some_and(|c| !(10..=256_000).contains(&c))
    {
        return Err(ApiError::BadRequest(
            "cpu limit must be 10-256000 millicores".into(),
        ));
    }
    if input
        .memory_limit_mb
        .is_some_and(|m| !(16..=1_048_576).contains(&m))
    {
        return Err(ApiError::BadRequest(
            "memory limit must be at least 16 MiB".into(),
        ));
    }
    if !matches!(
        input.restart_policy.as_str(),
        "no" | "always" | "unless-stopped" | "on-failure"
    ) {
        return Err(ApiError::BadRequest("invalid restart policy".into()));
    }
    let hc = input
        .health_check_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string);
    if let Some(p) = &hc
        && (!p.starts_with('/')
            || p.len() > 256
            || p.bytes().any(|b| b.is_ascii_control() || b == b' '))
    {
        return Err(ApiError::BadRequest(
            "health check path must start with '/' and contain no spaces".into(),
        ));
    }
    Ok((image, hc))
}

pub async fn create_app(state: &AppState, u: &AuthUser, input: AppInput) -> ApiResult<Application> {
    u.require_write()?;
    let project_id = input
        .project_id
        .clone()
        .ok_or_else(|| ApiError::BadRequest("project_id is required".into()))?;
    let name = input.name.clone().unwrap_or_default().trim().to_string();
    validate_resource_name(&name)?;
    state
        .db
        .get_project(&project_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (image, hc) = app_fields(&input)?;
    let app = state
        .db
        .create_application(&NewApplication {
            project_id,
            name,
            image,
            registry_id: None,
            internal_port: input.internal_port,
            replicas: input.replicas,
            cpu_limit_millis: input.cpu_limit_millis,
            memory_limit_mb: input.memory_limit_mb,
            health_check_path: hc,
            restart_policy: input.restart_policy,
        })
        .await?;
    audit(state, u, "application.create", &app.id).await;
    Ok(app)
}

pub async fn update_app(
    state: &AppState,
    u: &AuthUser,
    id: &str,
    input: AppInput,
) -> ApiResult<Application> {
    u.require_write()?;
    let existing = state
        .db
        .get_application(id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (image, hc) = app_fields(&input)?;
    let app = state
        .db
        .update_application(
            id,
            &NewApplication {
                project_id: existing.project_id,
                name: existing.name,
                image,
                registry_id: existing.registry_id,
                internal_port: input.internal_port,
                replicas: input.replicas,
                cpu_limit_millis: input.cpu_limit_millis,
                memory_limit_mb: input.memory_limit_mb,
                health_check_path: hc,
                restart_policy: input.restart_policy,
            },
        )
        .await?;
    audit(state, u, "application.update", id).await;
    Ok(app)
}

pub async fn delete_app(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    u.require_write()?;
    let app = state
        .db
        .get_application(id)
        .await?
        .ok_or(ApiError::NotFound)?;
    // Stop and remove only this app's labelled containers.
    let containers = state.worker.list(Some(&app.id)).await.map_err(|e| {
        ApiError::Unavailable(format!("cannot reach worker to remove containers: {e}"))
    })?;
    for c in containers {
        state
            .worker
            .remove(&c.id)
            .await
            .map_err(|e| ApiError::Unavailable(e.to_string()))?;
    }
    state.db.delete_application(id).await?;
    state.publish_routes().await?;
    audit(state, u, "application.delete", id).await;
    Ok(())
}

pub async fn set_env(
    state: &AppState,
    u: &AuthUser,
    app_id: &str,
    input: EnvInput,
) -> ApiResult<()> {
    u.require_write()?;
    state
        .db
        .get_application(app_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let key = input.key.trim();
    validate_env_key(key)?;
    validate_env_value(&input.value)?;
    let enc = state
        .secrets
        .encrypt(input.value.as_bytes(), &env_aad(app_id, key))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    state
        .db
        .set_env_var(app_id, key, &enc, input.secret)
        .await?;
    audit(state, u, "env.set", &format!("{app_id}:{key}")).await;
    Ok(())
}

pub async fn delete_env(state: &AppState, u: &AuthUser, app_id: &str, key: &str) -> ApiResult<()> {
    u.require_write()?;
    state.db.delete_env_var(app_id, key).await?;
    audit(state, u, "env.delete", &format!("{app_id}:{key}")).await;
    Ok(())
}

/// Env vars for display: secret values are never returned.
pub async fn list_env(
    state: &AppState,
    app_id: &str,
) -> ApiResult<Vec<(String, bool, Option<String>)>> {
    let mut out = Vec::new();
    for row in state.db.list_env_vars(app_id).await? {
        let value = if row.is_secret {
            None
        } else {
            state
                .secrets
                .decrypt_string(&row.value_enc, &env_aad(app_id, &row.key))
                .ok()
        };
        out.push((row.key, row.is_secret, value));
    }
    Ok(out)
}

pub async fn add_domain(
    state: &AppState,
    u: &AuthUser,
    app_id: &str,
    input: DomainInput,
) -> ApiResult<Domain> {
    u.require_write()?;
    state
        .db
        .get_application(app_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if input.redirect_https && !input.ssl_enabled {
        return Err(ApiError::BadRequest(
            "redirect_https requires ssl_enabled".into(),
        ));
    }
    let pattern = HostPattern::parse(&input.domain)?;
    let path = normalize_path_prefix(&input.path_prefix)?;
    let d = state
        .db
        .add_domain(&NewDomain {
            app_id: app_id.to_string(),
            domain: pattern.as_string(),
            path_prefix: path,
            ssl_enabled: input.ssl_enabled,
            redirect_https: input.redirect_https,
            websocket_enabled: input.websocket_enabled,
        })
        .await
        .map_err(|e| match e {
            ambideploy_database::DbError::Conflict(_) => ApiError::Conflict(format!(
                "{}{} is already assigned",
                pattern, input.path_prefix
            )),
            other => other.into(),
        })?;
    if let Err(e) = state.publish_routes().await {
        // Never leave an unroutable domain persisted.
        let _ = state.db.delete_domain(&d.id).await;
        return Err(e);
    }
    audit(state, u, "domain.add", &d.domain).await;
    if d.ssl_enabled {
        state.tls.wake.notify_one();
    }
    Ok(d)
}

#[derive(Debug, Deserialize)]
pub struct DomainTlsInput {
    #[serde(default)]
    pub ssl_enabled: Option<bool>,
    #[serde(default)]
    pub redirect_https: Option<bool>,
}

/// Turn HTTPS and the HTTP-to-HTTPS redirect on or off for a domain.
pub async fn update_domain_tls(
    state: &AppState,
    u: &AuthUser,
    id: &str,
    input: DomainTlsInput,
) -> ApiResult<Domain> {
    u.require_write()?;
    let d = state.db.get_domain(id).await?.ok_or(ApiError::NotFound)?;
    let ssl = input.ssl_enabled.unwrap_or(d.ssl_enabled);
    // Turning HTTPS off also turns the redirect off.
    let redirect = input.redirect_https.unwrap_or(d.redirect_https && ssl);
    if redirect && !ssl {
        return Err(ApiError::BadRequest(
            "redirect_https requires ssl_enabled".into(),
        ));
    }
    state.db.set_domain_tls(id, ssl, redirect).await?;
    state.publish_routes().await?;
    state.tls.wake.notify_one();
    audit(state, u, "domain.tls", &d.domain).await;
    state.db.get_domain(id).await?.ok_or(ApiError::NotFound)
}

pub async fn delete_domain(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    u.require_write()?;
    let d = state.db.get_domain(id).await?.ok_or(ApiError::NotFound)?;
    state.db.delete_domain(id).await?;
    state.publish_routes().await?;
    audit(state, u, "domain.delete", &d.domain).await;
    Ok(())
}

pub async fn deploy(
    state: &AppState,
    u: &AuthUser,
    app_id: &str,
    trigger: &str,
) -> ApiResult<Deployment> {
    u.require_write()?;
    let app = state
        .db
        .get_application(app_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let image = app
        .image
        .clone()
        .ok_or_else(|| ApiError::BadRequest("application has no image".into()))?;
    let d = state
        .db
        .enqueue_deployment(&app.id, &image, trigger, None, Some(&u.user.id))
        .await?;
    state.engine_wake.notify_one();
    audit(state, u, "deployment.create", &d.id).await;
    Ok(d)
}

/// Redeploy the exact image (by digest/id) of an earlier successful deployment.
pub async fn rollback(
    state: &AppState,
    u: &AuthUser,
    deployment_id: &str,
) -> ApiResult<Deployment> {
    u.require_write()?;
    let target = state
        .db
        .get_deployment(deployment_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if target.status != "SUCCESS" {
        return Err(ApiError::BadRequest(
            "only successful deployments can be rolled back to".into(),
        ));
    }
    let image = target.image_digest.clone().unwrap_or(target.image.clone());
    let d = state
        .db
        .enqueue_deployment(
            &target.app_id,
            &image,
            "rollback",
            Some(&target.id),
            Some(&u.user.id),
        )
        .await?;
    state.engine_wake.notify_one();
    audit(state, u, "deployment.rollback", &d.id).await;
    Ok(d)
}

pub async fn cancel(state: &AppState, u: &AuthUser, deployment_id: &str) -> ApiResult<()> {
    u.require_write()?;
    let d = state
        .db
        .get_deployment(deployment_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if ambideploy_core::model::DeploymentStatus::parse(&d.status).is_some_and(|s| s.is_terminal()) {
        return Err(ApiError::Conflict("deployment already finished".into()));
    }
    // Queued and not yet claimed: cancel directly.
    if d.status == "QUEUED" {
        state
            .db
            .transition_deployment(
                &d.id,
                ambideploy_core::model::DeploymentStatus::Cancelled,
                Some("cancelled by user"),
            )
            .await?;
    }
    state.db.request_cancel(deployment_id).await?;
    audit(state, u, "deployment.cancel", deployment_id).await;
    Ok(())
}
