//! Operations shared by the JSON API and the dashboard. All input
//! validation and authorization-relevant checks happen here.

use serde::Deserialize;

use ambideploy_core::domain::HostPattern;
use ambideploy_core::model::{
    validate_env_key, validate_env_value, validate_image_ref, validate_resource_name,
};
use ambideploy_core::routing::{RoutePolicy, normalize_path_prefix};
use ambideploy_database::repo::{DomainSettings, NewApplication, NewDomain};
use ambideploy_database::{Application, Deployment, Domain, Project};

use crate::access;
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

/// Build arguments as a JSON object, or as `KEY=VALUE` lines (forms).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum BuildArgsInput {
    Map(std::collections::BTreeMap<String, String>),
    Lines(String),
}

impl BuildArgsInput {
    pub fn to_map(&self) -> ApiResult<std::collections::BTreeMap<String, String>> {
        match self {
            Self::Map(m) => Ok(m.clone()),
            Self::Lines(t) => {
                let mut m = std::collections::BTreeMap::new();
                for line in t
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                {
                    let (k, v) = line.split_once('=').ok_or_else(|| {
                        ApiError::BadRequest(format!("build argument '{line}' must be KEY=VALUE"))
                    })?;
                    m.insert(k.trim().to_string(), v.to_string());
                }
                Ok(m)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AppInput {
    pub project_id: Option<String>,
    /// Remote server to run on (image applications, administrators).
    #[serde(default)]
    pub server_id: Option<String>,
    pub name: Option<String>,
    /// `image` (default), `git`, `dockerfile` or `compose`.
    #[serde(default = "default_source")]
    pub source_type: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub registry_id: Option<String>,
    #[serde(default)]
    pub git_url: Option<String>,
    #[serde(default)]
    pub git_branch: Option<String>,
    #[serde(default)]
    pub git_credential_id: Option<String>,
    #[serde(default)]
    pub build_context: Option<String>,
    #[serde(default)]
    pub dockerfile_path: Option<String>,
    /// Inline Dockerfile (`dockerfile` source).
    #[serde(default)]
    pub dockerfile: Option<String>,
    #[serde(default)]
    pub build_args: Option<BuildArgsInput>,
    /// Inline Compose file (`compose` source without a repository).
    #[serde(default)]
    pub compose: Option<String>,
    #[serde(default)]
    pub compose_file: Option<String>,
    /// Compose service that receives the application's domains.
    #[serde(default)]
    pub compose_service: Option<String>,
    #[serde(default = "yes")]
    pub auto_deploy: bool,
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
fn default_source() -> String {
    "image".into()
}
fn non_empty(v: &Option<String>) -> Option<String> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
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
    u.require_admin()?;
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

/// Validate an application definition and turn it into a database row.
async fn app_row(
    state: &AppState,
    input: &AppInput,
    project_id: String,
    name: String,
) -> ApiResult<NewApplication> {
    use ambideploy_core::source as src;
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
    let hc = non_empty(&input.health_check_path);
    if let Some(p) = &hc
        && (!p.starts_with('/')
            || p.len() > 256
            || p.bytes().any(|b| b.is_ascii_control() || b == b' '))
    {
        return Err(ApiError::BadRequest(
            "health check path must start with '/' and contain no spaces".into(),
        ));
    }

    let registry_id = non_empty(&input.registry_id);
    if let Some(r) = &registry_id {
        state
            .db
            .get_registry(r)
            .await?
            .ok_or_else(|| ApiError::BadRequest("registry not found".into()))?;
    }
    let git_credential_id = non_empty(&input.git_credential_id);
    if let Some(c) = &git_credential_id {
        state
            .db
            .get_git_credential(c)
            .await?
            .ok_or_else(|| ApiError::BadRequest("Git credential not found".into()))?;
    }
    let build_context = non_empty(&input.build_context).unwrap_or_else(|| ".".into());
    let dockerfile_path = non_empty(&input.dockerfile_path).unwrap_or_else(|| "Dockerfile".into());
    let compose_file = non_empty(&input.compose_file).unwrap_or_else(|| "compose.yml".into());
    src::validate_repo_path(&build_context)?;
    src::validate_repo_path(&dockerfile_path)?;
    src::validate_repo_path(&compose_file)?;
    let build_args = match &input.build_args {
        Some(b) => b.to_map()?,
        None => Default::default(),
    };
    if build_args.len() > 128 {
        return Err(ApiError::BadRequest("at most 128 build arguments".into()));
    }
    for (k, v) in &build_args {
        src::validate_build_arg(k, v)?;
    }

    let mut row = NewApplication {
        project_id,
        server_id: None,
        name,
        source_type: input.source_type.clone(),
        image: None,
        registry_id,
        git_url: None,
        git_branch: None,
        git_credential_id,
        build_context,
        dockerfile_path,
        dockerfile_inline: None,
        build_args: serde_json::to_string(&build_args).unwrap_or_else(|_| "{}".into()),
        compose_inline: None,
        compose_file,
        compose_service: None,
        auto_deploy: input.auto_deploy,
        internal_port: input.internal_port,
        replicas: input.replicas,
        cpu_limit_millis: input.cpu_limit_millis,
        memory_limit_mb: input.memory_limit_mb,
        health_check_path: hc,
        restart_policy: input.restart_policy.clone(),
    };
    let git = |row: &mut NewApplication| -> ApiResult<()> {
        let url = non_empty(&input.git_url)
            .ok_or_else(|| ApiError::BadRequest("git_url is required".into()))?;
        src::validate_git_url(&url)?;
        let branch = non_empty(&input.git_branch);
        if let Some(b) = &branch {
            src::validate_git_ref(b)?;
        }
        row.git_url = Some(url);
        row.git_branch = branch;
        Ok(())
    };
    match input.source_type.as_str() {
        "image" => {
            let image = non_empty(&input.image)
                .ok_or_else(|| ApiError::BadRequest("image is required".into()))?;
            validate_image_ref(&image)?;
            row.image = Some(image);
        }
        "git" => git(&mut row)?,
        "dockerfile" => {
            let d = input.dockerfile.clone().unwrap_or_default();
            if d.trim().is_empty() || d.len() > ambideploy_core::worker_api::MAX_INLINE_DOCKERFILE {
                return Err(ApiError::BadRequest(
                    "dockerfile must be 1 byte to 64 KiB".into(),
                ));
            }
            row.dockerfile_inline = Some(d);
        }
        "compose" => {
            match input
                .compose
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
            {
                Some(c) => {
                    ambideploy_core::compose::validate_compose(c, false)
                        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
                    row.compose_inline = Some(input.compose.clone().unwrap_or_default());
                }
                None => git(&mut row)?,
            }
            let svc = non_empty(&input.compose_service).ok_or_else(|| {
                ApiError::BadRequest(
                    "compose_service (the service that gets the domains) is required".into(),
                )
            })?;
            ambideploy_core::compose::validate_service_name(&svc)?;
            if row.replicas != 1 {
                return Err(ApiError::BadRequest(
                    "Compose applications run one copy of each service; set replicas to 1".into(),
                ));
            }
            row.compose_service = Some(svc);
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "unknown source_type '{other}' (image, git, dockerfile or compose)"
            )));
        }
    }
    Ok(row)
}

pub async fn create_app(state: &AppState, u: &AuthUser, input: AppInput) -> ApiResult<Application> {
    let project_id = input
        .project_id
        .clone()
        .ok_or_else(|| ApiError::BadRequest("project_id is required".into()))?;
    u.require_write_on(&project_id)?;
    let name = input.name.clone().unwrap_or_default().trim().to_string();
    validate_resource_name(&name)?;
    state
        .db
        .get_project(&project_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    // Applications and databases share the project network's host names.
    if state
        .db
        .list_databases(Some(&project_id))
        .await?
        .iter()
        .any(|d| d.name.eq_ignore_ascii_case(&name))
    {
        return Err(ApiError::Conflict(format!(
            "a database in this project is already named '{name}'"
        )));
    }
    let mut row = app_row(state, &input, project_id, name).await?;
    if let Some(server) = non_empty(&input.server_id) {
        u.require_admin()?;
        if row.source_type != "image" {
            return Err(ApiError::BadRequest(
                "only image applications can run on a remote server".into(),
            ));
        }
        let joined = state
            .db
            .list_remote_servers()
            .await?
            .iter()
            .any(|s| s.id == server && s.cert_fingerprint.is_some());
        if !joined {
            return Err(ApiError::BadRequest("no such joined server".into()));
        }
        row.server_id = Some(server);
    }
    if !u.is_admin() && (row.registry_id.is_some() || row.git_credential_id.is_some()) {
        return Err(ApiError::Forbidden);
    }
    let app = state.db.create_application(&row).await?;
    if app.source_type != "image" {
        // Every buildable app gets a webhook secret up front.
        let _ = rotate_webhook_secret_inner(state, &app.id).await?;
    }
    audit(state, u, "application.create", &app.id).await;
    state
        .db
        .get_application(&app.id)
        .await?
        .ok_or(ApiError::NotFound)
}

/// Shared credentials are assigned by administrators. A member may keep one
/// on an application but not attach it or point it somewhere else.
fn check_credential_use(old: &Application, new: &NewApplication) -> ApiResult<()> {
    let host = |image: &Option<String>| {
        image
            .as_deref()
            .and_then(|i| i.split_once('/'))
            .map(|(h, _)| h.to_string())
    };
    let git_ok = new.git_credential_id.is_none()
        || (new.git_credential_id == old.git_credential_id && new.git_url == old.git_url);
    let registry_ok = new.registry_id.is_none()
        || (new.registry_id == old.registry_id && host(&new.image) == host(&old.image));
    if git_ok && registry_ok {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "only an administrator can change where a shared credential is used".into(),
        ))
    }
}

pub async fn update_app(
    state: &AppState,
    u: &AuthUser,
    id: &str,
    input: AppInput,
) -> ApiResult<Application> {
    let existing = access::app_write(state, u, id).await?;
    if input.source_type != existing.source_type {
        return Err(ApiError::BadRequest(
            "the source type of an application cannot be changed; create a new application".into(),
        ));
    }
    let row = app_row(
        state,
        &input,
        existing.project_id.clone(),
        existing.name.clone(),
    )
    .await?;
    if !u.is_admin() {
        check_credential_use(&existing, &row)?;
    }
    let app = state.db.update_application(id, &row).await?;
    audit(state, u, "application.update", id).await;
    Ok(app)
}

/// Generate a new webhook secret. Returns the plain secret, shown once.
async fn rotate_webhook_secret_inner(state: &AppState, app_id: &str) -> ApiResult<String> {
    let secret = ambideploy_security::random_token(32);
    let enc = state
        .secrets
        .encrypt(secret.as_bytes(), &format!("webhook:{app_id}"))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    state.db.set_webhook_secret(app_id, Some(&enc)).await?;
    Ok(secret)
}

pub async fn rotate_webhook_secret(
    state: &AppState,
    u: &AuthUser,
    app_id: &str,
) -> ApiResult<String> {
    access::app_write(state, u, app_id).await?;
    let s = rotate_webhook_secret_inner(state, app_id).await?;
    audit(state, u, "application.webhook_secret", app_id).await;
    Ok(s)
}

/// The current webhook secret, for display to users who can deploy.
pub fn webhook_secret(state: &AppState, app: &Application) -> Option<String> {
    app.webhook_secret_enc.as_deref().and_then(|e| {
        state
            .secrets
            .decrypt_string(e, &format!("webhook:{}", app.id))
            .ok()
    })
}

pub async fn delete_app(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    let app = access::app_write(state, u, id).await?;
    // Stop and remove only this app's labelled containers.
    let worker = state.worker_for(&app);
    match worker.list(Some(&app.id)).await {
        Ok(containers) => {
            for c in containers {
                worker
                    .remove(&c.id)
                    .await
                    .map_err(|e| ApiError::Unavailable(e.to_string()))?;
            }
        }
        // A lost server must not keep its applications forever. An
        // administrator may delete them; the containers stay over there.
        Err(e) if e.is_unreachable() && worker.is_remote() && u.is_admin() => {
            audit(state, u, "application.delete_without_cleanup", id).await;
        }
        Err(e) => {
            return Err(ApiError::Unavailable(format!(
                "cannot reach worker to remove containers: {e}"
            )));
        }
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
    access::app_write(state, u, app_id).await?;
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
    access::app_write(state, u, app_id).await?;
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
    let app = access::app_write(state, u, app_id).await?;
    if input.redirect_https && !input.ssl_enabled {
        return Err(ApiError::BadRequest(
            "redirect_https requires ssl_enabled".into(),
        ));
    }
    let pattern = HostPattern::parse(&input.domain)?;
    access::check_domain_claim(state, u, &pattern.as_string()).await?;
    // DNS points a hostname at one server, so all its paths must live there.
    let host = pattern.as_string();
    let apps = state.db.list_applications(None).await?;
    let elsewhere = state.db.list_domains(None).await?.into_iter().any(|d| {
        d.domain == host
            && apps
                .iter()
                .any(|a| a.id == d.app_id && a.server_id != app.server_id)
    }) || (app.server_id.is_some()
        && state.system_route().is_some_and(|r| r.domain == host));
    if elsewhere {
        return Err(ApiError::Conflict(format!(
            "{host} is already routed on another server"
        )));
    }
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

/// Partial update of a domain. Omitted fields keep their value; `policy`
/// replaces the whole policy when given.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainUpdate {
    #[serde(default)]
    pub ssl_enabled: Option<bool>,
    #[serde(default)]
    pub redirect_https: Option<bool>,
    #[serde(default)]
    pub websocket_enabled: Option<bool>,
    #[serde(default)]
    pub maintenance: Option<bool>,
    #[serde(default)]
    pub priority: Option<i64>,
    /// Request body limit in bytes; 0 means the proxy default.
    #[serde(default)]
    pub max_body_bytes: Option<u64>,
    #[serde(default)]
    pub policy: Option<RoutePolicy>,
}

const MAX_PRIORITY: i64 = 1000;
/// 16 GiB: large uploads should go to object storage, not through a proxy
/// limit nobody notices.
const MAX_BODY_LIMIT: u64 = 16 * 1024 * 1024 * 1024;

/// Update a domain's HTTPS, routing and hardening settings. Everything is
/// validated before anything is stored; if publishing the routes still
/// fails, the previous settings are restored.
pub async fn update_domain(
    state: &AppState,
    u: &AuthUser,
    id: &str,
    input: DomainUpdate,
) -> ApiResult<Domain> {
    let (d, owner) = access::domain(state, u, id).await?;
    u.require_write_on(&owner.project_id)?;
    let ssl = input.ssl_enabled.unwrap_or(d.ssl_enabled);
    // Turning HTTPS off also turns the redirect off.
    let redirect = input.redirect_https.unwrap_or(d.redirect_https && ssl);
    if redirect && !ssl {
        return Err(ApiError::BadRequest(
            "redirect_https requires ssl_enabled".into(),
        ));
    }
    let priority = input.priority.unwrap_or(d.priority);
    if !(-MAX_PRIORITY..=MAX_PRIORITY).contains(&priority) {
        return Err(ApiError::BadRequest(format!(
            "priority must be between -{MAX_PRIORITY} and {MAX_PRIORITY}"
        )));
    }
    let max_body = match input.max_body_bytes {
        None => d.max_body_bytes,
        Some(0) => None,
        Some(n) if n <= MAX_BODY_LIMIT => Some(n as i64),
        Some(_) => {
            return Err(ApiError::BadRequest(
                "max_body_bytes must be at most 16 GiB".into(),
            ));
        }
    };
    let mut policy = input.policy.unwrap_or_else(|| d.policy.clone());
    policy
        .normalize()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let settings = DomainSettings {
        websocket_enabled: input.websocket_enabled.unwrap_or(d.websocket_enabled),
        maintenance: input.maintenance.unwrap_or(d.maintenance),
        priority,
        max_body_bytes: max_body,
        policy,
    };
    let previous = DomainSettings {
        websocket_enabled: d.websocket_enabled,
        maintenance: d.maintenance,
        priority: d.priority,
        max_body_bytes: d.max_body_bytes,
        policy: d.policy.clone(),
    };
    let tls_changed = ssl != d.ssl_enabled || redirect != d.redirect_https;
    state.db.set_domain_tls(id, ssl, redirect).await?;
    state.db.update_domain_settings(id, &settings).await?;
    if let Err(e) = state.publish_routes().await {
        let _ = state
            .db
            .set_domain_tls(id, d.ssl_enabled, d.redirect_https)
            .await;
        let _ = state.db.update_domain_settings(id, &previous).await;
        let _ = state.publish_routes().await;
        return Err(e);
    }
    if tls_changed {
        state.tls.wake.notify_one();
    }
    audit(state, u, "domain.update", &d.domain).await;
    state.db.get_domain(id).await?.ok_or(ApiError::NotFound)
}

pub async fn delete_domain(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    let (d, owner) = access::domain(state, u, id).await?;
    u.require_write_on(&owner.project_id)?;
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
    let app = access::app_write(state, u, app_id).await?;
    let d = enqueue_for_app(state, &app, trigger, Some(&u.user.id), None, None).await?;
    audit(state, u, "deployment.create", &d.id).await;
    Ok(d)
}

/// Queue a deployment of the application's configured source. `commit`
/// pins a Git build to one commit (webhooks); `image` overrides the image
/// of an image application (prebuilt-image webhooks).
pub async fn enqueue_for_app(
    state: &AppState,
    app: &Application,
    trigger: &str,
    user_id: Option<&str>,
    commit: Option<&str>,
    image: Option<&str>,
) -> ApiResult<Deployment> {
    let label = match app.source_type.as_str() {
        "image" => image
            .map(str::to_string)
            .or(app.image.clone())
            .ok_or_else(|| ApiError::BadRequest("application has no image".into()))?,
        "git" | "compose" if app.git_url.is_some() => format!(
            "git:{}",
            app.git_branch.as_deref().unwrap_or("default branch")
        ),
        "compose" => "compose".into(),
        _ => "dockerfile".into(),
    };
    let d = state
        .db
        .enqueue_deployment_at(
            &app.id,
            &label,
            trigger,
            None,
            user_id,
            app.git_branch.as_deref(),
            commit,
        )
        .await?;
    state.engine_wake.notify_one();
    Ok(d)
}

/// Redeploy the exact image (by digest/id) of an earlier successful deployment.
pub async fn rollback(
    state: &AppState,
    u: &AuthUser,
    deployment_id: &str,
) -> ApiResult<Deployment> {
    let (target, owner) = access::deployment(state, u, deployment_id).await?;
    u.require_write_on(&owner.project_id)?;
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
    let (d, owner) = access::deployment(state, u, deployment_id).await?;
    u.require_write_on(&owner.project_id)?;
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

// ---------------------------------------------------------------- registries & Git credentials

#[derive(Debug, Deserialize)]
pub struct RegistryInput {
    pub name: String,
    pub server: String,
    pub username: String,
    pub password: String,
}

fn validate_label(name: &str, what: &str) -> ApiResult<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ApiError::BadRequest(format!(
            "{what} name must be 1-64 letters, digits, '-', '_' or '.'"
        )));
    }
    Ok(())
}

pub async fn create_registry(
    state: &AppState,
    u: &AuthUser,
    i: RegistryInput,
) -> ApiResult<ambideploy_database::Registry> {
    u.require_admin()?;
    let name = i.name.trim();
    validate_label(name, "registry")?;
    let server = i
        .server
        .trim()
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if server.is_empty()
        || server.len() > 253
        || !server
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'/'))
    {
        return Err(ApiError::BadRequest(
            "server must be a registry host such as ghcr.io or registry.gitlab.com".into(),
        ));
    }
    let user = i.username.trim();
    if user.is_empty() || user.len() > 256 || user.bytes().any(|b| b.is_ascii_control()) {
        return Err(ApiError::BadRequest("username is required".into()));
    }
    if i.password.is_empty() || i.password.len() > 4096 {
        return Err(ApiError::BadRequest("password or token is required".into()));
    }
    let id = ambideploy_database::new_id();
    let enc = state
        .secrets
        .encrypt(i.password.as_bytes(), &format!("registry:{id}"))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let r = state
        .db
        .insert_registry(&id, name, &server, user, &enc)
        .await?;
    audit(state, u, "registry.create", &r.name).await;
    Ok(r)
}

pub async fn delete_registry(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    u.require_admin()?;
    state.db.delete_registry(id).await?;
    audit(state, u, "registry.delete", id).await;
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct GitCredentialInput {
    pub name: String,
    /// `token` or `ssh`.
    pub kind: String,
    #[serde(default)]
    pub username: String,
    pub secret: String,
    #[serde(default)]
    pub known_hosts: String,
}

pub async fn create_git_credential(
    state: &AppState,
    u: &AuthUser,
    i: GitCredentialInput,
) -> ApiResult<ambideploy_database::GitCredential> {
    u.require_admin()?;
    let name = i.name.trim();
    validate_label(name, "credential")?;
    let username = i.username.trim();
    if username.len() > 128
        || username
            .bytes()
            .any(|b| b.is_ascii_control() || b == b':' || b == b' ')
    {
        return Err(ApiError::BadRequest("invalid username".into()));
    }
    let secret = i.secret.trim().replace("\r\n", "\n");
    match i.kind.as_str() {
        "token" => {
            if secret.is_empty()
                || secret.len() > 1024
                || secret
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(ApiError::BadRequest("the access token is invalid".into()));
            }
        }
        "ssh" => {
            if !(secret.starts_with("-----BEGIN ") && secret.contains("PRIVATE KEY-----"))
                || secret.len() > 16 * 1024
            {
                return Err(ApiError::BadRequest(
                    "paste an unencrypted SSH private key (-----BEGIN OPENSSH PRIVATE KEY-----)"
                        .into(),
                ));
            }
            if secret.contains("ENCRYPTED") {
                return Err(ApiError::BadRequest(
                    "passphrase-protected keys are not supported; create a dedicated deploy key"
                        .into(),
                ));
            }
        }
        _ => return Err(ApiError::BadRequest("kind must be token or ssh".into())),
    }
    let known_hosts = i.known_hosts.trim();
    if known_hosts.len() > 16 * 1024 {
        return Err(ApiError::BadRequest("known_hosts is too long".into()));
    }
    for line in known_hosts
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 || !parts[1].starts_with("ssh-") && !parts[1].starts_with("ecdsa-") {
            return Err(ApiError::BadRequest(format!(
                "known_hosts line is not '<host> <key-type> <key>': {line}"
            )));
        }
    }
    let id = ambideploy_database::new_id();
    let enc = state
        .secrets
        .encrypt(secret.as_bytes(), &format!("git-credential:{id}"))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let c = state
        .db
        .insert_git_credential(&id, name, &i.kind, username, &enc, known_hosts)
        .await?;
    audit(state, u, "git_credential.create", &c.name).await;
    Ok(c)
}

pub async fn delete_git_credential(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    u.require_admin()?;
    state.db.delete_git_credential(id).await?;
    audit(state, u, "git_credential.delete", id).await;
    Ok(())
}

// ---------------------------------------------------------------- volumes

#[derive(Debug, Deserialize)]
pub struct VolumeInput {
    pub name: String,
    pub mount_path: String,
}

pub async fn add_volume(
    state: &AppState,
    u: &AuthUser,
    app_id: &str,
    i: VolumeInput,
) -> ApiResult<ambideploy_database::AppVolume> {
    let app = access::app_write(state, u, app_id).await?;
    if app.source_type == "compose" {
        return Err(ApiError::BadRequest(
            "Compose applications declare volumes in the Compose file".into(),
        ));
    }
    let name = i.name.trim();
    let path = i.mount_path.trim();
    ambideploy_core::source::validate_volume_name(name)?;
    ambideploy_core::source::validate_mount_path(path)?;
    let v = state.db.add_volume(app_id, name, path).await?;
    audit(state, u, "volume.add", &format!("{app_id}:{name}")).await;
    Ok(v)
}

/// Detach a volume from the application. The Docker volume and its data
/// are kept.
pub async fn delete_volume(
    state: &AppState,
    u: &AuthUser,
    app_id: &str,
    name: &str,
) -> ApiResult<()> {
    access::app_write(state, u, app_id).await?;
    state.db.delete_volume(app_id, name).await?;
    audit(state, u, "volume.detach", &format!("{app_id}:{name}")).await;
    Ok(())
}

/// Base URL users and webhooks reach the control plane at: the configured
/// public URL, else the request's Host.
pub fn public_base(state: &AppState, headers: &axum::http::HeaderMap) -> String {
    if let Some(u) = &state.cfg.core.public_url {
        return u.trim_end_matches('/').to_string();
    }
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| {
            h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        })
        .unwrap_or("localhost:8000");
    format!("http://{host}")
}
