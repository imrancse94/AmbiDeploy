//! Managed databases: provisioning through the worker, settings, lifecycle
//! and connection details.

use serde::{Deserialize, Serialize};

use ambideploy_core::dbengine::{self, DbCredentials, DbEngine};
use ambideploy_core::model::validate_resource_name;
use ambideploy_core::worker_api::{DatabaseRequest, RESERVED_HOST_PORTS};
use ambideploy_database::ManagedDatabase;
use ambideploy_database::backups::{DatabaseSettings, NewDatabase};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::service::audit;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct DatabaseInput {
    pub project_id: String,
    pub name: String,
    pub engine: String,
    #[serde(default)]
    pub version: Option<String>,
    /// Database name (default `app`; not used by Redis/Valkey).
    #[serde(default)]
    pub database: Option<String>,
    /// User name (default `app`; not used by Redis/Valkey).
    #[serde(default)]
    pub username: Option<String>,
    /// Publish on this host port on all interfaces (administrators only).
    #[serde(default)]
    pub public_port: Option<i64>,
    #[serde(default)]
    pub cpu_limit_millis: Option<i64>,
    #[serde(default)]
    pub memory_limit_mb: Option<i64>,
}

/// Full settings (PUT semantics: omitted optional fields are cleared).
#[derive(Debug, Deserialize)]
pub struct DatabaseSettingsInput {
    pub version: String,
    #[serde(default)]
    pub public_port: Option<i64>,
    #[serde(default)]
    pub cpu_limit_millis: Option<i64>,
    #[serde(default)]
    pub memory_limit_mb: Option<i64>,
    /// Hours between scheduled backups; omitted or null disables them.
    #[serde(default)]
    pub backup_interval_hours: Option<i64>,
    #[serde(default = "seven")]
    pub backup_retention: i64,
    #[serde(default)]
    pub backup_destination_id: Option<String>,
}

fn seven() -> i64 {
    7
}

/// A database with its live container state and, for users who may write,
/// connection details.
#[derive(Debug, Serialize)]
pub struct DatabaseView {
    #[serde(flatten)]
    pub db: ManagedDatabase,
    pub engine_label: &'static str,
    /// Docker health: starting, healthy, unhealthy; None if unknown.
    pub health: Option<String>,
    pub running: Option<bool>,
    /// Network alias and port on the project network.
    pub internal_host: String,
    pub port: u16,
    pub connection: Option<Connection>,
}

#[derive(Debug, Serialize)]
pub struct Connection {
    pub internal_url: String,
    pub external_url: Option<String>,
    pub database: String,
    pub username: String,
    pub password: String,
    /// MySQL/MariaDB root or MongoDB admin password.
    pub root_password: String,
}

fn opt_non_empty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn validate_limits(cpu: Option<i64>, mem: Option<i64>) -> ApiResult<()> {
    if cpu.is_some_and(|c| !(10..=256_000).contains(&c)) {
        return Err(ApiError::BadRequest(
            "cpu limit must be 10-256000 millicores".into(),
        ));
    }
    if mem.is_some_and(|m| !(64..=1_048_576).contains(&m)) {
        return Err(ApiError::BadRequest(
            "databases need a memory limit of at least 64 MiB".into(),
        ));
    }
    Ok(())
}

fn validate_public_port(u: &AuthUser, p: Option<i64>) -> ApiResult<()> {
    if let Some(p) = p {
        u.require_admin()?;
        if !(1024..=65535).contains(&p) || RESERVED_HOST_PORTS.contains(&(p as u16)) {
            return Err(ApiError::BadRequest(
                "external port must be 1024-65535 and not 8000".into(),
            ));
        }
    }
    Ok(())
}

pub fn credentials(state: &AppState, db: &ManagedDatabase) -> ApiResult<DbCredentials> {
    let dec = |enc: &str, what: &str| {
        state
            .secrets
            .decrypt_string(enc, &format!("database:{}:{what}", db.id))
            .map_err(|e| ApiError::Internal(format!("database secret: {e}")))
    };
    Ok(DbCredentials {
        database: db.db_name.clone(),
        username: db.username.clone(),
        password: dec(&db.password_enc, "password")?,
        root_password: dec(&db.root_password_enc, "root")?,
    })
}

pub fn engine_of(db: &ManagedDatabase) -> ApiResult<DbEngine> {
    DbEngine::parse(&db.engine).map_err(|e| ApiError::Internal(e.to_string()))
}

fn worker_request(
    state: &AppState,
    db: &ManagedDatabase,
    pull: bool,
) -> ApiResult<DatabaseRequest> {
    Ok(DatabaseRequest {
        database_id: db.id.clone(),
        project_id: db.project_id.clone(),
        name: db.name.clone(),
        engine: engine_of(db)?,
        version: db.version.clone(),
        credentials: credentials(state, db)?,
        cpu_millis: db.cpu_limit_millis.map(|c| c as u32),
        memory_mb: db.memory_limit_mb.map(|m| m as u32),
        public_port: db.public_port.map(|p| p as u16),
        pull,
    })
}

/// Create or re-create the container in the background and record the
/// outcome on the row.
pub fn provision(state: &AppState, db: ManagedDatabase, pull: bool) {
    let state = state.clone();
    tokio::spawn(async move {
        let _ = state
            .db
            .set_database_status(&db.id, "creating", None, None, None)
            .await;
        let req = match worker_request(&state, &db, pull) {
            Ok(r) => r,
            Err(e) => {
                let _ = state
                    .db
                    .set_database_status(&db.id, "failed", Some(&e.to_string()), None, None)
                    .await;
                return;
            }
        };
        match state.worker.ensure_database(&req).await {
            Ok(s) => {
                let _ = state
                    .db
                    .set_database_status(
                        &db.id,
                        "running",
                        None,
                        Some(&s.container_id),
                        Some(&s.image_id),
                    )
                    .await;
                tracing::info!(database = %db.name, engine = %db.engine, "database ready");
            }
            Err(e) => {
                tracing::warn!(database = %db.name, error = %e, "database provisioning failed");
                let _ = state
                    .db
                    .set_database_status(&db.id, "failed", Some(&e.to_string()), None, None)
                    .await;
            }
        }
    });
}

pub async fn create(state: &AppState, u: &AuthUser, i: DatabaseInput) -> ApiResult<DatabaseView> {
    u.require_write_on(&i.project_id)?;
    let name = i.name.trim().to_string();
    validate_resource_name(&name)?;
    state
        .db
        .get_project(&i.project_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("project not found".into()))?;
    let engine = DbEngine::parse(i.engine.trim())?;
    let version = opt_non_empty(i.version).unwrap_or_else(|| engine.default_version().to_string());
    dbengine::validate_engine_version(engine, &version)?;
    let db_name = opt_non_empty(i.database).unwrap_or_else(|| "app".into());
    let username = opt_non_empty(i.username).unwrap_or_else(|| "app".into());
    validate_limits(i.cpu_limit_millis, i.memory_limit_mb)?;
    validate_public_port(u, i.public_port)?;
    // The name is the database's host name on the project network, which
    // it shares with the project's applications.
    if state
        .db
        .list_applications(Some(&i.project_id))
        .await?
        .iter()
        .any(|a| a.name.eq_ignore_ascii_case(&name))
    {
        return Err(ApiError::Conflict(format!(
            "an application in this project is already named '{name}'"
        )));
    }
    let creds = DbCredentials {
        database: db_name,
        username,
        password: ambideploy_security::random_alnum(32),
        root_password: ambideploy_security::random_alnum(32),
    };
    creds.validate(engine)?;
    let id = ambideploy_database::new_id();
    let enc = |v: &str, what: &str| {
        state
            .secrets
            .encrypt(v.as_bytes(), &format!("database:{id}:{what}"))
            .map_err(|e| ApiError::Internal(e.to_string()))
    };
    let row = NewDatabase {
        id: id.clone(),
        project_id: i.project_id,
        name,
        engine: engine.as_str().to_string(),
        version,
        db_name: creds.database.clone(),
        username: creds.username.clone(),
        password_enc: enc(&creds.password, "password")?,
        root_password_enc: enc(&creds.root_password, "root")?,
        public_port: i.public_port,
        cpu_limit_millis: i.cpu_limit_millis,
        memory_limit_mb: i.memory_limit_mb,
    };
    let db = state.db.insert_database(&row).await.map_err(|e| match e {
        ambideploy_database::DbError::Conflict(m) if m.contains("public_port") => {
            ApiError::Conflict("another database already uses that external port".into())
        }
        ambideploy_database::DbError::Conflict(_) => {
            ApiError::Conflict("a database with that name already exists in the project".into())
        }
        other => other.into(),
    })?;
    audit(state, u, "database.create", &db.id).await;
    provision(state, db.clone(), false);
    view(state, u, db, false).await
}

pub async fn get(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<DatabaseView> {
    let db = crate::access::database(state, u, id).await?;
    view(state, u, db, true).await
}

pub async fn list(
    state: &AppState,
    u: &AuthUser,
    project_id: Option<&str>,
) -> ApiResult<Vec<DatabaseView>> {
    let mut out = Vec::new();
    for db in state.db.list_databases(project_id).await? {
        if !u.can_see(&db.project_id) {
            continue;
        }
        out.push(view(state, u, db, false).await?);
    }
    Ok(out)
}

/// `live`: ask the worker for the container's current health.
pub async fn view(
    state: &AppState,
    u: &AuthUser,
    db: ManagedDatabase,
    live: bool,
) -> ApiResult<DatabaseView> {
    let engine = engine_of(&db)?;
    let (health, running) = if live && db.status != "creating" {
        match state.worker.database_status(&db.id).await {
            Ok(s) => (s.health, Some(s.running)),
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };
    let connection = if u.can_write_on(&db.project_id) {
        let c = credentials(state, &db)?;
        let host = state
            .cfg
            .core
            .public_domain
            .clone()
            .unwrap_or_else(|| "<server-address>".into());
        Some(Connection {
            internal_url: dbengine::connection_url(engine, &db.name, engine.port(), &c),
            external_url: db
                .public_port
                .map(|p| dbengine::connection_url(engine, &host, p as u16, &c)),
            database: c.database,
            username: c.username,
            password: c.password,
            root_password: c.root_password,
        })
    } else {
        None
    };
    Ok(DatabaseView {
        engine_label: engine.label(),
        internal_host: db.name.clone(),
        port: engine.port(),
        health,
        running,
        connection,
        db,
    })
}

pub async fn update(
    state: &AppState,
    u: &AuthUser,
    id: &str,
    i: DatabaseSettingsInput,
) -> ApiResult<DatabaseView> {
    let db = crate::access::database(state, u, id).await?;
    u.require_write_on(&db.project_id)?;
    let engine = engine_of(&db)?;
    let version = i.version.trim().to_string();
    dbengine::validate_engine_version(engine, &version)?;
    if major_of(&version) < major_of(&db.version) {
        return Err(ApiError::BadRequest(
            "downgrading to an older major version is not supported; restore a backup into a new database instead".into(),
        ));
    }
    validate_limits(i.cpu_limit_millis, i.memory_limit_mb)?;
    if i.public_port != db.public_port {
        validate_public_port(u, i.public_port)?;
        if i.public_port.is_none() {
            u.require_admin()?;
        }
    }
    if i.backup_interval_hours
        .is_some_and(|h| !(1..=24 * 30).contains(&h))
    {
        return Err(ApiError::BadRequest(
            "backup interval must be 1-720 hours".into(),
        ));
    }
    if !(1..=365).contains(&i.backup_retention) {
        return Err(ApiError::BadRequest(
            "keep between 1 and 365 backups".into(),
        ));
    }
    let dest = opt_non_empty(i.backup_destination_id);
    if let Some(d) = &dest {
        state
            .db
            .get_backup_destination(d)
            .await?
            .ok_or_else(|| ApiError::BadRequest("backup destination not found".into()))?;
    }
    let recreate = version != db.version
        || i.public_port != db.public_port
        || i.cpu_limit_millis != db.cpu_limit_millis
        || i.memory_limit_mb != db.memory_limit_mb;
    let version_changed = version != db.version;
    state
        .db
        .update_database_settings(
            id,
            &DatabaseSettings {
                version,
                public_port: i.public_port,
                cpu_limit_millis: i.cpu_limit_millis,
                memory_limit_mb: i.memory_limit_mb,
                backup_interval_hours: i.backup_interval_hours,
                backup_retention: i.backup_retention,
                backup_destination_id: dest,
            },
        )
        .await
        .map_err(|e| match e {
            ambideploy_database::DbError::Conflict(_) => {
                ApiError::Conflict("another database already uses that external port".into())
            }
            other => other.into(),
        })?;
    audit(state, u, "database.update", id).await;
    let db = state.db.get_database(id).await?.ok_or(ApiError::NotFound)?;
    if recreate {
        provision(state, db.clone(), version_changed);
    }
    view(state, u, db, false).await
}

fn major_of(v: &str) -> u32 {
    v.split(['.', '-'])
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0)
}

/// `action`: start, stop or restart (re-create the container).
pub async fn action(
    state: &AppState,
    u: &AuthUser,
    id: &str,
    action: &str,
) -> ApiResult<DatabaseView> {
    let db = crate::access::database(state, u, id).await?;
    u.require_write_on(&db.project_id)?;
    if db.status == "creating" {
        return Err(ApiError::Conflict(
            "the database is still being created".into(),
        ));
    }
    match action {
        "start" | "stop" => {
            let s = state
                .worker
                .database_action(id, action)
                .await
                .map_err(|e| ApiError::Unavailable(e.to_string()))?;
            let status = if s.running { "running" } else { "stopped" };
            state
                .db
                .set_database_status(id, status, None, Some(&s.container_id), None)
                .await?;
        }
        "recreate" => provision(state, db.clone(), false),
        _ => return Err(ApiError::BadRequest("unknown action".into())),
    }
    audit(state, u, &format!("database.{action}"), id).await;
    let db = state.db.get_database(id).await?.ok_or(ApiError::NotFound)?;
    view(state, u, db, true).await
}

/// Remove the container. With `purge`, the data volume is deleted too;
/// otherwise it is kept. Backups are always kept.
pub async fn delete(state: &AppState, u: &AuthUser, id: &str, purge: bool) -> ApiResult<()> {
    u.require_admin()?;
    let db = state.db.get_database(id).await?.ok_or(ApiError::NotFound)?;
    let _lock = crate::backup::lock(&db.id)?;
    match state.worker.remove_database(&db.id, purge).await {
        Ok(()) | Err(crate::worker_client::WorkerClientError::Rejected { status: 404, .. }) => {}
        Err(e) => return Err(ApiError::Unavailable(e.to_string())),
    }
    state.db.delete_database(&db.id).await?;
    audit(
        state,
        u,
        if purge {
            "database.delete_purge"
        } else {
            "database.delete"
        },
        &db.id,
    )
    .await;
    Ok(())
}

/// After a restart: finish interrupted provisioning and re-create
/// containers that disappeared (data volumes are kept by Docker).
pub async fn reconcile(state: &AppState) {
    let Ok(dbs) = state.db.list_databases(None).await else {
        return;
    };
    for db in dbs {
        match db.status.as_str() {
            "creating" => provision(state, db, false),
            "running" => {
                if let Err(crate::worker_client::WorkerClientError::Rejected {
                    status: 404, ..
                }) = state.worker.database_status(&db.id).await
                {
                    tracing::warn!(database = %db.name, "database container missing; re-creating");
                    provision(state, db, false);
                }
            }
            _ => {}
        }
    }
}
