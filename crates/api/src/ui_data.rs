//! Dashboard pages for databases and backups.

use std::collections::HashMap;

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use ambideploy_core::dbengine::ALL_ENGINES;
use ambideploy_dashboard::data::{self, BackupRow, ConnectionVm, DatabaseDetailVm, DatabaseRow};

use crate::access;
use crate::auth::UiUser;
use crate::error::ApiError;
use crate::state::AppState;
use crate::ui::{CsrfOnly, ctx, done, opt_num, page, redirect_with};
use crate::{backup, databases, remote};

fn backup_row(b: ambideploy_database::Backup) -> BackupRow {
    BackupRow {
        id: b.id,
        source: b.source_name,
        trigger: b.trigger,
        status: b.status,
        message: b.message,
        size: b.size_bytes,
        remote: b.remote_status,
        created_at: b.created_at,
    }
}

async fn project_names(st: &AppState) -> HashMap<String, String> {
    st.db
        .list_projects()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect()
}

async fn list_page(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let mut names = project_names(&st).await;
    names.retain(|id, _| u.can_see(id));
    let rows = st
        .db
        .list_databases(None)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|d| u.can_see(&d.project_id))
        .map(|d| DatabaseRow {
            project: names.get(&d.project_id).cloned().unwrap_or_default(),
            id: d.id,
            name: d.name,
            engine: d.engine,
            version: d.version,
            status: d.status,
            public_port: d.public_port,
            created_at: d.created_at,
        })
        .collect();
    let mut projects: Vec<(String, String)> = names
        .into_iter()
        .filter(|(id, _)| u.can_write_on(id))
        .collect();
    projects.sort_by(|a, b| a.1.cmp(&b.1));
    let engines = ALL_ENGINES
        .iter()
        .map(|e| {
            (
                e.as_str().to_string(),
                e.label().to_string(),
                e.default_version().to_string(),
                e.versions().iter().map(|v| v.to_string()).collect(),
            )
        })
        .collect();
    page(
        data::databases(
            &ctx(&u, "databases", &headers),
            rows,
            projects,
            engines,
            u.can_write_somewhere(),
        ),
        &headers,
    )
}

#[derive(Deserialize)]
struct CreateForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    project_id: String,
    name: String,
    engine: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    memory_limit_mb: Option<String>,
}

async fn create(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<CreateForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let v = databases::create(
            &st,
            &u,
            databases::DatabaseInput {
                project_id: f.project_id,
                name: f.name,
                engine: f.engine,
                version: f.version,
                database: None,
                username: None,
                public_port: None,
                cpu_limit_millis: None,
                memory_limit_mb: opt_num(&f.memory_limit_mb)?,
            },
        )
        .await?;
        Ok::<_, ApiError>(v.db.id)
    }
    .await;
    match res {
        Ok(id) => redirect_with(
            &format!("/databases/{id}"),
            true,
            "Database is being created; the image is pulled on first use.",
        ),
        Err(e) => redirect_with("/databases", false, &e.to_string()),
    }
}

async fn detail(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let v = match databases::get(&st, &u, &id).await {
        Ok(v) => v,
        Err(e) => return redirect_with("/databases", false, &e.to_string()),
    };
    let names = project_names(&st).await;
    let backups = st
        .db
        .list_backups(Some("database"), Some(&id), 50)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(backup_row)
        .collect();
    let destinations = st
        .db
        .list_backup_destinations()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|d| (d.id, d.name))
        .collect();
    let d = v.db;
    let vm = DatabaseDetailVm {
        project: names.get(&d.project_id).cloned().unwrap_or_default(),
        engine_label: v.engine_label.to_string(),
        health: v.health,
        host: v.internal_host,
        port: v.port,
        connection: v.connection.map(|c| ConnectionVm {
            internal_url: c.internal_url,
            external_url: c.external_url,
            username: c.username,
            password: c.password,
            root_password: c.root_password,
        }),
        destinations,
        backups,
        can_write: u.can_write_on(&d.project_id),
        can_admin: u.is_admin(),
        id: d.id,
        name: d.name,
        engine: d.engine,
        version: d.version,
        status: d.status,
        status_message: d.status_message,
        db_name: d.db_name,
        public_port: d.public_port,
        cpu_limit_millis: d.cpu_limit_millis,
        memory_limit_mb: d.memory_limit_mb,
        backup_interval_hours: d.backup_interval_hours,
        backup_retention: d.backup_retention,
        backup_destination_id: d.backup_destination_id,
    };
    page(
        data::database_detail(&ctx(&u, "databases", &headers), vm),
        &headers,
    )
}

#[derive(Deserialize)]
struct SettingsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    version: String,
    #[serde(default)]
    public_port: Option<String>,
    #[serde(default)]
    cpu_limit_millis: Option<String>,
    #[serde(default)]
    memory_limit_mb: Option<String>,
    #[serde(default)]
    backup_interval_hours: Option<String>,
    backup_retention: String,
    #[serde(default)]
    backup_destination_id: Option<String>,
}

async fn settings(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<SettingsForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        databases::update(
            &st,
            &u,
            &id,
            databases::DatabaseSettingsInput {
                version: f.version,
                public_port: opt_num(&f.public_port)?,
                cpu_limit_millis: opt_num(&f.cpu_limit_millis)?,
                memory_limit_mb: opt_num(&f.memory_limit_mb)?,
                backup_interval_hours: opt_num(&f.backup_interval_hours)?,
                backup_retention: opt_num(&Some(f.backup_retention))?.unwrap_or(7),
                backup_destination_id: f.backup_destination_id,
            },
        )
        .await?;
        Ok("Settings saved.".to_string())
    }
    .await;
    done(&format!("/databases/{id}"), res)
}

async fn action(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path((id, action)): Path<(String, String)>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        databases::action(&st, &u, &id, &action).await?;
        Ok(format!("Database {action} done."))
    }
    .await;
    done(&format!("/databases/{id}"), res)
}

async fn backup_now(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let db = access::database(&st, &u, &id).await?;
        u.require_write_on(&db.project_id)?;
        backup::start_database_backup(&st, &db, "manual", Some(&u)).await?;
        Ok("Backup started; refresh to see when it finishes.".to_string())
    }
    .await;
    done(&format!("/databases/{id}"), res)
}

#[derive(Deserialize)]
struct DeleteForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    confirm: String,
    #[serde(default)]
    purge: Option<String>,
}

async fn delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<DeleteForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let d = access::database(&st, &u, &id).await?;
        if f.confirm.trim() != d.name {
            return Err(ApiError::BadRequest(
                "confirmation did not match the database name".into(),
            ));
        }
        let purge = f.purge.is_some();
        databases::delete(&st, &u, &id, purge).await?;
        Ok(if purge {
            format!("Database {} and its data deleted.", d.name)
        } else {
            format!("Database {} deleted; its data volume was kept.", d.name)
        })
    }
    .await;
    match res {
        Ok(m) => redirect_with("/databases", true, &m),
        Err(e) => redirect_with(&format!("/databases/{id}"), false, &e.to_string()),
    }
}

// ------------------------------------------------------------------ backups

async fn backups_page(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    headers: HeaderMap,
) -> Response {
    let cp = access::backups(&st, &u, Some("control_plane"), None, 50)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(backup_row)
        .collect();
    let dbs = access::backups(&st, &u, Some("database"), None, 100)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(backup_row)
        .collect();
    let destinations = st
        .db
        .list_backup_destinations()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|_| u.is_admin())
        .map(|d| data::DestinationRow {
            id: d.id,
            name: d.name,
            endpoint: d.endpoint,
            bucket: d.bucket,
            prefix: d.prefix,
        })
        .collect();
    let s = backup::cp_settings(&st).await.ok();
    let vm = data::BackupsVm {
        control_plane: cp,
        databases: dbs,
        destinations,
        interval_hours: s.as_ref().and_then(|s| s.interval_hours),
        retention: s.as_ref().map(|s| s.retention).unwrap_or(7),
        destination_id: s.and_then(|s| s.destination_id),
        backups_dir: if u.is_admin() {
            st.cfg.backups_dir().display().to_string()
        } else {
            String::new()
        },
        can_write: u.can_write_somewhere(),
        can_admin: u.is_admin(),
    };
    page(data::backups(&ctx(&u, "backups", &headers), vm), &headers)
}

async fn cp_now(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        backup::start_control_plane_backup(&st, "manual", Some(&u)).await?;
        Ok("Control-plane backup started.".to_string())
    }
    .await;
    done("/backups", res)
}

#[derive(Deserialize)]
struct CpSettingsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    interval_hours: Option<String>,
    retention: String,
    #[serde(default)]
    destination_id: Option<String>,
}

async fn cp_settings(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<CpSettingsForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        backup::put_cp_settings(
            &st,
            &u,
            backup::ControlPlaneSettings {
                interval_hours: opt_num(&f.interval_hours)?,
                retention: opt_num(&Some(f.retention))?.unwrap_or(7),
                destination_id: f.destination_id,
            },
        )
        .await?;
        Ok("Backup schedule saved.".to_string())
    }
    .await;
    done("/backups", res)
}

#[derive(Deserialize)]
struct DestinationForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    endpoint: String,
    region: String,
    bucket: String,
    #[serde(default)]
    prefix: String,
    access_key: String,
    secret_key: String,
    #[serde(default)]
    path_style: Option<String>,
}

async fn destination_create(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<DestinationForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let d = remote::create_destination(
            &st,
            &u,
            remote::DestinationInput {
                name: f.name,
                endpoint: f.endpoint,
                region: f.region,
                bucket: f.bucket,
                prefix: f.prefix,
                access_key: f.access_key,
                secret_key: f.secret_key,
                path_style: f.path_style.is_some(),
            },
        )
        .await?;
        Ok(format!("Offsite storage {} checked and saved.", d.name))
    }
    .await;
    done("/backups", res)
}

async fn destination_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        remote::delete_destination(&st, &u, &id).await?;
        Ok("Offsite storage removed; existing remote copies were not deleted.".to_string())
    }
    .await;
    done("/backups", res)
}

/// Where to return after acting on a backup.
async fn back_to(st: &AppState, id: &str) -> String {
    match st.db.get_backup(id).await {
        Ok(Some(b)) if b.kind == "database" => match b.source_id {
            Some(s) if st.db.get_database(&s).await.ok().flatten().is_some() => {
                format!("/databases/{s}")
            }
            _ => "/backups".into(),
        },
        _ => "/backups".into(),
    }
}

async fn verify(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let to = back_to(&st, &id).await;
    let res = async {
        u.check_csrf(&f.csrf)?;
        let b = access::backup(&st, &u, &id).await?;
        access::require_backup_write(&st, &u, &b).await?;
        backup::verify(&st, &b).await?;
        Ok("Backup verified: checksum and encryption intact.".to_string())
    }
    .await;
    done(&to, res)
}

#[derive(Deserialize)]
struct RestoreForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    confirm: Option<String>,
}

async fn restore(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<RestoreForm>,
) -> Response {
    let to = back_to(&st, &id).await;
    let res = async {
        u.check_csrf(&f.csrf)?;
        if f.confirm.is_none() {
            return Err(ApiError::BadRequest(
                "tick “replace data” to confirm the restore".into(),
            ));
        }
        backup::start_restore(&st, &u, &id).await?;
        Ok("Restore started: a safety backup is taken first. The result appears under “Last event”.".to_string())
    }
    .await;
    done(&to, res)
}

async fn delete_backup(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let to = back_to(&st, &id).await;
    let res = async {
        u.check_csrf(&f.csrf)?;
        backup::delete(&st, &u, &id).await?;
        Ok("Backup deleted.".to_string())
    }
    .await;
    done(&to, res)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/databases", get(list_page).post(create))
        .route("/databases/{id}", get(detail))
        .route("/databases/{id}/settings", post(settings))
        .route("/databases/{id}/actions/{action}", post(action))
        .route("/databases/{id}/backup", post(backup_now))
        .route("/databases/{id}/delete", post(delete))
        .route("/backups", get(backups_page))
        .route("/backups/control-plane", post(cp_now))
        .route("/backups/settings", post(cp_settings))
        .route("/backups/destinations", post(destination_create))
        .route(
            "/backups/destinations/{id}/delete",
            post(destination_delete),
        )
        .route("/backups/{id}/verify", post(verify))
        .route("/backups/{id}/restore", post(restore))
        .route("/backups/{id}/delete", post(delete_backup))
}
