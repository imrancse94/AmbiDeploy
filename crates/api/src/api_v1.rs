//! REST API under `/api/v1`. Responses: `{"data": ...}` on success,
//! `{"error": {"code", "message"}}` on failure.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::access::{self, require_backup_write};
use crate::auth::{self, ApiUser, ClientIp};
use crate::error::{ApiError, ApiResult};
use crate::service::{self, AppInput, DomainInput, DomainUpdate, EnvInput, ProjectInput};
use crate::state::AppState;
use crate::tokens;
use crate::users;

fn ok<T: Serialize>(v: T) -> Json<Value> {
    Json(json!({ "data": v }))
}

#[derive(Deserialize)]
struct LoginInput {
    username: String,
    password: String,
    /// Authenticator or recovery code, for accounts with 2FA.
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Deserialize)]
struct Page {
    #[serde(default = "default_limit")]
    limit: i64,
    app_id: Option<String>,
    project_id: Option<String>,
}

fn default_limit() -> i64 {
    50
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    after: i64,
    #[serde(default = "log_limit")]
    limit: i64,
}

fn log_limit() -> i64 {
    500
}

#[derive(Deserialize)]
struct TokenInput {
    name: String,
    #[serde(default)]
    expires_in_days: Option<i64>,
}

async fn login(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(i): Json<LoginInput>,
) -> ApiResult<Response> {
    if !auth::same_origin(&headers) {
        return Err(ApiError::Forbidden);
    }
    let user = auth::login(&st, &i.username, &i.password, i.totp.as_deref(), ip).await?;
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let (cookie, csrf) = auth::create_session(&st, &user, ip, ua).await?;
    let _ = st
        .db
        .audit(
            Some(&user.id),
            "auth.login",
            None,
            ip.map(|i| i.to_string()).as_deref(),
            None,
        )
        .await;
    Ok((
        [(header::SET_COOKIE, cookie)],
        ok(json!({ "user": user, "csrf_token": csrf })),
    )
        .into_response())
}

async fn logout(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Response> {
    if let Some(h) = &u.session_hash {
        st.db.delete_session(h).await?;
    }
    Ok((
        [(header::SET_COOKIE, auth::clear_cookie(st.secure_cookies))],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}

async fn me(ApiUser(u): ApiUser) -> Json<Value> {
    ok(json!({ "user": u.user, "csrf_token": if u.via_token { None } else { Some(u.csrf) } }))
}

async fn create_token(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<TokenInput>,
) -> ApiResult<Json<Value>> {
    let t = tokens::create(&st, &u, &i.name, i.expires_in_days).await?;
    Ok(ok(
        json!({ "id": t.id, "token": t.token, "expires_at": t.expires_at }),
    ))
}

async fn list_tokens(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Json<Value>> {
    Ok(ok(tokens::list(&st, &u).await?))
}

async fn revoke_token(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    tokens::revoke(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct UserInput {
    username: String,
    password: String,
    role: String,
}

#[derive(Deserialize)]
struct UserUpdate {
    role: Option<String>,
    disabled: Option<bool>,
    password: Option<String>,
    /// Turn the user's two-factor authentication off.
    #[serde(default)]
    reset_two_factor: bool,
}

async fn list_users(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Json<Value>> {
    Ok(ok(users::list(&st, &u).await?))
}

async fn create_user(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<UserInput>,
) -> ApiResult<Json<Value>> {
    Ok(ok(users::create(
        &st,
        &u,
        &i.username,
        &i.password,
        &i.role,
    )
    .await?))
}

async fn update_user(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Json(i): Json<UserUpdate>,
) -> ApiResult<StatusCode> {
    if i.role.is_some() || i.disabled.is_some() {
        users::update(&st, &u, &id, i.role.as_deref(), i.disabled).await?;
    }
    if let Some(p) = &i.password {
        users::reset_password(&st, &u, &id, p).await?;
    }
    if i.reset_two_factor {
        users::reset_two_factor(&st, &u, &id).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MemberInput {
    user_id: String,
    role: String,
}

async fn list_members(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(ok(access::members(&st, &u, &id).await?))
}

async fn set_member(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Json(i): Json<MemberInput>,
) -> ApiResult<StatusCode> {
    access::set_member(&st, &u, &id, &i.user_id, &i.role).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_member(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path((id, user_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    access::remove_member(&st, &u, &id, &user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_projects(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Json<Value>> {
    Ok(ok(access::projects(&st, &u).await?))
}

async fn create_project(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<ProjectInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::CREATED,
        ok(service::create_project(&st, &u, i).await?),
    ))
}

async fn delete_project(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    service::delete_project(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_apps(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Query(p): Query<Page>,
) -> ApiResult<Json<Value>> {
    Ok(ok(access::apps(&st, &u, p.project_id.as_deref()).await?))
}

async fn create_app(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<AppInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::CREATED,
        ok(service::create_app(&st, &u, i).await?),
    ))
}

async fn get_app(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(ok(access::app(&st, &u, &id).await?))
}

async fn update_app(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Json(i): Json<AppInput>,
) -> ApiResult<Json<Value>> {
    Ok(ok(service::update_app(&st, &u, &id, i).await?))
}

async fn delete_app(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    service::delete_app(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_env(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    access::app(&st, &u, &id).await?;
    let vars: Vec<Value> = service::list_env(&st, &id)
        .await?
        .into_iter()
        .map(|(k, secret, v)| json!({ "key": k, "secret": secret, "value": v }))
        .collect();
    Ok(ok(vars))
}

async fn set_env(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Json(i): Json<EnvInput>,
) -> ApiResult<StatusCode> {
    service::set_env(&st, &u, &id, i).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_env(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path((id, key)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    service::delete_env(&st, &u, &id, &key).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_domains(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Query(p): Query<Page>,
) -> ApiResult<Json<Value>> {
    Ok(ok(access::domains(&st, &u, p.app_id.as_deref()).await?))
}

async fn app_domains(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    access::app(&st, &u, &id).await?;
    Ok(ok(st.db.list_domains(Some(&id)).await?))
}

async fn add_domain(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Json(i): Json<DomainInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::CREATED,
        ok(service::add_domain(&st, &u, &id, i).await?),
    ))
}

async fn update_domain(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Json(i): Json<DomainUpdate>,
) -> ApiResult<Json<Value>> {
    Ok(ok(service::update_domain(&st, &u, &id, i).await?))
}

async fn list_certificates(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(crate::tls::list_certificates(&st).await?))
}

async fn upload_certificate(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<crate::tls::UploadInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::CREATED,
        ok(crate::tls::upload(&st, &u, i).await?),
    ))
}

async fn delete_certificate(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    crate::tls::delete(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn certificate_status(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(crate::tls::status(&st).await?))
}

#[derive(Deserialize)]
struct RenewInput {
    #[serde(default)]
    domain: Option<String>,
}

async fn renew_certificates(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<RenewInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let names = crate::tls::renew(&st, &u, i.domain).await?;
    Ok((StatusCode::ACCEPTED, ok(json!({ "queued": names }))))
}

async fn get_acme_settings(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(crate::tls::get_settings(&st).await?))
}

async fn put_acme_settings(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<crate::tls::AcmeSettingsInput>,
) -> ApiResult<Json<Value>> {
    Ok(ok(crate::tls::put_settings(&st, &u, i).await?))
}

async fn delete_domain(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    service::delete_domain(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn deploy(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::ACCEPTED,
        ok(service::deploy(&st, &u, &id, "api").await?),
    ))
}

async fn list_deployments(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Query(p): Query<Page>,
) -> ApiResult<Json<Value>> {
    Ok(ok(access::deployments(
        &st,
        &u,
        p.app_id.as_deref(),
        p.limit.clamp(1, 500),
    )
    .await?))
}

async fn get_deployment(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (d, _) = access::deployment(&st, &u, &id).await?;
    let containers = st.db.list_containers(&id).await?;
    Ok(ok(json!({ "deployment": d, "containers": containers })))
}

async fn deployment_logs(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Query(q): Query<LogQuery>,
) -> ApiResult<Json<Value>> {
    access::deployment(&st, &u, &id).await?;
    Ok(ok(st
        .db
        .deployment_logs_after(&id, q.after.max(0), q.limit.clamp(1, 5000))
        .await?))
}

async fn cancel(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    service::cancel(&st, &u, &id).await?;
    Ok(StatusCode::ACCEPTED)
}

async fn rollback(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::ACCEPTED,
        ok(service::rollback(&st, &u, &id).await?),
    ))
}

async fn containers(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Query(p): Query<Page>,
) -> ApiResult<Json<Value>> {
    let mine = access::visible_apps_filter(&st, &u).await?;
    let mut list = st
        .worker
        .list(p.app_id.as_deref())
        .await
        .map_err(|e| ApiError::Unavailable(e.to_string()))?;
    if let Some(mine) = mine {
        list.retain(|c| c.app_id.as_ref().is_some_and(|a| mine.contains(a)));
    }
    Ok(ok(list))
}

async fn container_logs(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    if let Some(mine) = access::visible_apps_filter(&st, &u).await? {
        let list = st
            .worker
            .list(None)
            .await
            .map_err(|e| ApiError::Unavailable(e.to_string()))?;
        let allowed = list
            .iter()
            .any(|c| c.id == id && c.app_id.as_ref().is_some_and(|a| mine.contains(a)));
        if !allowed {
            return Err(ApiError::NotFound);
        }
    }
    let lines = st
        .worker
        .logs(&id, 200)
        .await
        .map_err(|e| ApiError::Unavailable(e.to_string()))?;
    Ok(ok(lines))
}

async fn proxy_routes(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(st.db.latest_route_snapshot().await?))
}

async fn proxy_status(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    let status = crate::internal::proxy_get(&st, "/status")
        .await
        .ok_or_else(|| ApiError::Unavailable("proxy unreachable".into()))?;
    let v: Value = serde_json::from_str(&status).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(ok(v))
}

async fn proxy_reload(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    let v = st.publish_routes().await?;
    Ok(ok(json!({ "version": v })))
}

async fn system(State(st): State<AppState>, ApiUser(_): ApiUser) -> ApiResult<Json<Value>> {
    let host = crate::monitor::snapshot();
    let docker = st.worker.system().await.ok();
    Ok(ok(json!({
        "version": ambideploy_core::VERSION,
        "host": {
            "cpu_percent": host.cpu_pct, "memory_used": host.mem_used, "memory_total": host.mem_total,
            "disk_used": host.disk_used, "disk_total": host.disk_total,
            "load": [host.load.0, host.load.1, host.load.2], "uptime_secs": host.uptime_secs,
        },
        "docker": docker,
    })))
}

async fn audit(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Query(p): Query<Page>,
) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(st.db.list_audit(p.limit.clamp(1, 1000)).await?))
}

async fn health(State(st): State<AppState>) -> Response {
    let db = sqlx_ping(&st).await;
    let code = if db {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(json!({ "status": if db { "ok" } else { "degraded" }, "database": db, "version": ambideploy_core::VERSION }))).into_response()
}

async fn sqlx_ping(st: &AppState) -> bool {
    st.db.get_setting("schema").await.is_ok()
}

async fn metrics(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Response> {
    u.require_admin()?;
    let mut out = String::new();
    let h = crate::monitor::snapshot();
    out.push_str(&format!(
        "# TYPE ambideploy_host_cpu_percent gauge\nambideploy_host_cpu_percent {}\n# TYPE ambideploy_host_memory_used_bytes gauge\nambideploy_host_memory_used_bytes {}\n# TYPE ambideploy_host_memory_total_bytes gauge\nambideploy_host_memory_total_bytes {}\n# TYPE ambideploy_host_disk_used_bytes gauge\nambideploy_host_disk_used_bytes {}\n",
        h.cpu_pct, h.mem_used, h.mem_total, h.disk_used
    ));
    if let Some(p) = crate::internal::proxy_get(&st, "/metrics").await {
        out.push_str(&p);
    }
    Ok(([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], out).into_response())
}

async fn list_registries(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(st.db.list_registries().await?))
}

async fn create_registry(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<service::RegistryInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::CREATED,
        ok(service::create_registry(&st, &u, i).await?),
    ))
}

async fn delete_registry(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    service::delete_registry(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- databases

#[derive(Deserialize)]
struct DbListQuery {
    project_id: Option<String>,
}

async fn list_databases(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Query(q): Query<DbListQuery>,
) -> ApiResult<Json<Value>> {
    Ok(ok(
        crate::databases::list(&st, &u, q.project_id.as_deref()).await?
    ))
}

async fn create_database(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<crate::databases::DatabaseInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::ACCEPTED,
        ok(crate::databases::create(&st, &u, i).await?),
    ))
}

async fn get_database(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(ok(crate::databases::get(&st, &u, &id).await?))
}

async fn update_database(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Json(i): Json<crate::databases::DatabaseSettingsInput>,
) -> ApiResult<Json<Value>> {
    Ok(ok(crate::databases::update(&st, &u, &id, i).await?))
}

#[derive(Deserialize)]
struct PurgeQuery {
    #[serde(default)]
    purge: bool,
}

async fn delete_database(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Query(q): Query<PurgeQuery>,
) -> ApiResult<StatusCode> {
    crate::databases::delete(&st, &u, &id, q.purge).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn database_action(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path((id, action)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    Ok(ok(crate::databases::action(&st, &u, &id, &action).await?))
}

async fn database_backups(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Query(p): Query<Page>,
) -> ApiResult<Json<Value>> {
    access::database(&st, &u, &id).await?;
    Ok(ok(st
        .db
        .list_backups(Some("database"), Some(&id), p.limit)
        .await?))
}

async fn backup_database_now(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let db = access::database(&st, &u, &id).await?;
    u.require_write_on(&db.project_id)?;
    Ok((
        StatusCode::ACCEPTED,
        ok(crate::backup::start_database_backup(&st, &db, "manual", Some(&u)).await?),
    ))
}

// ------------------------------------------------------------------ backups

#[derive(Deserialize)]
struct BackupQuery {
    kind: Option<String>,
    source_id: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
}

async fn list_backups(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Query(q): Query<BackupQuery>,
) -> ApiResult<Json<Value>> {
    Ok(ok(access::backups(
        &st,
        &u,
        q.kind.as_deref(),
        q.source_id.as_deref(),
        q.limit,
    )
    .await?))
}

async fn get_backup(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(ok(access::backup(&st, &u, &id).await?))
}

async fn delete_backup(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    crate::backup::delete(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn verify_backup(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let b = access::backup(&st, &u, &id).await?;
    require_backup_write(&st, &u, &b).await?;
    let header = crate::backup::verify(&st, &b).await?;
    Ok(ok(json!({ "valid": true, "header": header })))
}

async fn restore_backup(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    crate::backup::start_restore(&st, &u, &id).await?;
    Ok((StatusCode::ACCEPTED, ok(json!({ "started": true }))))
}

async fn download_backup(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let (name, len, body) = crate::backup::open_download(&st, &u, &id).await?;
    let safe: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{safe}\""),
            ),
        ],
        body,
    )
        .into_response())
}

async fn backup_control_plane_now(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::ACCEPTED,
        ok(crate::backup::start_control_plane_backup(&st, "manual", Some(&u)).await?),
    ))
}

async fn get_backup_settings(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(crate::backup::cp_settings(&st).await?))
}

async fn put_backup_settings(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<crate::backup::ControlPlaneSettings>,
) -> ApiResult<Json<Value>> {
    Ok(ok(crate::backup::put_cp_settings(&st, &u, i).await?))
}

async fn list_destinations(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(st.db.list_backup_destinations().await?))
}

async fn create_destination(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<crate::remote::DestinationInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::CREATED,
        ok(crate::remote::create_destination(&st, &u, i).await?),
    ))
}

async fn delete_destination(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    crate::remote::delete_destination(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_git_credentials(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    u.require_admin()?;
    Ok(ok(st.db.list_git_credentials().await?))
}

async fn create_git_credential(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<service::GitCredentialInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::CREATED,
        ok(service::create_git_credential(&st, &u, i).await?),
    ))
}

async fn delete_git_credential(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    service::delete_git_credential(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_volumes(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    access::app(&st, &u, &id).await?;
    Ok(ok(st.db.list_volumes(&id).await?))
}

async fn add_volume(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
    Json(i): Json<service::VolumeInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    Ok((
        StatusCode::CREATED,
        ok(service::add_volume(&st, &u, &id, i).await?),
    ))
}

async fn delete_volume(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path((id, name)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    service::delete_volume(&st, &u, &id, &name).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Webhook URLs and secret (callers who can deploy only).
async fn get_webhook(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let app = access::app_write(&st, &u, &id).await?;
    let base = service::public_base(&st, &headers);
    Ok(ok(json!({
        "secret": service::webhook_secret(&st, &app),
        "github_url": format!("{base}/api/v1/webhooks/github/{id}"),
        "gitlab_url": format!("{base}/api/v1/webhooks/gitlab/{id}"),
        "deploy_url": format!("{base}/api/v1/webhooks/deploy/{id}"),
    })))
}

async fn rotate_webhook(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(ok(
        json!({ "secret": service::rotate_webhook_secret(&st, &u, &id).await? }),
    ))
}

async fn list_notifications(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    Ok(ok(crate::notifications::list(&st, &u).await?))
}

async fn create_notification(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<crate::notifications::ChannelInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let id = crate::notifications::create(&st, &u, i).await?;
    Ok((StatusCode::CREATED, ok(json!({ "id": id }))))
}

async fn delete_notification(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    crate::notifications::delete(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn test_notification(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    crate::notifications::test(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ServerInput {
    name: String,
}

async fn list_servers(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Json<Value>> {
    Ok(ok(crate::agents::list(&st, &u).await?))
}

async fn add_server(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<ServerInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (id, join_code) = crate::agents::add(&st, &u, &i.name).await?;
    Ok((
        StatusCode::CREATED,
        ok(json!({ "id": id, "join_code": join_code })),
    ))
}

async fn delete_server(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    crate::agents::delete(&st, &u, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn update_overview(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<Json<Value>> {
    Ok(ok(crate::updates::overview(&st, &u).await?))
}

async fn update_apply(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let tag = crate::updates::apply(&st, &u).await?;
    Ok((StatusCode::ACCEPTED, ok(json!({ "requested": tag }))))
}

async fn update_check(State(st): State<AppState>, ApiUser(u): ApiUser) -> ApiResult<Json<Value>> {
    let latest = crate::updates::check_now(&st, &u).await?;
    Ok(ok(json!({ "latest": latest })))
}

#[derive(Deserialize)]
struct AutoUpdateInput {
    enabled: bool,
}

async fn update_auto(
    State(st): State<AppState>,
    ApiUser(u): ApiUser,
    Json(i): Json<AutoUpdateInput>,
) -> ApiResult<StatusCode> {
    crate::updates::set_auto(&st, &u, i.enabled).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn openapi(ApiUser(_): ApiUser) -> Json<Value> {
    Json(crate::openapi::document())
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/openapi.json", get(openapi))
        .route("/servers", get(list_servers).post(add_server))
        .route("/servers/{id}", delete(delete_server))
        .route(
            "/notifications",
            get(list_notifications).post(create_notification),
        )
        .route("/notifications/{id}", delete(delete_notification))
        .route("/notifications/{id}/test", post(test_notification))
        .route("/ws/deployments/{id}", get(crate::ws::deployment))
        .route("/ws/monitoring", get(crate::ws::monitoring))
        .route("/ws/containers/{id}/logs", get(crate::ws::container_logs))
        .route("/ws/containers/{id}/terminal", get(crate::ws::terminal))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{id}", delete(revoke_token))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", axum::routing::patch(update_user))
        .route("/projects", get(list_projects).post(create_project))
        .route("/projects/{id}", delete(delete_project))
        .route("/projects/{id}/members", get(list_members).post(set_member))
        .route("/projects/{id}/members/{user_id}", delete(remove_member))
        .route("/applications", get(list_apps).post(create_app))
        .route(
            "/applications/{id}",
            get(get_app).put(update_app).delete(delete_app),
        )
        .route("/applications/{id}/env", get(list_env).post(set_env))
        .route("/applications/{id}/env/{key}", delete(delete_env))
        .route(
            "/applications/{id}/domains",
            get(app_domains).post(add_domain),
        )
        .route("/applications/{id}/deploy", post(deploy))
        .route(
            "/applications/{id}/volumes",
            get(list_volumes).post(add_volume),
        )
        .route("/applications/{id}/volumes/{name}", delete(delete_volume))
        .route(
            "/applications/{id}/webhook",
            get(get_webhook).post(rotate_webhook),
        )
        .route("/databases", get(list_databases).post(create_database))
        .route(
            "/databases/{id}",
            get(get_database)
                .put(update_database)
                .delete(delete_database),
        )
        .route("/databases/{id}/actions/{action}", post(database_action))
        .route(
            "/databases/{id}/backups",
            get(database_backups).post(backup_database_now),
        )
        .route("/backups", get(list_backups))
        .route("/backups/control-plane", post(backup_control_plane_now))
        .route(
            "/backups/settings",
            get(get_backup_settings).put(put_backup_settings),
        )
        .route(
            "/backups/destinations",
            get(list_destinations).post(create_destination),
        )
        .route("/backups/destinations/{id}", delete(delete_destination))
        .route("/backups/{id}", get(get_backup).delete(delete_backup))
        .route("/backups/{id}/verify", post(verify_backup))
        .route("/backups/{id}/restore", post(restore_backup))
        .route("/backups/{id}/download", get(download_backup))
        .route("/registries", get(list_registries).post(create_registry))
        .route("/registries/{id}", delete(delete_registry))
        .route(
            "/git-credentials",
            get(list_git_credentials).post(create_git_credential),
        )
        .route("/git-credentials/{id}", delete(delete_git_credential))
        .route("/webhooks/github/{id}", post(crate::webhook::github))
        .route("/webhooks/gitlab/{id}", post(crate::webhook::gitlab))
        .route("/webhooks/deploy/{id}", post(crate::webhook::deploy))
        .route("/domains", get(list_domains))
        .route("/domains/{id}", delete(delete_domain).patch(update_domain))
        .route(
            "/certificates",
            get(list_certificates).post(upload_certificate),
        )
        .route("/certificates/status", get(certificate_status))
        .route("/certificates/renew", post(renew_certificates))
        .route(
            "/certificates/settings",
            get(get_acme_settings).put(put_acme_settings),
        )
        .route("/certificates/{id}", delete(delete_certificate))
        .route("/deployments", get(list_deployments))
        .route("/deployments/{id}", get(get_deployment))
        .route("/deployments/{id}/logs", get(deployment_logs))
        .route("/deployments/{id}/cancel", post(cancel))
        .route("/deployments/{id}/rollback", post(rollback))
        .route("/containers", get(containers))
        .route("/containers/{id}/logs", get(container_logs))
        .route("/proxy/routes", get(proxy_routes))
        .route("/proxy/status", get(proxy_status))
        .route("/proxy/reload", post(proxy_reload))
        .route("/system", get(system))
        .route("/system/update", get(update_overview).post(update_apply))
        .route("/system/update/check", post(update_check))
        .route("/system/update/auto", axum::routing::put(update_auto))
        .route("/metrics", get(metrics))
        .route("/audit", get(audit))
}
