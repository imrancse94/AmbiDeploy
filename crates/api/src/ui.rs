//! Dashboard (Leptos SSR) handlers. Forms post back here; every mutation
//! verifies the CSRF token and goes through the shared service layer.

use std::collections::HashMap;

use axum::Form;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use ambideploy_dashboard::pages::{self, *};
use ambideploy_dashboard::{Flash, PageCtx};

use crate::access;
use crate::auth::{self, AuthUser, ClientIp, UiUser};
use crate::error::ApiError;
use crate::service::{self, AppInput, DomainInput, EnvInput, ProjectInput};
use crate::state::AppState;

const FLASH_COOKIE: &str = "ambi_flash";

fn encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()
}

fn flash_cookie(ok: bool, msg: &str) -> HeaderValue {
    let payload = format!(
        "{}{}",
        if ok { '1' } else { '0' },
        msg.chars().take(300).collect::<String>()
    );
    HeaderValue::from_str(&format!(
        "{FLASH_COOKIE}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=60",
        encode(payload.as_bytes())
    ))
    .expect("encoded cookie")
}

fn take_flash(headers: &HeaderMap) -> Option<Flash> {
    let raw = auth::cookie_value(headers, FLASH_COOKIE)?;
    let s = String::from_utf8(decode(&raw)?).ok()?;
    let mut chars = s.chars();
    let ok = chars.next()? == '1';
    Some(Flash {
        ok,
        message: chars.collect(),
    })
}

/// Render a page and clear any consumed flash cookie.
pub(crate) fn page(html: String, headers: &HeaderMap) -> Response {
    let mut resp = Html(html).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if auth::cookie_value(headers, FLASH_COOKIE).is_some() {
        h.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("ambi_flash=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),
        );
    }
    resp
}

pub(crate) fn redirect_with(to: &str, ok: bool, msg: &str) -> Response {
    let mut r = Redirect::to(to).into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, flash_cookie(ok, msg));
    r
}

/// Result of a form action: redirect back with a flash message.
pub(crate) fn done(to: &str, res: Result<String, ApiError>) -> Response {
    match res {
        Ok(msg) => redirect_with(to, true, &msg),
        Err(e) => redirect_with(to, false, &e.to_string()),
    }
}

pub(crate) fn ctx(u: &AuthUser, nav: &'static str, headers: &HeaderMap) -> PageCtx {
    PageCtx {
        username: u.user.username.clone(),
        role: u.user.role.clone(),
        csrf: u.csrf.clone(),
        nav,
        flash: take_flash(headers),
        update: crate::updates::banner(u),
    }
}

fn dep_row(d: &ambideploy_database::Deployment, names: &HashMap<String, String>) -> DeploymentRow {
    DeploymentRow {
        id: d.id.clone(),
        app_id: d.app_id.clone(),
        app_name: names
            .get(&d.app_id)
            .cloned()
            .unwrap_or_else(|| "(deleted)".into()),
        status: d.status.clone(),
        image: d.image.clone(),
        trigger: d.trigger.clone(),
        created_at: d.created_at,
    }
}

/// The answer for pages only administrators may open.
fn forbidden(u: &AuthUser, nav: &'static str, headers: &HeaderMap) -> Response {
    let c = ctx(u, nav, headers);
    (StatusCode::FORBIDDEN, page(pages::not_found(&c), headers)).into_response()
}

async fn app_names(st: &AppState) -> HashMap<String, String> {
    st.db
        .list_applications(None)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|a| (a.id, a.name))
        .collect()
}

#[derive(Deserialize)]
pub(crate) struct CsrfOnly {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
}

// ----------------------------------------------------------------- auth

async fn login_page(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if st.db.count_users().await.unwrap_or(1) == 0 {
        return page(pages::setup_unavailable(), &headers);
    }
    page(
        pages::login(take_flash(&headers).map(|f| f.message).as_deref()),
        &headers,
    )
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    code: String,
}

async fn login_submit(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Response {
    if !auth::same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match auth::login(&st, f.username.trim(), &f.password, Some(&f.code), ip).await {
        Ok(user) => {
            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            match auth::create_session(&st, &user, ip, ua).await {
                Ok((cookie, _)) => {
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
                    let mut r = Redirect::to("/").into_response();
                    r.headers_mut().insert(header::SET_COOKIE, cookie);
                    r
                }
                Err(e) => redirect_with("/login", false, &e.to_string()),
            }
        }
        Err(ApiError::RateLimited) => redirect_with(
            "/login",
            false,
            "Too many failed attempts. Try again in 15 minutes.",
        ),
        Err(ApiError::TotpRequired) => redirect_with(
            "/login",
            false,
            "Enter the code from your authenticator app as well.",
        ),
        Err(_) => redirect_with("/login", false, "Invalid username, password or code."),
    }
}

async fn logout(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<CsrfOnly>,
) -> Response {
    if u.check_csrf(&f.csrf).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(h) = &u.session_hash {
        let _ = st.db.delete_session(h).await;
    }
    let mut r = Redirect::to("/login").into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, auth::clear_cookie(st.secure_cookies));
    r
}

#[derive(Deserialize)]
struct SetupQuery {
    token: Option<String>,
}

async fn setup_page(
    State(st): State<AppState>,
    Query(q): Query<SetupQuery>,
    headers: HeaderMap,
) -> Response {
    let token = q.token.unwrap_or_default();
    let valid = st.db.count_users().await.unwrap_or(1) == 0
        && !token.is_empty()
        && st
            .db
            .setup_token_valid(&ambideploy_security::sha256_hex(token.as_bytes()))
            .await
            .unwrap_or(false);
    if !valid {
        return page(pages::setup_unavailable(), &headers);
    }
    let err = take_flash(&headers).map(|f| f.message);
    page(pages::setup(&token, err.as_deref()), &headers)
}

#[derive(Deserialize)]
struct SetupForm {
    token: String,
    username: String,
    password: String,
    password_confirm: String,
}

async fn setup_submit(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Form(f): Form<SetupForm>,
) -> Response {
    if !auth::same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let back = format!(
        "/setup?token={}",
        f.token
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>()
    );
    let username = f.username.trim().to_string();
    if let Err(e) = crate::users::check_username(&username) {
        return redirect_with(&back, false, &e.to_string());
    }
    if f.password != f.password_confirm {
        return redirect_with(&back, false, "Passwords do not match.");
    }
    if let Err(m) = ambideploy_security::check_password_policy(&f.password) {
        return redirect_with(&back, false, m);
    }
    let pw = f.password.clone();
    let Ok(Ok(hash)) =
        tokio::task::spawn_blocking(move || ambideploy_security::hash_password(&pw)).await
    else {
        return redirect_with(&back, false, "Could not hash password.");
    };
    match st
        .db
        .create_initial_owner(
            &ambideploy_security::sha256_hex(f.token.as_bytes()),
            &username,
            &hash,
        )
        .await
    {
        Ok(user) => {
            let _ = st
                .db
                .audit(
                    Some(&user.id),
                    "auth.setup",
                    None,
                    ip.map(|i| i.to_string()).as_deref(),
                    None,
                )
                .await;
            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            match auth::create_session(&st, &user, ip, ua).await {
                Ok((cookie, _)) => {
                    let mut r = redirect_with("/", true, "Administrator account created.");
                    r.headers_mut().append(header::SET_COOKIE, cookie);
                    r
                }
                Err(_) => Redirect::to("/login").into_response(),
            }
        }
        Err(e) => redirect_with(&back, false, &e.to_string()),
    }
}

// ----------------------------------------------------------------- pages

async fn overview(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let mine = access::apps(&st, &u, None).await.unwrap_or_default();
    let names = app_names(&st).await;
    let recent = access::deployments(&st, &u, None, 10)
        .await
        .unwrap_or_default()
        .iter()
        .map(|d| dep_row(d, &names))
        .collect();
    let worker = st.worker.system().await.ok();
    // Server-wide proxy and container figures are for administrators.
    let proxy_metrics = if u.is_admin() {
        crate::internal::proxy_get(&st, "/metrics").await
    } else {
        None
    };
    let proxy = proxy_metrics.map(|m| {
        let kv: HashMap<String, String> = crate::internal::parse_metrics(&m).into_iter().collect();
        let n = |k: &str| kv.get(k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        ProxySummary {
            version: n("ambideploy_proxy_route_version") as u64,
            requests_total: n("ambideploy_proxy_requests_total") as u64,
            active_requests: n("ambideploy_proxy_active_requests") as i64,
            errors_5xx: n("ambideploy_proxy_responses_total{class=\"5xx\"}") as u64,
            unhealthy_upstreams: n("ambideploy_proxy_unhealthy_upstreams") as u64,
        }
    });
    let routes = if u.is_admin() {
        st.db
            .latest_route_snapshot()
            .await
            .ok()
            .flatten()
            .map(|s| s.routes.len())
            .unwrap_or(0)
    } else {
        access::domains(&st, &u, None)
            .await
            .map(|d| d.len())
            .unwrap_or(0)
    };
    let vm = OverviewVm {
        system: tokio::task::spawn_blocking(crate::monitor::snapshot)
            .await
            .unwrap_or_default(),
        apps: mine.len(),
        managed_containers: worker
            .as_ref()
            .filter(|_| u.is_admin())
            .map(|w| w.managed_containers),
        docker_version: worker.map(|w| w.docker_version),
        routes,
        proxy,
        recent,
    };
    page(
        pages::overview(&ctx(&u, "overview", &headers), vm),
        &headers,
    )
}

async fn projects(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let apps = access::apps(&st, &u, None).await.unwrap_or_default();
    let rows = access::projects(&st, &u)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| ProjectRow {
            apps: apps.iter().filter(|a| a.project_id == p.id).count(),
            id: p.id,
            name: p.name,
            description: p.description,
            created_at: p.created_at,
        })
        .collect();
    page(
        pages::projects(&ctx(&u, "projects", &headers), rows, u.is_admin()),
        &headers,
    )
}

#[derive(Deserialize)]
struct ProjectForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    #[serde(default)]
    description: String,
}

async fn project_create(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<ProjectForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let p = service::create_project(
            &st,
            &u,
            ProjectInput {
                name: f.name,
                description: f.description,
            },
        )
        .await?;
        Ok(format!("Project {} created.", p.name))
    }
    .await;
    done("/projects", res)
}

async fn project_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::delete_project(&st, &u, &id).await?;
        Ok("Project deleted.".to_string())
    }
    .await;
    done("/projects", res)
}

#[derive(Deserialize)]
struct AppsQuery {
    project: Option<String>,
}

async fn apps(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Query(q): Query<AppsQuery>,
    headers: HeaderMap,
) -> Response {
    let projects = access::projects(&st, &u).await.unwrap_or_default();
    let pnames: HashMap<String, String> = projects
        .iter()
        .map(|p| (p.id.clone(), p.name.clone()))
        .collect();
    let domains = access::domains(&st, &u, None).await.unwrap_or_default();
    let mut rows = Vec::new();
    for a in access::apps(&st, &u, q.project.as_deref())
        .await
        .unwrap_or_default()
    {
        let status = match &a.current_deployment_id {
            Some(d) => st
                .db
                .get_deployment(d)
                .await
                .ok()
                .flatten()
                .map(|d| d.status),
            None => st
                .db
                .list_deployments(Some(&a.id), 1)
                .await
                .ok()
                .and_then(|v| v.into_iter().next())
                .map(|d| d.status),
        };
        rows.push(AppRow {
            domains: domains
                .iter()
                .filter(|d| d.app_id == a.id)
                .map(|d| d.domain.clone())
                .collect(),
            project_name: pnames.get(&a.project_id).cloned().unwrap_or_default(),
            image: match a.source_type.as_str() {
                "image" => a.image.clone().unwrap_or_default(),
                "git" => format!("git: {}", a.git_url.clone().unwrap_or_default()),
                "compose" => format!("compose: {}", a.compose_service.clone().unwrap_or_default()),
                _ => "Dockerfile".into(),
            },
            replicas: a.replicas,
            port: a.internal_port,
            status,
            id: a.id,
            name: a.name,
        });
    }
    // The create forms offer only writable projects.
    let prow = projects
        .into_iter()
        .filter(|p| u.can_write_on(&p.id))
        .map(|p| ProjectRow {
            id: p.id,
            name: p.name,
            description: p.description,
            apps: 0,
            created_at: p.created_at,
        })
        .collect();
    let (creds, regs) = source_choices(&st, &u, None).await;
    // Empty for members: only administrators place applications.
    let servers = crate::agents::list(&st, &u)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.cert_fingerprint.is_some())
        .map(|s| (s.id, s.name))
        .collect();
    page(
        pages::apps(
            &ctx(&u, "apps", &headers),
            rows,
            prow,
            creds,
            regs,
            servers,
            u.can_write_somewhere(),
        ),
        &headers,
    )
}

#[derive(Deserialize)]
struct AppForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    project_id: Option<String>,
    server_id: Option<String>,
    name: Option<String>,
    source_type: Option<String>,
    image: Option<String>,
    registry_id: Option<String>,
    git_url: Option<String>,
    git_branch: Option<String>,
    git_credential_id: Option<String>,
    build_context: Option<String>,
    dockerfile_path: Option<String>,
    dockerfile: Option<String>,
    build_args: Option<String>,
    compose: Option<String>,
    compose_file: Option<String>,
    compose_service: Option<String>,
    auto_deploy: Option<String>,
    internal_port: i64,
    replicas: Option<i64>,
    cpu_limit_millis: Option<String>,
    memory_limit_mb: Option<String>,
    health_check_path: Option<String>,
    restart_policy: Option<String>,
}

pub(crate) fn opt_num(s: &Option<String>) -> Result<Option<i64>, ApiError> {
    match s.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => v
            .parse()
            .map(Some)
            .map_err(|_| ApiError::BadRequest(format!("'{v}' is not a number"))),
    }
}

impl AppForm {
    fn input(&self) -> Result<AppInput, ApiError> {
        let source_type = self.source_type.clone().unwrap_or_else(|| "image".into());
        Ok(AppInput {
            project_id: self.project_id.clone(),
            server_id: self.server_id.clone(),
            name: self.name.clone(),
            image: self.image.clone(),
            registry_id: self.registry_id.clone(),
            git_url: self.git_url.clone(),
            git_branch: self.git_branch.clone(),
            git_credential_id: self.git_credential_id.clone(),
            build_context: self.build_context.clone(),
            dockerfile_path: self.dockerfile_path.clone(),
            dockerfile: self.dockerfile.clone(),
            build_args: self.build_args.clone().map(service::BuildArgsInput::Lines),
            compose: self.compose.clone(),
            compose_file: self.compose_file.clone(),
            compose_service: self.compose_service.clone(),
            // Checkbox: present only when checked. New apps default to on.
            auto_deploy: self.auto_deploy.is_some() || self.project_id.is_some(),
            source_type,
            internal_port: self.internal_port,
            replicas: self.replicas.unwrap_or(1),
            cpu_limit_millis: opt_num(&self.cpu_limit_millis)?,
            memory_limit_mb: opt_num(&self.memory_limit_mb)?,
            health_check_path: self.health_check_path.clone(),
            restart_policy: self
                .restart_policy
                .clone()
                .unwrap_or_else(|| "unless-stopped".into()),
        })
    }
}

async fn app_create(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<AppForm>,
) -> Response {
    match async {
        u.check_csrf(&f.csrf)?;
        service::create_app(&st, &u, f.input()?).await
    }
    .await
    {
        Ok(a) => redirect_with(
            &format!("/apps/{}", a.id),
            true,
            "Application created. Add a domain, then deploy.",
        ),
        Err(e) => redirect_with("/apps", false, &e.to_string()),
    }
}

async fn app_detail(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let c = ctx(&u, "apps", &headers);
    let Ok(a) = access::app(&st, &u, &id).await else {
        return (StatusCode::NOT_FOUND, page(pages::not_found(&c), &headers)).into_response();
    };
    let names = HashMap::from([(a.id.clone(), a.name.clone())]);
    let project_name = st
        .db
        .get_project(&a.project_id)
        .await
        .ok()
        .flatten()
        .map(|p| p.name)
        .unwrap_or_default();
    let env = service::list_env(&st, &a.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(key, is_secret, value)| EnvRow {
            key,
            is_secret,
            value,
        })
        .collect();
    let domains = st
        .db
        .list_domains(Some(&a.id))
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|d| DomainRow {
            id: d.id,
            domain: d.domain,
            path_prefix: d.path_prefix,
            app_id: a.id.clone(),
            app_name: a.name.clone(),
            ssl_enabled: d.ssl_enabled,
            redirect_https: d.redirect_https,
            websocket_enabled: d.websocket_enabled,
        })
        .collect();
    let deployments = st
        .db
        .list_deployments(Some(&a.id), 25)
        .await
        .unwrap_or_default()
        .iter()
        .map(|d| dep_row(d, &names))
        .collect();
    let containers = st
        .worker
        .list(Some(&a.id))
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|k| ContainerRow {
            id: k.id,
            name: k.name,
            image: k.image,
            state: k.state,
            app_id: k.app_id,
            deployment_id: k.deployment_id,
        })
        .collect();
    let (credentials, registries) = source_choices(&st, &u, Some(&a)).await;
    let volumes = st
        .db
        .list_volumes(&a.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|v| (v.name, v.mount_path))
        .collect();
    let webhook = if u.can_write_on(&a.project_id) {
        service::webhook_secret(&st, &a).map(|secret| {
            let base = service::public_base(&st, &headers);
            pages::WebhookVm {
                secret,
                github_url: format!("{base}/api/v1/webhooks/github/{}", a.id),
                gitlab_url: format!("{base}/api/v1/webhooks/gitlab/{}", a.id),
                deploy_url: format!("{base}/api/v1/webhooks/deploy/{}", a.id),
            }
        })
    } else {
        None
    };
    let source = pages::SourceVm {
        source_type: a.source_type.clone(),
        git_url: a.git_url.clone().unwrap_or_default(),
        git_branch: a.git_branch.clone().unwrap_or_default(),
        git_credential_id: a.git_credential_id.clone().unwrap_or_default(),
        build_context: a.build_context.clone(),
        dockerfile_path: a.dockerfile_path.clone(),
        dockerfile_inline: a.dockerfile_inline.clone().unwrap_or_default(),
        build_args: a
            .build_arg_list()
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n"),
        compose_inline: a.compose_inline.clone().unwrap_or_default(),
        compose_file: a.compose_file.clone(),
        compose_service: a.compose_service.clone().unwrap_or_default(),
        registry_id: a.registry_id.clone().unwrap_or_default(),
        auto_deploy: a.auto_deploy,
    };
    let vm = AppDetailVm {
        id: a.id.clone(),
        name: a.name.clone(),
        project_name,
        image: a.image.clone().unwrap_or_default(),
        source,
        credentials,
        registries,
        volumes,
        webhook,
        internal_port: a.internal_port,
        replicas: a.replicas,
        cpu_limit_millis: a.cpu_limit_millis,
        memory_limit_mb: a.memory_limit_mb,
        health_check_path: a.health_check_path.clone(),
        restart_policy: a.restart_policy.clone(),
        current_deployment: a.current_deployment_id.clone(),
        env,
        domains,
        deployments,
        containers,
        can_write: u.can_write_on(&a.project_id),
    };
    page(pages::app_detail(&c, vm), &headers)
}

/// Credential choices. Members only see the ones already on the application,
/// so saving its form keeps them.
async fn source_choices(
    st: &AppState,
    u: &AuthUser,
    app: Option<&ambideploy_database::Application>,
) -> (Vec<pages::Choice>, Vec<pages::Choice>) {
    let admin = u.is_admin();
    let git = app.and_then(|a| a.git_credential_id.clone());
    let registry = app.and_then(|a| a.registry_id.clone());
    let creds = st
        .db
        .list_git_credentials()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|c| admin || git.as_ref() == Some(&c.id))
        .map(|c| (c.id, c.name))
        .collect();
    let regs = st
        .db
        .list_registries()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| admin || registry.as_ref() == Some(&r.id))
        .map(|r| (r.id, format!("{} ({})", r.name, r.server)))
        .collect();
    (creds, regs)
}

#[derive(Deserialize)]
struct VolumeForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    mount_path: String,
}

async fn volume_add(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<VolumeForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let v = service::add_volume(
            &st,
            &u,
            &id,
            service::VolumeInput {
                name: f.name,
                mount_path: f.mount_path,
            },
        )
        .await?;
        Ok(format!(
            "Volume {} will be mounted at {} on the next deployment.",
            v.name, v.mount_path
        ))
    }
    .await;
    done(&format!("/apps/{id}"), res)
}

async fn volume_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path((id, name)): Path<(String, String)>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::delete_volume(&st, &u, &id, &name).await?;
        Ok("Volume detached. Its data is kept in Docker.".to_string())
    }
    .await;
    done(&format!("/apps/{id}"), res)
}

async fn webhook_rotate(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::rotate_webhook_secret(&st, &u, &id).await?;
        Ok("New webhook secret generated. Update it in GitHub, GitLab or CI.".to_string())
    }
    .await;
    done(&format!("/apps/{id}"), res)
}

async fn registries_page(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    headers: HeaderMap,
) -> Response {
    if !u.is_admin() {
        return forbidden(&u, "registries", &headers);
    }
    let regs = st
        .db
        .list_registries()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| pages::RegistryRow {
            id: r.id,
            name: r.name,
            server: r.server,
            username: r.username,
        })
        .collect();
    let creds = st
        .db
        .list_git_credentials()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|c| pages::GitCredentialRow {
            id: c.id,
            name: c.name,
            kind: c.kind,
            username: c.username,
        })
        .collect();
    page(
        pages::registries(&ctx(&u, "registries", &headers), regs, creds, u.is_admin()),
        &headers,
    )
}

#[derive(Deserialize)]
struct RegistryForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    server: String,
    username: String,
    password: String,
}

async fn registry_create(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<RegistryForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let r = service::create_registry(
            &st,
            &u,
            service::RegistryInput {
                name: f.name,
                server: f.server,
                username: f.username,
                password: f.password,
            },
        )
        .await?;
        Ok(format!("Registry login {} saved.", r.name))
    }
    .await;
    done("/registries", res)
}

async fn registry_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::delete_registry(&st, &u, &id).await?;
        Ok("Registry login removed.".to_string())
    }
    .await;
    done("/registries", res)
}

#[derive(Deserialize)]
struct GitCredentialForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    kind: String,
    #[serde(default)]
    username: String,
    secret: String,
    #[serde(default)]
    known_hosts: String,
}

async fn git_credential_create(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<GitCredentialForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let c = service::create_git_credential(
            &st,
            &u,
            service::GitCredentialInput {
                name: f.name,
                kind: f.kind,
                username: f.username,
                secret: f.secret,
                known_hosts: f.known_hosts,
            },
        )
        .await?;
        Ok(format!("Git credential {} saved.", c.name))
    }
    .await;
    done("/registries", res)
}

async fn git_credential_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::delete_git_credential(&st, &u, &id).await?;
        Ok("Git credential removed.".to_string())
    }
    .await;
    done("/registries", res)
}

async fn app_settings(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<AppForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::update_app(&st, &u, &id, f.input()?).await?;
        Ok("Configuration saved. Deploy to apply it.".to_string())
    }
    .await;
    done(&format!("/apps/{id}"), res)
}

async fn app_deploy(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    match async {
        u.check_csrf(&f.csrf)?;
        service::deploy(&st, &u, &id, "manual").await
    }
    .await
    {
        Ok(d) => redirect_with(
            &format!("/deployments/{}", d.id),
            true,
            "Deployment queued.",
        ),
        Err(e) => redirect_with(&format!("/apps/{id}"), false, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct DeleteAppForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    confirm: String,
}

async fn app_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<DeleteAppForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let a = st
            .db
            .get_application(&id)
            .await?
            .ok_or(ApiError::NotFound)?;
        if f.confirm.trim() != a.name {
            return Err(ApiError::BadRequest(
                "confirmation did not match the application name".into(),
            ));
        }
        service::delete_app(&st, &u, &id).await?;
        Ok(format!("Application {} deleted.", a.name))
    }
    .await;
    match res {
        Ok(m) => redirect_with("/apps", true, &m),
        Err(e) => redirect_with(&format!("/apps/{id}"), false, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct EnvForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    key: String,
    #[serde(default)]
    value: String,
    secret: Option<String>,
}

async fn env_set(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<EnvForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let key = f.key.trim().to_string();
        service::set_env(
            &st,
            &u,
            &id,
            EnvInput {
                key: key.clone(),
                value: f.value,
                secret: f.secret.as_deref() != Some("0"),
            },
        )
        .await?;
        Ok(format!("{key} saved. Deploy to apply it."))
    }
    .await;
    done(&format!("/apps/{id}"), res)
}

async fn env_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path((id, key)): Path<(String, String)>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::delete_env(&st, &u, &id, &key).await?;
        Ok(format!("{key} removed."))
    }
    .await;
    done(&format!("/apps/{id}"), res)
}

#[derive(Deserialize)]
struct DomainForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    domain: String,
    path_prefix: Option<String>,
    ssl_enabled: Option<String>,
    redirect_https: Option<String>,
}

async fn domain_add(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<DomainForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let d = service::add_domain(
            &st,
            &u,
            &id,
            DomainInput {
                domain: f.domain,
                path_prefix: f.path_prefix.unwrap_or_else(|| "/".into()),
                ssl_enabled: f.ssl_enabled.as_deref() == Some("1"),
                redirect_https: f.redirect_https.as_deref() == Some("1"),
                websocket_enabled: true,
            },
        )
        .await?;
        Ok(format!("{} added and routed.", d.domain))
    }
    .await;
    done(&format!("/apps/{id}"), res)
}

async fn domain_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let app = st.db.get_domain(&id).await.ok().flatten().map(|d| d.app_id);
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::delete_domain(&st, &u, &id).await?;
        Ok("Domain removed.".to_string())
    }
    .await;
    done(
        &app.map(|a| format!("/apps/{a}"))
            .unwrap_or_else(|| "/domains".into()),
        res,
    )
}

async fn deployments(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    headers: HeaderMap,
) -> Response {
    let names = app_names(&st).await;
    let rows = access::deployments(&st, &u, None, 100)
        .await
        .unwrap_or_default()
        .iter()
        .map(|d| dep_row(d, &names))
        .collect();
    page(
        pages::deployments(&ctx(&u, "deployments", &headers), rows),
        &headers,
    )
}

async fn deployment_detail(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let c = ctx(&u, "deployments", &headers);
    let Ok((d, owner)) = access::deployment(&st, &u, &id).await else {
        return (StatusCode::NOT_FOUND, page(pages::not_found(&c), &headers)).into_response();
    };
    let names = app_names(&st).await;
    let logs = st
        .db
        .deployment_logs_after(&id, 0, 5000)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|l| {
            format!(
                "{}  {}",
                ambideploy_dashboard::fmt_time(l.at).trim_end_matches(" UTC"),
                l.line
            )
        })
        .collect();
    let terminal =
        ambideploy_core::model::DeploymentStatus::parse(&d.status).is_some_and(|s| s.is_terminal());
    let vm = DeploymentDetailVm {
        row: dep_row(&d, &names),
        digest: d.image_digest.clone(),
        error: d.error.clone(),
        started_at: d.started_at,
        finished_at: d.finished_at,
        logs,
        terminal,
        can_write: u.can_write_on(&owner.project_id),
        is_current: owner.current_deployment_id.as_deref() == Some(d.id.as_str()),
    };
    page(pages::deployment_detail(&c, vm), &headers)
}

async fn deployment_cancel(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        service::cancel(&st, &u, &id).await?;
        Ok("Cancellation requested.".to_string())
    }
    .await;
    done(&format!("/deployments/{id}"), res)
}

async fn deployment_rollback(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    match async {
        u.check_csrf(&f.csrf)?;
        service::rollback(&st, &u, &id).await
    }
    .await
    {
        Ok(d) => redirect_with(
            &format!("/deployments/{}", d.id),
            true,
            "Rollback deployment queued.",
        ),
        Err(e) => redirect_with(&format!("/deployments/{id}"), false, &e.to_string()),
    }
}

async fn containers(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let mine = access::visible_apps_filter(&st, &u)
        .await
        .unwrap_or_default();
    // A failed lookup must not widen what a member sees.
    let mine = if u.is_admin() {
        None
    } else {
        Some(mine.unwrap_or_default())
    };
    let rows = st.worker.list(None).await.ok().map(|v| {
        v.into_iter()
            .filter(|k| {
                mine.as_ref()
                    .is_none_or(|m| k.app_id.as_ref().is_some_and(|a| m.contains(a)))
            })
            .map(|k| ContainerRow {
                id: k.id,
                name: k.name,
                image: k.image,
                state: k.state,
                app_id: k.app_id,
                deployment_id: k.deployment_id,
            })
            .collect()
    });
    page(
        pages::containers(&ctx(&u, "containers", &headers), rows),
        &headers,
    )
}

async fn proxy(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    if !u.is_admin() {
        return forbidden(&u, "proxy", &headers);
    }
    let status = crate::internal::proxy_get(&st, "/status")
        .await
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    let metrics = crate::internal::proxy_get(&st, "/metrics")
        .await
        .map(|m| crate::internal::parse_metrics(&m))
        .unwrap_or_default();
    let vm = match status {
        Some(s) => ProxyVm {
            reachable: true,
            version: s["version"].as_u64().unwrap_or(0),
            routes: s["routes"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|r| RouteRow {
                    domain: r["domain"].as_str().unwrap_or_default().to_string(),
                    path_prefix: r["path_prefix"].as_str().unwrap_or("/").to_string(),
                    maintenance: r["maintenance"].as_bool().unwrap_or(false),
                    upstreams: r["upstreams"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|u| {
                            (
                                u["address"].as_str().unwrap_or_default().to_string(),
                                u["healthy"].as_bool().unwrap_or(false),
                            )
                        })
                        .collect(),
                })
                .collect(),
            metrics,
        },
        None => ProxyVm::default(),
    };
    page(pages::proxy(&ctx(&u, "proxy", &headers), vm), &headers)
}

async fn domains(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let names = app_names(&st).await;
    let rows = access::domains(&st, &u, None)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|d| DomainRow {
            app_name: names.get(&d.app_id).cloned().unwrap_or_default(),
            id: d.id,
            domain: d.domain,
            path_prefix: d.path_prefix,
            app_id: d.app_id,
            ssl_enabled: d.ssl_enabled,
            redirect_https: d.redirect_https,
            websocket_enabled: d.websocket_enabled,
        })
        .collect();
    page(
        pages::domains(&ctx(&u, "domains", &headers), rows),
        &headers,
    )
}

async fn audit(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let c = ctx(&u, "audit", &headers);
    if !u.is_admin() {
        return (StatusCode::FORBIDDEN, page(pages::not_found(&c), &headers)).into_response();
    }
    let users: HashMap<String, String> = st
        .db
        .list_users()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|u| (u.id, u.username))
        .collect();
    let rows = st
        .db
        .list_audit(200)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|a| AuditRow {
            at: a.at,
            user: a
                .user_id
                .and_then(|i| users.get(&i).cloned())
                .unwrap_or_else(|| "—".into()),
            action: a.action,
            target: a.target.unwrap_or_default(),
            ip: a.ip.unwrap_or_default(),
        })
        .collect();
    page(pages::audit(&c, rows), &headers)
}

#[derive(Deserialize)]
struct DomainTlsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    ssl_enabled: Option<String>,
    redirect_https: Option<String>,
}

async fn domain_tls(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<DomainTlsForm>,
) -> Response {
    let app = st.db.get_domain(&id).await.ok().flatten().map(|d| d.app_id);
    let res = async {
        u.check_csrf(&f.csrf)?;
        let d = service::update_domain(
            &st,
            &u,
            &id,
            service::DomainUpdate {
                ssl_enabled: f.ssl_enabled.map(|v| v == "1"),
                redirect_https: f.redirect_https.map(|v| v == "1"),
                ..Default::default()
            },
        )
        .await?;
        Ok(format!(
            "{}: HTTPS {}, redirect {}.",
            d.domain,
            if d.ssl_enabled { "on" } else { "off" },
            if d.redirect_https { "on" } else { "off" }
        ))
    }
    .await;
    done(
        &app.map(|a| format!("/apps/{a}"))
            .unwrap_or_else(|| "/domains".into()),
        res,
    )
}

async fn certificates(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    headers: HeaderMap,
) -> Response {
    if !u.is_admin() {
        return forbidden(&u, "certificates", &headers);
    }
    let certs = crate::tls::list_certificates(&st).await.unwrap_or_default();
    let names = crate::tls::status(&st).await.unwrap_or_default();
    let settings = crate::tls::get_settings(&st).await.ok();
    let custom: std::collections::HashSet<String> = certs
        .iter()
        .filter(|c| c.source == "custom")
        .map(|c| c.id.clone())
        .collect();
    let vm = pages::CertificatesVm {
        names: names
            .into_iter()
            .map(|n| {
                let status = match (&n.order, &n.certificate_id) {
                    (_, Some(id)) if custom.contains(id) => "custom".to_string(),
                    (Some(o), _) => o.status.clone(),
                    (None, Some(_)) => "valid".to_string(),
                    (None, None) => "pending".to_string(),
                };
                pages::TlsNameRow {
                    certificate: n.certificate_id,
                    not_after: n.not_after,
                    challenge: n
                        .order
                        .as_ref()
                        .map(|o| o.challenge.clone())
                        .unwrap_or_default(),
                    last_error: n
                        .order
                        .as_ref()
                        .filter(|o| o.status == "failed")
                        .and_then(|o| o.last_error.clone())
                        .unwrap_or_default(),
                    next_attempt_at: n.order.as_ref().map(|o| o.next_attempt_at).unwrap_or(0),
                    name: n.name,
                    status,
                }
            })
            .collect(),
        certs: certs
            .into_iter()
            .map(|c| pages::CertRow {
                names: c.names.join(", "),
                id: c.id,
                source: c.source,
                issuer: c.issuer,
                not_after: c.not_after,
                days_left: c.days_left,
                state: c.state.to_string(),
            })
            .collect(),
        acme_enabled: settings.as_ref().is_some_and(|s| s.enabled),
        directory: settings
            .as_ref()
            .map(|s| s.directory.clone())
            .unwrap_or_default(),
        email: settings
            .as_ref()
            .and_then(|s| s.email.clone())
            .unwrap_or_default(),
        challenge: settings
            .as_ref()
            .map(|s| s.challenge.clone())
            .unwrap_or_default(),
        cloudflare: settings.as_ref().is_some_and(|s| s.cloudflare_configured),
        can_admin: u.is_admin(),
    };
    page(
        pages::certificates(&ctx(&u, "certificates", &headers), vm),
        &headers,
    )
}

#[derive(Deserialize)]
struct CertUploadForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    certificate_pem: String,
    private_key_pem: String,
}

async fn certificate_upload(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<CertUploadForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let v = crate::tls::upload(
            &st,
            &u,
            crate::tls::UploadInput {
                certificate_pem: f.certificate_pem,
                private_key_pem: f.private_key_pem,
            },
        )
        .await?;
        Ok(format!("Certificate for {} uploaded.", v.names.join(", ")))
    }
    .await;
    done("/certificates", res)
}

async fn certificate_delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        crate::tls::delete(&st, &u, &id).await?;
        Ok("Certificate deleted.".to_string())
    }
    .await;
    done("/certificates", res)
}

#[derive(Deserialize)]
struct RenewForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    domain: Option<String>,
}

async fn certificate_renew(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<RenewForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let names = crate::tls::renew(&st, &u, f.domain.filter(|d| !d.is_empty())).await?;
        Ok(format!(
            "Renewal requested for {} name(s). Refresh to see progress.",
            names.len()
        ))
    }
    .await;
    done("/certificates", res)
}

#[derive(Deserialize)]
struct AcmeSettingsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    email: Option<String>,
    challenge: Option<String>,
    cloudflare_api_token: Option<String>,
    remove_cloudflare: Option<String>,
}

async fn acme_settings(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<AcmeSettingsForm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let token = if f.remove_cloudflare.as_deref() == Some("1") {
            Some(String::new())
        } else {
            f.cloudflare_api_token.filter(|t| !t.trim().is_empty())
        };
        crate::tls::put_settings(
            &st,
            &u,
            crate::tls::AcmeSettingsInput {
                email: f.email,
                challenge: f.challenge,
                cloudflare_api_token: token,
            },
        )
        .await?;
        Ok("Settings saved.".to_string())
    }
    .await;
    done("/certificates", res)
}

async fn css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        ambideploy_dashboard::CSS,
    )
        .into_response()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/assets/app.css", get(css))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout))
        .route("/setup", get(setup_page).post(setup_submit))
        .route("/", get(overview))
        .route("/projects", get(projects).post(project_create))
        .route("/projects/{id}/delete", post(project_delete))
        .route("/apps", get(apps).post(app_create))
        .route("/apps/{id}", get(app_detail))
        .route("/apps/{id}/settings", post(app_settings))
        .route("/apps/{id}/deploy", post(app_deploy))
        .route("/apps/{id}/delete", post(app_delete))
        .route("/apps/{id}/env", post(env_set))
        .route("/apps/{id}/env/{key}/delete", post(env_delete))
        .route("/apps/{id}/domains", post(domain_add))
        .route("/apps/{id}/volumes", post(volume_add))
        .route("/apps/{id}/volumes/{name}/delete", post(volume_delete))
        .route("/apps/{id}/webhook/rotate", post(webhook_rotate))
        .route("/registries", get(registries_page).post(registry_create))
        .route("/registries/{id}/delete", post(registry_delete))
        .route("/git-credentials", post(git_credential_create))
        .route("/git-credentials/{id}/delete", post(git_credential_delete))
        .route("/domains", get(domains))
        .route("/domains/{id}/delete", post(domain_delete))
        .route("/domains/{id}/tls", post(domain_tls))
        .route("/certificates", get(certificates).post(certificate_upload))
        .route("/certificates/{id}/delete", post(certificate_delete))
        .route("/certificates/renew", post(certificate_renew))
        .route("/certificates/settings", post(acme_settings))
        .route("/deployments", get(deployments))
        .route("/deployments/{id}", get(deployment_detail))
        .route("/deployments/{id}/cancel", post(deployment_cancel))
        .route("/deployments/{id}/rollback", post(deployment_rollback))
        .route("/containers", get(containers))
        .route("/proxy", get(proxy))
        .route("/audit", get(audit))
}

#[cfg(test)]
mod tests {
    #[test]
    fn b64_roundtrip() {
        for s in ["", "a", "ab", "abc", "1Hello, wörld!"] {
            assert_eq!(
                super::decode(&super::encode(s.as_bytes())).unwrap(),
                s.as_bytes()
            );
        }
    }
}
