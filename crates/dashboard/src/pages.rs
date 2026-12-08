//! Dashboard pages. View models are plain data filled from real backend
//! state by the API crate.

use leptos::prelude::*;

use crate::{PageCtx, bare, fmt_bytes, fmt_time, layout, status_class};

// ------------------------------------------------------------------ view models

#[derive(Clone, Debug, Default)]
pub struct SystemVm {
    pub cpu_pct: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub load: (f64, f64, f64),
    pub uptime_secs: u64,
}

#[derive(Clone, Debug)]
pub struct DeploymentRow {
    pub id: String,
    pub app_id: String,
    pub app_name: String,
    pub status: String,
    pub image: String,
    pub trigger: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Default)]
pub struct OverviewVm {
    pub system: SystemVm,
    pub apps: usize,
    pub managed_containers: Option<usize>,
    pub docker_version: Option<String>,
    pub routes: usize,
    pub proxy: Option<ProxySummary>,
    pub recent: Vec<DeploymentRow>,
}

#[derive(Clone, Debug, Default)]
pub struct ProxySummary {
    pub version: u64,
    pub requests_total: u64,
    pub active_requests: i64,
    pub errors_5xx: u64,
    pub unhealthy_upstreams: u64,
}

#[derive(Clone, Debug)]
pub struct ProjectRow {
    pub id: String,
    pub name: String,
    pub description: String,
    pub apps: usize,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct AppRow {
    pub id: String,
    pub name: String,
    pub project_name: String,
    pub image: String,
    pub replicas: i64,
    pub port: i64,
    pub status: Option<String>,
    pub domains: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct EnvRow {
    pub key: String,
    pub is_secret: bool,
    /// Plain value for non-secret vars; `None` for secrets (never rendered).
    pub value: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DomainRow {
    pub id: String,
    pub domain: String,
    pub path_prefix: String,
    pub app_id: String,
    pub app_name: String,
    pub ssl_enabled: bool,
    pub redirect_https: bool,
    pub websocket_enabled: bool,
}

#[derive(Clone, Debug)]
pub struct CertRow {
    pub id: String,
    pub names: String,
    pub source: String,
    pub issuer: String,
    pub not_after: i64,
    pub days_left: i64,
    pub state: String,
}

#[derive(Clone, Debug)]
pub struct TlsNameRow {
    pub name: String,
    pub certificate: Option<String>,
    pub not_after: Option<i64>,
    /// ACME order status (`valid`, `issuing`, `failed`) or `custom`/`none`.
    pub status: String,
    pub challenge: String,
    pub last_error: String,
    pub next_attempt_at: i64,
}

#[derive(Clone, Debug, Default)]
pub struct CertificatesVm {
    pub certs: Vec<CertRow>,
    pub names: Vec<TlsNameRow>,
    pub acme_enabled: bool,
    pub directory: String,
    pub email: String,
    pub challenge: String,
    pub cloudflare: bool,
    pub can_admin: bool,
}

#[derive(Clone, Debug)]
pub struct ContainerRow {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub app_id: Option<String>,
    pub deployment_id: Option<String>,
}

/// Choices for selects: (id, label).
pub type Choice = (String, String);

#[derive(Clone, Debug, Default)]
pub struct SourceVm {
    pub source_type: String,
    pub git_url: String,
    pub git_branch: String,
    pub git_credential_id: String,
    pub build_context: String,
    pub dockerfile_path: String,
    pub dockerfile_inline: String,
    pub build_args: String,
    pub compose_inline: String,
    pub compose_file: String,
    pub compose_service: String,
    pub registry_id: String,
    pub auto_deploy: bool,
}

#[derive(Clone, Debug)]
pub struct WebhookVm {
    pub secret: String,
    pub github_url: String,
    pub gitlab_url: String,
    pub deploy_url: String,
}

#[derive(Clone, Debug)]
pub struct AppDetailVm {
    pub id: String,
    pub name: String,
    pub project_name: String,
    pub image: String,
    pub source: SourceVm,
    pub credentials: Vec<Choice>,
    pub registries: Vec<Choice>,
    pub volumes: Vec<(String, String)>,
    pub webhook: Option<WebhookVm>,
    pub internal_port: i64,
    pub replicas: i64,
    pub cpu_limit_millis: Option<i64>,
    pub memory_limit_mb: Option<i64>,
    pub health_check_path: Option<String>,
    pub restart_policy: String,
    pub current_deployment: Option<String>,
    pub env: Vec<EnvRow>,
    pub domains: Vec<DomainRow>,
    pub deployments: Vec<DeploymentRow>,
    pub containers: Vec<ContainerRow>,
    pub can_write: bool,
}

#[derive(Clone, Debug)]
pub struct DeploymentDetailVm {
    pub row: DeploymentRow,
    pub digest: Option<String>,
    pub error: Option<String>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub logs: Vec<String>,
    pub terminal: bool,
    pub can_write: bool,
    pub is_current: bool,
}

#[derive(Clone, Debug)]
pub struct RouteRow {
    pub domain: String,
    pub path_prefix: String,
    pub maintenance: bool,
    pub upstreams: Vec<(String, bool)>,
}

#[derive(Clone, Debug, Default)]
pub struct ProxyVm {
    pub reachable: bool,
    pub version: u64,
    pub routes: Vec<RouteRow>,
    pub metrics: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct AuditRow {
    pub at: i64,
    pub user: String,
    pub action: String,
    pub target: String,
    pub ip: String,
}

// ------------------------------------------------------------------ helpers

fn csrf(ctx: &PageCtx) -> impl IntoView + use<> {
    let c = ctx.csrf.clone();
    view! { <input type="hidden" name="_csrf" value=c/> }
}

fn pct(used: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        used as f64 * 100.0 / total as f64
    }
}

fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

fn deployments_table(rows: Vec<DeploymentRow>) -> impl IntoView {
    if rows.is_empty() {
        return view! { <p class="empty">"No deployments yet."</p> }.into_any();
    }
    view! {
        <table>
            <thead><tr><th>"Deployment"</th><th>"Application"</th><th>"Status"</th><th>"Image"</th><th>"Trigger"</th><th>"Created"</th></tr></thead>
            <tbody>
                {rows.into_iter().map(|d| {
                    let href = format!("/deployments/{}", d.id);
                    let app_href = format!("/apps/{}", d.app_id);
                    view! {
                        <tr>
                            <td class="mono"><a href=href>{short(&d.id)}</a></td>
                            <td><a href=app_href>{d.app_name}</a></td>
                            <td><span class=status_class(&d.status)>{d.status.clone()}</span></td>
                            <td class="mono">{d.image}</td>
                            <td>{d.trigger}</td>
                            <td class="muted">{fmt_time(d.created_at)}</td>
                        </tr>
                    }
                }).collect_view()}
            </tbody>
        </table>
    }
    .into_any()
}

// ------------------------------------------------------------------ auth pages

pub fn login(error: Option<&str>) -> String {
    let err = error.map(|e| {
        let e = e.to_string();
        view! { <div class="flash err">{e}</div> }
    });
    bare(
        "Sign in",
        view! {
            {err}
            <form method="post" action="/login">
                <div class="field"><label for="u">"Username"</label><input id="u" name="username" autocomplete="username" required/></div>
                <div class="field"><label for="p">"Password"</label><input id="p" name="password" type="password" autocomplete="current-password" required/></div>
                <div class="field"><label for="c">"Two-factor code (if enabled)"</label><input id="c" name="code" autocomplete="one-time-code"/></div>
                <button class="btn" type="submit">"Sign in"</button>
            </form>
        },
    )
}

pub fn setup(token: &str, error: Option<&str>) -> String {
    let err = error.map(|e| {
        let e = e.to_string();
        view! { <div class="flash err">{e}</div> }
    });
    let token = token.to_string();
    bare(
        "Create administrator",
        view! {
            <p class="muted">"Create the first administrator account. This page works only with the one-time setup token printed by the installer."</p>
            {err}
            <form method="post" action="/setup">
                <input type="hidden" name="token" value=token/>
                <div class="field"><label for="u">"Username"</label><input id="u" name="username" autocomplete="username" required pattern="[A-Za-z0-9_.-]{3,32}"/></div>
                <div class="field"><label for="p">"Password (min. 12 characters)"</label><input id="p" name="password" type="password" minlength="12" autocomplete="new-password" required/></div>
                <div class="field"><label for="p2">"Confirm password"</label><input id="p2" name="password_confirm" type="password" minlength="12" autocomplete="new-password" required/></div>
                <button class="btn" type="submit">"Create account"</button>
            </form>
        },
    )
}

pub fn setup_unavailable() -> String {
    bare(
        "Setup",
        view! {
            <p class="muted">"Setup is not available. Either an administrator already exists or the setup token is missing or expired."</p>
            <p class="muted">"Generate a new token on the server with "<code>"sudo ambideploy setup-token"</code>"."</p>
            <p><a href="/login">"Go to sign in"</a></p>
        },
    )
}

// ------------------------------------------------------------------ overview

pub fn overview(ctx: &PageCtx, vm: OverviewVm) -> String {
    let s = vm.system.clone();
    let mem_pct = pct(s.mem_used, s.mem_total);
    let disk_pct = pct(s.disk_used, s.disk_total);
    let cpu_style = format!("width:{:.0}%", s.cpu_pct.clamp(0.0, 100.0));
    let mem_style = format!("width:{mem_pct:.0}%");
    let disk_style = format!("width:{disk_pct:.0}%");
    let uptime = format!(
        "{}d {}h",
        s.uptime_secs / 86400,
        (s.uptime_secs % 86400) / 3600
    );
    let load = format!("{:.2} / {:.2} / {:.2}", s.load.0, s.load.1, s.load.2);
    let containers = vm
        .managed_containers
        .map(|c| c.to_string())
        .unwrap_or_else(|| "worker offline".into());
    let docker = vm
        .docker_version
        .clone()
        .unwrap_or_else(|| "unavailable".into());
    let proxy = match vm.proxy.clone() {
        Some(p) => view! {
            <div class="grid cols-4">
                <div class="card stat"><div class="label">"Proxy requests"</div><div class="value">{p.requests_total}</div><div class="sub">"since proxy start"</div></div>
                <div class="card stat"><div class="label">"Active requests"</div><div class="value">{p.active_requests}</div></div>
                <div class="card stat"><div class="label">"5xx responses"</div><div class="value">{p.errors_5xx}</div></div>
                <div class="card stat"><div class="label">"Unhealthy upstreams"</div><div class="value">{p.unhealthy_upstreams}</div><div class="sub">"route table v"{p.version}</div></div>
            </div>
        }
        .into_any(),
        None => view! { <div class="card"><span class="pill err">"proxy unreachable"</span><span class="muted">" The Pingora proxy admin socket did not respond."</span></div> }.into_any(),
    };
    let body = view! {
        <div class="grid cols-4">
            <div class="card stat"><div class="label">"CPU"</div><div class="value">{format!("{:.1}%", s.cpu_pct)}</div><div class="sub">"load "{load}</div><div class="meter"><span style=cpu_style></span></div></div>
            <div class="card stat"><div class="label">"Memory"</div><div class="value">{format!("{mem_pct:.0}%")}</div><div class="sub">{fmt_bytes(s.mem_used)}" of "{fmt_bytes(s.mem_total)}</div><div class="meter"><span style=mem_style></span></div></div>
            <div class="card stat"><div class="label">"Disk"</div><div class="value">{format!("{disk_pct:.0}%")}</div><div class="sub">{fmt_bytes(s.disk_used)}" of "{fmt_bytes(s.disk_total)}</div><div class="meter"><span style=disk_style></span></div></div>
            <div class="card stat"><div class="label">"Uptime"</div><div class="value">{uptime}</div></div>
            <div class="card stat"><div class="label">"Applications"</div><div class="value">{vm.apps}</div></div>
            <div class="card stat"><div class="label">"Managed containers"</div><div class="value">{containers}</div><div class="sub">"Docker "{docker}</div></div>
            <div class="card stat"><div class="label">"Routes"</div><div class="value">{vm.routes}</div></div>
        </div>
        {proxy}
        <div class="card"><h2>"Recent deployments"</h2>{deployments_table(vm.recent)}</div>
    };
    layout(ctx, "Overview", body)
}

// ------------------------------------------------------------------ projects

pub fn projects(ctx: &PageCtx, rows: Vec<ProjectRow>, can_write: bool) -> String {
    let form = can_write.then(|| {
        view! {
            <div class="card"><h2>"New project"</h2>
                <form method="post" action="/projects" class="form-row">
                    {csrf(ctx)}
                    <div class="field"><label>"Name"</label><input name="name" required pattern="[a-z0-9-]{1,48}" placeholder="my-project"/></div>
                    <div class="field"><label>"Description"</label><input name="description" maxlength="200"/></div>
                    <button class="btn" type="submit">"Create project"</button>
                </form>
            </div>
        }
    });
    let csrf_v = ctx.csrf.clone();
    let list = if rows.is_empty() {
        view! { <p class="empty">"No projects yet."</p> }.into_any()
    } else {
        view! {
            <table>
                <thead><tr><th>"Name"</th><th>"Description"</th><th>"Applications"</th><th>"Created"</th><th></th></tr></thead>
                <tbody>{rows.into_iter().map(|p| {
                    let del = format!("/projects/{}/delete", p.id);
                    let members = format!("/projects/{}/members", p.id);
                    let filter = format!("/apps?project={}", p.id);
                    let c = csrf_v.clone();
                    view! {
                        <tr>
                            <td><a href=filter>{p.name}</a></td>
                            <td class="muted">{p.description}</td>
                            <td>{p.apps}</td>
                            <td class="muted">{fmt_time(p.created_at)}</td>
                            <td>{can_write.then(|| view! { <a href=members>"Members"</a> })}
                            {(can_write && p.apps == 0).then(|| view! {
                                <form class="inline" method="post" action=del>
                                    <input type="hidden" name="_csrf" value=c/>
                                    <button class="btn ghost small" type="submit">"Delete"</button>
                                </form>
                            })}</td>
                        </tr>
                    }
                }).collect_view()}</tbody>
            </table>
        }
        .into_any()
    };
    layout(
        ctx,
        "Projects",
        view! { {form} <div class="card">{list}</div> },
    )
}

// ------------------------------------------------------------------ applications

pub fn apps(
    ctx: &PageCtx,
    rows: Vec<AppRow>,
    projects: Vec<ProjectRow>,
    credentials: Vec<Choice>,
    registries: Vec<Choice>,
    servers: Vec<Choice>,
    can_write: bool,
) -> String {
    let form = (can_write && !projects.is_empty()).then(|| {
        let common = |ctx: &PageCtx, kind: &'static str| {
            let projects = projects.clone();
            view! {
                {csrf(ctx)}
                <input type="hidden" name="source_type" value=kind/>
                <div class="field"><label>"Project"</label>
                    <select name="project_id">{projects.into_iter().map(|p| view! { <option value=p.id>{p.name}</option> }).collect_view()}</select>
                </div>
                <div class="field"><label>"Name"</label><input name="name" required pattern="[a-z0-9-]{1,48}" placeholder="web"/></div>
                <div class="field"><label>"Internal port"</label><input name="internal_port" type="number" min="1" max="65535" value="80" required/></div>
                <div class="field"><label>"Health check path"</label><input name="health_check_path" placeholder="/health"/></div>
            }
        };
        let cred_select = |creds: &Vec<Choice>| {
            let creds = creds.clone();
            view! {
                <div class="field"><label>"Git credential"</label>
                    <select name="git_credential_id"><option value="">"none (public repository)"</option>
                    {creds.into_iter().map(|(id, n)| view! { <option value=id>{n}</option> }).collect_view()}</select>
                </div>
            }
        };
        let regs = registries.clone();
        let server_select = (!servers.is_empty()).then(|| {
            let servers = servers.clone();
            view! {
                <div class="field"><label>"Runs on (remote servers: no domains yet)"</label>
                    <select name="server_id"><option value="">"this server"</option>
                    {servers.into_iter().map(|(id, n)| view! { <option value=id>{n}</option> }).collect_view()}</select>
                </div>
            }
        });
        view! {
            <div class="card"><h2>"New application"</h2>
                <details open><summary>"Docker image (Docker Hub, GHCR, any registry)"</summary>
                <form method="post" action="/apps" class="form-row">
                    {common(ctx, "image")}
                    <div class="field"><label>"Image"</label><input name="image" required placeholder="ghcr.io/org/app:1.0.0"/></div>
                    <div class="field"><label>"Registry credentials"</label>
                        <select name="registry_id"><option value="">"none (public image)"</option>
                        {regs.into_iter().map(|(id, n)| view! { <option value=id>{n}</option> }).collect_view()}</select>
                    </div>
                    {server_select}
                    <button class="btn" type="submit">"Create"</button>
                </form></details>
                <details><summary>"Git repository with a Dockerfile (built on this server)"</summary>
                <form method="post" action="/apps" class="form-row">
                    {common(ctx, "git")}
                    <div class="field"><label>"Repository URL"</label><input name="git_url" required placeholder="https://github.com/org/app.git"/></div>
                    <div class="field"><label>"Branch"</label><input name="git_branch" placeholder="main"/></div>
                    {cred_select(&credentials)}
                    <div class="field"><label>"Dockerfile"</label><input name="dockerfile_path" value="Dockerfile"/></div>
                    <div class="field"><label>"Build context"</label><input name="build_context" value="."/></div>
                    <button class="btn" type="submit">"Create"</button>
                </form></details>
                <details><summary>"Docker Compose (from a repository or pasted)"</summary>
                <form method="post" action="/apps" class="form-row">
                    {common(ctx, "compose")}
                    <div class="field"><label>"Service that gets the domains"</label><input name="compose_service" required placeholder="web"/></div>
                    <div class="field"><label>"Repository URL (or paste a file below)"</label><input name="git_url" placeholder="https://github.com/org/app.git"/></div>
                    <div class="field"><label>"Branch"</label><input name="git_branch" placeholder="main"/></div>
                    {cred_select(&credentials)}
                    <div class="field"><label>"Compose file in the repository"</label><input name="compose_file" value="compose.yml"/></div>
                    <div class="field wide"><label>"Compose file (pasted, images only)"</label><textarea class="pem" name="compose" rows="8" placeholder="services:\n  web:\n    image: nginx:1.27"></textarea></div>
                    <button class="btn" type="submit">"Create"</button>
                </form></details>
                <details><summary>"Dockerfile (pasted)"</summary>
                <form method="post" action="/apps" class="form-row">
                    {common(ctx, "dockerfile")}
                    <div class="field wide"><label>"Dockerfile"</label><textarea class="pem" name="dockerfile" rows="8" required placeholder="FROM nginx:1.27-alpine"></textarea></div>
                    <button class="btn" type="submit">"Create"</button>
                </form></details>
                <p class="muted">"Git credentials and registry logins are managed on the Registries page."</p>
            </div>
        }
    });
    let list = if rows.is_empty() {
        view! { <p class="empty">"No applications yet. Create a project first, then add an application."</p> }.into_any()
    } else {
        view! {
            <table>
                <thead><tr><th>"Name"</th><th>"Project"</th><th>"Image"</th><th>"Replicas"</th><th>"Port"</th><th>"Domains"</th><th>"Status"</th></tr></thead>
                <tbody>{rows.into_iter().map(|a| {
                    let href = format!("/apps/{}", a.id);
                    let status = a.status.unwrap_or_else(|| "NOT DEPLOYED".into());
                    view! {
                        <tr>
                            <td><a href=href>{a.name}</a></td>
                            <td>{a.project_name}</td>
                            <td class="mono">{a.image}</td>
                            <td>{a.replicas}</td>
                            <td>{a.port}</td>
                            <td class="mono">{a.domains.join(", ")}</td>
                            <td><span class=status_class(&status)>{status.clone()}</span></td>
                        </tr>
                    }
                }).collect_view()}</tbody>
            </table>
        }
        .into_any()
    };
    layout(
        ctx,
        "Applications",
        view! { {form} <div class="card">{list}</div> },
    )
}

fn source_summary(s: &SourceVm, image: &str) -> String {
    match s.source_type.as_str() {
        "image" => image.to_string(),
        "git" => format!(
            "{} ({}) · {}",
            s.git_url,
            if s.git_branch.is_empty() {
                "default branch"
            } else {
                &s.git_branch
            },
            s.dockerfile_path
        ),
        "dockerfile" => "pasted Dockerfile".into(),
        _ if s.git_url.is_empty() => format!("pasted Compose file · service {}", s.compose_service),
        _ => format!(
            "{} · {} · service {}",
            s.git_url, s.compose_file, s.compose_service
        ),
    }
}

pub fn app_detail(ctx: &PageCtx, vm: AppDetailVm) -> String {
    let id = vm.id.clone();
    let w = vm.can_write;
    let c = ctx.csrf.clone();
    let deploy_action = format!("/apps/{id}/deploy");
    let settings_action = format!("/apps/{id}/settings");
    let env_action = format!("/apps/{id}/env");
    let domain_action = format!("/apps/{id}/domains");
    let delete_action = format!("/apps/{id}/delete");
    let current = vm.current_deployment.clone().map(|d| {
        let href = format!("/deployments/{d}");
        view! { <a class="mono" href=href>{short(&d)}</a> }
    });
    let actions = w.then(|| {
        let c = c.clone();
        view! {
            <form class="inline" method="post" action=deploy_action>
                <input type="hidden" name="_csrf" value=c/>
                <button class="btn" type="submit">"Deploy now"</button>
            </form>
        }
    });
    let env_rows = vm
        .env
        .into_iter()
        .map(|e| {
            let del = format!("/apps/{id}/env/{}/delete", e.key);
            let c = c.clone();
            let shown = match e.value {
                Some(v) => v,
                None => "•••••••• (secret)".into(),
            };
            view! {
                <tr>
                    <td class="mono">{e.key}</td>
                    <td class="mono">{shown}</td>
                    <td>{w.then(|| view! {
                        <form class="inline" method="post" action=del><input type="hidden" name="_csrf" value=c/><button class="btn ghost small" type="submit">"Remove"</button></form>
                    })}</td>
                </tr>
            }
        })
        .collect_view();
    let domain_rows = vm
        .domains
        .into_iter()
        .map(|d| {
            let del = format!("/domains/{}/delete", d.id);
            let c = c.clone();
            let url = format!("{}://{}{}", if d.ssl_enabled { "https" } else { "http" }, d.domain.trim_start_matches("*."), if d.path_prefix == "/" { "" } else { &d.path_prefix });
            view! {
                <tr>
                    <td class="mono"><a href=url.clone() rel="noopener noreferrer" target="_blank">{d.domain}</a></td>
                    <td class="mono">{d.path_prefix}</td>
                    <td>{if d.ssl_enabled { "on" } else { "off" }}</td>
                    <td>{if d.redirect_https { "yes" } else { "no" }}</td>
                    <td>{if d.websocket_enabled { "yes" } else { "no" }}</td>
                    <td><a class="btn ghost small" href={format!("/domains/{}", d.id)}>"Settings"</a>" "{w.then(|| {
                        let tls = format!("/domains/{}/tls", d.id);
                        let (ssl_next, ssl_label) = if d.ssl_enabled { ("0", "Disable HTTPS") } else { ("1", "Enable HTTPS") };
                        let (red_next, red_label) = if d.redirect_https { ("0", "Stop redirect") } else { ("1", "Redirect to HTTPS") };
                        let c2 = c.clone();
                        let c3 = c.clone();
                        let tls2 = tls.clone();
                        view! {
                            <form class="inline" method="post" action=tls><input type="hidden" name="_csrf" value=c2/><input type="hidden" name="ssl_enabled" value=ssl_next/><button class="btn ghost small" type="submit">{ssl_label}</button></form>
                            " "
                            {d.ssl_enabled.then(|| view! {
                                <form class="inline" method="post" action=tls2><input type="hidden" name="_csrf" value=c3/><input type="hidden" name="ssl_enabled" value="1"/><input type="hidden" name="redirect_https" value=red_next/><button class="btn ghost small" type="submit">{red_label}</button></form>
                            })}
                            " "
                            <form class="inline" method="post" action=del><input type="hidden" name="_csrf" value=c/><button class="btn ghost small" type="submit">"Remove"</button></form>
                        }
                    })}</td>
                </tr>
            }
        })
        .collect_view();
    let container_rows = vm
        .containers
        .into_iter()
        .map(|k| {
            view! {
                <tr><td class="mono">{k.name}</td><td class="mono">{short(&k.id)}</td><td><span class=status_class(&k.state)>{k.state.clone()}</span></td><td class="mono">{k.deployment_id.map(|d| short(&d)).unwrap_or_default()}</td></tr>
            }
        })
        .collect_view();
    let hc = vm.health_check_path.clone().unwrap_or_default();
    let cpu = vm
        .cpu_limit_millis
        .map(|v| v.to_string())
        .unwrap_or_default();
    let mem = vm
        .memory_limit_mb
        .map(|v| v.to_string())
        .unwrap_or_default();
    let rp = vm.restart_policy.clone();
    let src = vm.source.clone();
    let settings = w.then(|| {
        let c = c.clone();
        let policies = ["unless-stopped", "always", "on-failure", "no"]
            .into_iter()
            .map(|p| view! { <option value=p selected=p == rp>{p}</option> })
            .collect_view();
        let kind = src.source_type.clone();
        let cred_options = {
            let cur = src.git_credential_id.clone();
            let creds = vm.credentials.clone();
            view! {
                <option value="">"none (public repository)"</option>
                {creds.into_iter().map(|(cid, n)| { let sel = cid == cur; view! { <option value=cid selected=sel>{n}</option> } }).collect_view()}
            }
        };
        let source_fields = match kind.as_str() {
            "image" => {
                let cur = src.registry_id.clone();
                let regs = vm.registries.clone();
                view! {
                    <div class="field"><label>"Image"</label><input name="image" value=vm.image.clone() required/></div>
                    <div class="field"><label>"Registry credentials"</label><select name="registry_id">
                        <option value="">"none (public image)"</option>
                        {regs.into_iter().map(|(rid, n)| { let sel = rid == cur; view! { <option value=rid selected=sel>{n}</option> } }).collect_view()}
                    </select></div>
                }.into_any()
            }
            "git" => view! {
                <div class="field"><label>"Repository URL"</label><input name="git_url" value=src.git_url.clone() required/></div>
                <div class="field"><label>"Branch"</label><input name="git_branch" value=src.git_branch.clone()/></div>
                <div class="field"><label>"Git credential"</label><select name="git_credential_id">{cred_options}</select></div>
                <div class="field"><label>"Dockerfile"</label><input name="dockerfile_path" value=src.dockerfile_path.clone()/></div>
                <div class="field"><label>"Build context"</label><input name="build_context" value=src.build_context.clone()/></div>
                <div class="field wide"><label>"Build arguments (KEY=VALUE per line; visible in image history, not for secrets)"</label><textarea class="pem" name="build_args" rows="3">{src.build_args.clone()}</textarea></div>
            }.into_any(),
            "dockerfile" => view! {
                <div class="field wide"><label>"Dockerfile"</label><textarea class="pem" name="dockerfile" rows="10" required>{src.dockerfile_inline.clone()}</textarea></div>
                <div class="field wide"><label>"Build arguments (KEY=VALUE per line)"</label><textarea class="pem" name="build_args" rows="3">{src.build_args.clone()}</textarea></div>
            }.into_any(),
            _ => view! {
                <div class="field"><label>"Service that gets the domains"</label><input name="compose_service" value=src.compose_service.clone() required/></div>
                {(!src.git_url.is_empty()).then(|| view! {
                    <div class="field"><label>"Repository URL"</label><input name="git_url" value=src.git_url.clone() required/></div>
                    <div class="field"><label>"Branch"</label><input name="git_branch" value=src.git_branch.clone()/></div>
                    <div class="field"><label>"Git credential"</label><select name="git_credential_id">{cred_options}</select></div>
                    <div class="field"><label>"Compose file"</label><input name="compose_file" value=src.compose_file.clone()/></div>
                })}
                {src.git_url.is_empty().then(|| view! {
                    <div class="field wide"><label>"Compose file"</label><textarea class="pem" name="compose" rows="12" required>{src.compose_inline.clone()}</textarea></div>
                })}
            }.into_any(),
        };
        let replicas_field = (kind != "compose").then(|| view! {
            <div class="field"><label>"Replicas"</label><input name="replicas" type="number" min="1" max="32" value=vm.replicas.to_string() required/></div>
        });
        let auto = (kind == "git" || (kind == "compose" && !src.git_url.is_empty())).then(|| {
            let on = src.auto_deploy;
            view! { <label class="check"><input type="checkbox" name="auto_deploy" value="1" checked=on/>"Deploy automatically on push (webhook)"</label> }
        });
        view! {
            <div class="card"><h2>"Configuration"</h2>
                <form method="post" action=settings_action class="form-row">
                    <input type="hidden" name="_csrf" value=c/>
                    <input type="hidden" name="source_type" value=kind.clone()/>
                    {source_fields}
                    <div class="field"><label>"Internal port"</label><input name="internal_port" type="number" min="1" max="65535" value=vm.internal_port.to_string() required/></div>
                    {replicas_field}
                    <div class="field"><label>"CPU limit (millicores)"</label><input name="cpu_limit_millis" type="number" min="10" value=cpu/></div>
                    <div class="field"><label>"Memory limit (MiB)"</label><input name="memory_limit_mb" type="number" min="16" value=mem/></div>
                    <div class="field"><label>"Health check path"</label><input name="health_check_path" value=hc placeholder="/health"/></div>
                    <div class="field"><label>"Restart policy"</label><select name="restart_policy">{policies}</select></div>
                    {auto}
                    <button class="btn" type="submit">"Save"</button>
                </form>
                <p class="muted">"Changes apply on the next deployment."</p>
            </div>
        }
    });
    let volume_card = (src.source_type != "compose").then(|| {
        let rows = vm
            .volumes
            .clone()
            .into_iter()
            .map(|(name, path)| {
                let del = format!("/apps/{id}/volumes/{name}/delete");
                let c = c.clone();
                view! {
                    <tr><td class="mono">{name}</td><td class="mono">{path}</td>
                    <td>{w.then(|| view! { <form class="inline" method="post" action=del><input type="hidden" name="_csrf" value=c/><button class="btn ghost small" type="submit">"Detach"</button></form> })}</td></tr>
                }
            })
            .collect_view();
        let add = w.then(|| {
            let action = format!("/apps/{id}/volumes");
            let c = c.clone();
            view! {
                <form method="post" action=action class="form-row" style="margin-top:12px">
                    <input type="hidden" name="_csrf" value=c/>
                    <div class="field"><label>"Volume name"</label><input name="name" required pattern="[a-z0-9-]{1,48}" placeholder="data"/></div>
                    <div class="field"><label>"Mount path"</label><input name="mount_path" required placeholder="/data"/></div>
                    <button class="btn" type="submit">"Add volume"</button>
                </form>
            }
        });
        view! {
            <div class="card"><h2>"Persistent storage"</h2>
                <p class="muted">"Named Docker volumes survive redeploys. During a zero-downtime switch the old and new containers share the volume for the drain period."</p>
                <table><thead><tr><th>"Volume"</th><th>"Mount path"</th><th></th></tr></thead><tbody>{rows}</tbody></table>
                {add}
            </div>
        }
    });
    let webhook_card = vm.webhook.clone().map(|wh| {
        let rotate = w.then(|| {
            let action = format!("/apps/{id}/webhook/rotate");
            let c = c.clone();
            view! { <form class="inline" method="post" action=action><input type="hidden" name="_csrf" value=c/><button class="btn ghost small" type="submit">"Generate new secret"</button></form> }
        });
        let is_image = src.source_type == "image";
        view! {
            <div class="card"><h2>"Webhooks"</h2>
                {(!is_image).then(|| view! {
                    <p class="muted">"GitHub: repository Settings → Webhooks → payload URL below, content type application/json, the secret below, push events."</p>
                    <dl class="kv">
                        <dt>"GitHub URL"</dt><dd class="mono">{wh.github_url.clone()}</dd>
                        <dt>"GitLab URL"</dt><dd class="mono">{wh.gitlab_url.clone()}</dd>
                    </dl>
                })}
                {is_image.then(|| view! {
                    <p class="muted">"Prebuilt images: after CI pushes an image, POST {\"image\": \"repo@sha256:…\"} to this URL with the signature headers described in the documentation."</p>
                    <dl class="kv"><dt>"Deploy URL"</dt><dd class="mono">{wh.deploy_url.clone()}</dd></dl>
                })}
                <dl class="kv"><dt>"Secret"</dt><dd><details><summary>"show"</summary><span class="mono">{wh.secret.clone()}</span></details></dd></dl>
                {rotate}
            </div>
        }
    });
    let env_form = w.then(|| {
        let c = c.clone();
        view! {
            <form method="post" action=env_action class="form-row" style="margin-top:12px">
                <input type="hidden" name="_csrf" value=c/>
                <div class="field"><label>"Key"</label><input name="key" required pattern="[A-Za-z_][A-Za-z0-9_]*" placeholder="DATABASE_URL"/></div>
                <div class="field"><label>"Value"</label><input name="value" type="password" autocomplete="off"/></div>
                <div class="field" style="max-width:120px"><label>"Secret"</label><select name="secret"><option value="1">"yes"</option><option value="0">"no"</option></select></div>
                <button class="btn" type="submit">"Set variable"</button>
            </form>
        }
    });
    let domain_form = w.then(|| {
        let c = c.clone();
        view! {
            <form method="post" action=domain_action class="form-row" style="margin-top:12px">
                <input type="hidden" name="_csrf" value=c/>
                <div class="field"><label>"Domain"</label><input name="domain" required placeholder="app.example.com"/></div>
                <div class="field"><label>"Path prefix"</label><input name="path_prefix" value="/"/></div>
                <label class="check"><input type="checkbox" name="ssl_enabled" value="1" checked/>"HTTPS (automatic certificate)"</label>
                <label class="check"><input type="checkbox" name="redirect_https" value="1"/>"Redirect HTTP to HTTPS"</label>
                <button class="btn" type="submit">"Add domain"</button>
            </form>
        }
    });
    let danger = w.then(|| {
        let c = c.clone();
        view! {
            <div class="card danger-zone"><h2>"Danger zone"</h2>
                <p class="muted">"Deleting the application stops and removes its containers and routes. Images and volumes are kept."</p>
                <form method="post" action=delete_action>
                    <input type="hidden" name="_csrf" value=c/>
                    <div class="form-row"><div class="field"><label>"Type the application name to confirm"</label><input name="confirm" required/></div>
                    <button class="btn danger" type="submit">"Delete application"</button></div>
                </form>
            </div>
        }
    });
    let title = vm.name.clone();
    let body = view! {
        <div class="card">
            <div class="form-row" style="justify-content:space-between">
                <dl class="kv">
                    <dt>"Project"</dt><dd>{vm.project_name}</dd>
                    <dt>"Source"</dt><dd class="mono">{source_summary(&vm.source, &vm.image)}</dd>
                    <dt>"Port / replicas"</dt><dd>{vm.internal_port}" / "{vm.replicas}</dd>
                    <dt>"Current deployment"</dt><dd>{match current { Some(v) => v.into_any(), None => view! { <span class="muted">"none"</span> }.into_any() }}</dd>
                </dl>
                <div>{actions}</div>
            </div>
        </div>
        {settings}
        {webhook_card}
        {volume_card}
        <div class="grid cols-2">
            <div class="card"><h2>"Environment variables"</h2>
                <table><thead><tr><th>"Key"</th><th>"Value"</th><th></th></tr></thead><tbody>{env_rows}</tbody></table>
                {env_form}
            </div>
            <div class="card"><h2>"Domains"</h2>
                <table><thead><tr><th>"Domain"</th><th>"Path"</th><th>"HTTPS"</th><th>"Redirect"</th><th>"WebSocket"</th><th></th></tr></thead><tbody>{domain_rows}</tbody></table>
                {domain_form}
            </div>
        </div>
        <div class="card"><h2>"Containers"</h2>
            <table><thead><tr><th>"Name"</th><th>"ID"</th><th>"State"</th><th>"Deployment"</th></tr></thead><tbody>{container_rows}</tbody></table>
        </div>
        <div class="card"><h2>"Deployment history"</h2>{deployments_table(vm.deployments)}</div>
        {danger}
    };
    layout(ctx, &title, body)
}

// ------------------------------------------------------------------ deployments

pub fn deployments(ctx: &PageCtx, rows: Vec<DeploymentRow>) -> String {
    layout(
        ctx,
        "Deployments",
        view! { <div class="card">{deployments_table(rows)}</div> },
    )
}

pub fn deployment_detail(ctx: &PageCtx, vm: DeploymentDetailVm) -> String {
    let d = vm.row.clone();
    let app_href = format!("/apps/{}", d.app_id);
    let cancel = (vm.can_write && !vm.terminal).then(|| {
        let action = format!("/deployments/{}/cancel", d.id);
        let c = ctx.csrf.clone();
        view! { <form class="inline" method="post" action=action><input type="hidden" name="_csrf" value=c/><button class="btn ghost" type="submit">"Cancel deployment"</button></form> }
    });
    let rollback = (vm.can_write && vm.terminal && d.status == "SUCCESS" && !vm.is_current).then(|| {
        let action = format!("/deployments/{}/rollback", d.id);
        let c = ctx.csrf.clone();
        view! { <form class="inline" method="post" action=action><input type="hidden" name="_csrf" value=c/><button class="btn" type="submit">"Roll back to this deployment"</button></form> }
    });
    let refresh = (!vm.terminal).then(|| view! { <meta http-equiv="refresh" content="2"/> });
    let logs = if vm.logs.is_empty() {
        "Waiting for output…".to_string()
    } else {
        vm.logs.join("\n")
    };
    let title = format!("Deployment {}", short(&d.id));
    let body = view! {
        {refresh}
        <div class="card">
            <dl class="kv">
                <dt>"Application"</dt><dd><a href=app_href>{d.app_name}</a></dd>
                <dt>"Status"</dt><dd><span class=status_class(&d.status)>{d.status.clone()}</span>{vm.is_current.then(|| view! { <span class="badge">"live"</span> })}</dd>
                <dt>"Image"</dt><dd class="mono">{d.image}</dd>
                <dt>"Digest"</dt><dd class="mono">{vm.digest.unwrap_or_else(|| "—".into())}</dd>
                <dt>"Trigger"</dt><dd>{d.trigger}</dd>
                <dt>"Created"</dt><dd>{fmt_time(d.created_at)}</dd>
                <dt>"Finished"</dt><dd>{vm.finished_at.map(fmt_time).unwrap_or_else(|| "—".into())}</dd>
                {vm.error.map(|e| view! { <dt>"Error"</dt><dd class="mono">{e}</dd> })}
            </dl>
            <div class="form-row" style="margin-top:12px">{cancel}{rollback}</div>
        </div>
        <div class="card"><h2>"Logs"</h2><pre class="logs">{logs}</pre></div>
    };
    layout(ctx, &title, body)
}

// ------------------------------------------------------------------ containers, proxy, domains, audit

pub fn containers(ctx: &PageCtx, rows: Option<Vec<ContainerRow>>) -> String {
    let body = match rows {
        None => view! { <div class="card"><span class="pill err">"worker unreachable"</span><span class="muted">" The privileged Docker worker did not respond."</span></div> }.into_any(),
        Some(rows) if rows.is_empty() => view! { <div class="card"><p class="empty">"No AmbiDeploy-managed containers."</p></div> }.into_any(),
        Some(rows) => view! {
            <div class="card"><table>
                <thead><tr><th>"Name"</th><th>"ID"</th><th>"Image"</th><th>"State"</th><th>"Application"</th></tr></thead>
                <tbody>{rows.into_iter().map(|k| {
                    let app = k.app_id.clone().map(|a| { let h = format!("/apps/{a}"); view! { <a href=h>"open"</a> } });
                    view! { <tr><td class="mono">{k.name}</td><td class="mono">{short(&k.id)}</td><td class="mono">{k.image}</td><td><span class=status_class(&k.state)>{k.state.clone()}</span></td><td>{app}</td></tr> }
                }).collect_view()}</tbody>
            </table>
            <p class="muted">"Only containers labelled io.ambideploy.managed=true are shown or managed."</p></div>
        }
        .into_any(),
    };
    layout(ctx, "Containers", body)
}

pub fn proxy(ctx: &PageCtx, vm: ProxyVm) -> String {
    let status = if vm.reachable {
        view! { <span class="pill ok">"running"</span> }.into_any()
    } else {
        view! { <span class="pill err">"unreachable"</span> }.into_any()
    };
    let routes = if vm.routes.is_empty() {
        view! { <p class="empty">"No active routes. Add a domain to an application and deploy it."</p> }.into_any()
    } else {
        view! {
            <table><thead><tr><th>"Domain"</th><th>"Path"</th><th>"Upstreams"</th><th>"Mode"</th></tr></thead>
            <tbody>{vm.routes.into_iter().map(|r| view! {
                <tr>
                    <td class="mono">{r.domain}</td>
                    <td class="mono">{r.path_prefix}</td>
                    <td>{if r.upstreams.is_empty() { view! { <span class="pill err">"no upstreams (503)"</span> }.into_any() } else {
                        r.upstreams.into_iter().map(|(a, ok)| view! { <div><span class=if ok { "pill ok" } else { "pill err" }>{if ok { "healthy" } else { "unhealthy" }}</span>" "<span class="mono">{a}</span></div> }).collect_view().into_any()
                    }}</td>
                    <td>{if r.maintenance { "maintenance" } else { "serving" }}</td>
                </tr>
            }).collect_view()}</tbody></table>
        }
        .into_any()
    };
    let metrics = vm
        .metrics
        .into_iter()
        .map(|(k, v)| view! { <tr><td class="mono">{k}</td><td class="mono">{v}</td></tr> })
        .collect_view();
    let body = view! {
        <div class="card"><dl class="kv"><dt>"Engine"</dt><dd>"Cloudflare Pingora"</dd><dt>"Status"</dt><dd>{status}</dd><dt>"Routing table version"</dt><dd>{vm.version}</dd></dl></div>
        <div class="card"><h2>"Active routes and upstream health"</h2>{routes}</div>
        <div class="card"><h2>"Proxy metrics"</h2><table><tbody>{metrics}</tbody></table></div>
    };
    layout(ctx, "Reverse Proxy", body)
}

pub fn domains(ctx: &PageCtx, rows: Vec<DomainRow>) -> String {
    let body = if rows.is_empty() {
        view! { <div class="card"><p class="empty">"No domains configured. Add one from an application page."</p></div> }.into_any()
    } else {
        view! { <div class="card"><table>
            <thead><tr><th>"Domain"</th><th>"Path"</th><th>"Application"</th><th>"HTTPS"</th><th>"Redirect"</th></tr></thead>
            <tbody>{rows.into_iter().map(|d| { let h = format!("/apps/{}", d.app_id); view! {
                <tr><td class="mono"><a href={format!("/domains/{}", d.id)}>{d.domain}</a></td><td class="mono">{d.path_prefix}</td><td><a href=h>{d.app_name}</a></td><td>{if d.ssl_enabled { "on" } else { "off" }}</td><td>{if d.redirect_https { "yes" } else { "no" }}</td></tr>
            }}).collect_view()}</tbody></table></div> }
        .into_any()
    };
    layout(ctx, "Domains", body)
}

pub fn certificates(ctx: &PageCtx, vm: CertificatesVm) -> String {
    let admin = vm.can_admin;
    let c = ctx.csrf.clone();
    let names = if vm.names.is_empty() {
        view! { <p class="empty">"No domain has HTTPS enabled. Enable it on a domain from its application page."</p> }.into_any()
    } else {
        view! { <table>
            <thead><tr><th>"Name"</th><th>"Status"</th><th>"Expires"</th><th>"Challenge"</th><th>"Last error"</th><th></th></tr></thead>
            <tbody>{vm.names.into_iter().map(|n| {
                let c = c.clone();
                let expires = n.not_after.map(fmt_time).unwrap_or_else(|| "—".into());
                let retry = (n.status == "failed" && n.next_attempt_at > 0).then(|| format!("next attempt {}", fmt_time(n.next_attempt_at)));
                let name = n.name.clone();
                view! { <tr>
                    <td class="mono">{n.name}</td>
                    <td><span class=status_class(&n.status)>{n.status.clone()}</span></td>
                    <td class="muted">{expires}</td>
                    <td class="mono">{n.challenge}</td>
                    <td><span class="error-text">{n.last_error}</span>" "<span class="muted">{retry}</span></td>
                    <td>{admin.then(|| view! {
                        <form class="inline" method="post" action="/certificates/renew"><input type="hidden" name="_csrf" value=c/><input type="hidden" name="domain" value=name/><button class="btn ghost small" type="submit">"Renew now"</button></form>
                    })}</td>
                </tr> }
            }).collect_view()}</tbody></table> }.into_any()
    };
    let certs = if vm.certs.is_empty() {
        view! { <p class="empty">"No certificates yet."</p> }.into_any()
    } else {
        view! { <table>
            <thead><tr><th>"Names"</th><th>"Source"</th><th>"Issuer"</th><th>"Expires"</th><th>"State"</th><th></th></tr></thead>
            <tbody>{vm.certs.into_iter().map(|k| {
                let c = c.clone();
                let del = format!("/certificates/{}/delete", k.id);
                let left = format!("{} ({} days)", fmt_time(k.not_after), k.days_left);
                view! { <tr>
                    <td class="mono">{k.names}</td><td>{k.source}</td><td class="muted">{k.issuer}</td>
                    <td class="muted">{left}</td><td><span class=status_class(&k.state)>{k.state.clone()}</span></td>
                    <td>{admin.then(|| view! {
                        <form class="inline" method="post" action=del><input type="hidden" name="_csrf" value=c/><button class="btn ghost small" type="submit">"Delete"</button></form>
                    })}</td>
                </tr> }
            }).collect_view()}</tbody></table> }.into_any()
    };
    let acme_state = if vm.acme_enabled {
        format!("enabled ({})", vm.directory)
    } else {
        "disabled in the configuration".to_string()
    };
    let admin_forms = admin.then(|| {
        let (c1, c2, c3) = (c.clone(), c.clone(), c.clone());
        let ch = vm.challenge.clone();
        let cf = if vm.cloudflare { "configured" } else { "not configured" };
        view! {
            <div class="card"><h2>"ACME settings"</h2>
                <form method="post" action="/certificates/settings" class="form-row">
                    <input type="hidden" name="_csrf" value=c1/>
                    <div class="field"><label>"Account e-mail (optional)"</label><input name="email" type="email" value=vm.email.clone() placeholder="ops@example.com"/></div>
                    <div class="field"><label>"Challenge for non-wildcard names"</label><select name="challenge">
                        <option value="http-01" selected=ch == "http-01">"HTTP-01 (port 80)"</option>
                        <option value="dns-01" selected=ch == "dns-01">"DNS-01 (Cloudflare)"</option>
                    </select></div>
                    <div class="field"><label>{format!("Cloudflare API token ({cf})")}</label><input name="cloudflare_api_token" type="password" autocomplete="off" placeholder="Zone:Read + DNS:Edit; leave empty to keep"/></div>
                    <label class="check"><input type="checkbox" name="remove_cloudflare" value="1"/>"Remove token"</label>
                    <button class="btn" type="submit">"Save"</button>
                </form>
                <p class="muted">"Requesting certificates accepts the certificate authority's subscriber agreement. Wildcard names always use DNS-01."</p>
            </div>
            <div class="card"><h2>"Upload a certificate"</h2>
                <form method="post" action="/certificates">
                    <input type="hidden" name="_csrf" value=c2/>
                    <div class="field"><label>"Certificate chain (PEM)"</label><textarea class="pem" name="certificate_pem" required></textarea></div>
                    <div class="field"><label>"Private key (PEM)"</label><textarea class="pem" name="private_key_pem" required></textarea></div>
                    <button class="btn" type="submit" style="margin-top:10px">"Upload"</button>
                </form>
            </div>
            <form method="post" action="/certificates/renew"><input type="hidden" name="_csrf" value=c3/><button class="btn ghost" type="submit">"Renew all now"</button></form>
        }
    });
    let body = view! {
        <div class="card"><dl class="kv"><dt>"Automatic certificates"</dt><dd>{acme_state}</dd></dl></div>
        <div class="card"><h2>"HTTPS names"</h2>{names}</div>
        <div class="card"><h2>"Certificates"</h2>{certs}</div>
        {admin_forms}
    };
    layout(ctx, "SSL Certificates", body)
}

pub fn audit(ctx: &PageCtx, rows: Vec<AuditRow>) -> String {
    let body = view! { <div class="card"><table>
    <thead><tr><th>"Time"</th><th>"User"</th><th>"Action"</th><th>"Target"</th><th>"IP"</th></tr></thead>
    <tbody>{rows.into_iter().map(|a| view! {
        <tr><td class="muted">{fmt_time(a.at)}</td><td>{a.user}</td><td class="mono">{a.action}</td><td class="mono">{a.target}</td><td class="mono">{a.ip}</td></tr>
    }).collect_view()}</tbody></table></div> };
    layout(ctx, "Audit Log", body)
}

pub fn not_found(ctx: &PageCtx) -> String {
    layout(
        ctx,
        "Not found",
        view! { <div class="card"><p>"The requested resource does not exist."</p></div> },
    )
}

// ------------------------------------------------------------------ registries and Git credentials

#[derive(Clone, Debug)]
pub struct RegistryRow {
    pub id: String,
    pub name: String,
    pub server: String,
    pub username: String,
}

#[derive(Clone, Debug)]
pub struct GitCredentialRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub username: String,
}

pub fn registries(
    ctx: &PageCtx,
    regs: Vec<RegistryRow>,
    creds: Vec<GitCredentialRow>,
    can_admin: bool,
) -> String {
    let c = ctx.csrf.clone();
    let reg_rows = regs
        .into_iter()
        .map(|r| {
            let del = format!("/registries/{}/delete", r.id);
            let c = c.clone();
            view! {
                <tr><td>{r.name}</td><td class="mono">{r.server}</td><td class="mono">{r.username}</td>
                <td>{can_admin.then(|| view! { <form class="inline" method="post" action=del><input type="hidden" name="_csrf" value=c/><button class="btn ghost small" type="submit">"Remove"</button></form> })}</td></tr>
            }
        })
        .collect_view();
    let cred_rows = creds
        .into_iter()
        .map(|r| {
            let del = format!("/git-credentials/{}/delete", r.id);
            let c = c.clone();
            let kind = if r.kind == "ssh" { "SSH deploy key" } else { "access token" };
            view! {
                <tr><td>{r.name}</td><td>{kind}</td><td class="mono">{r.username}</td>
                <td>{can_admin.then(|| view! { <form class="inline" method="post" action=del><input type="hidden" name="_csrf" value=c/><button class="btn ghost small" type="submit">"Remove"</button></form> })}</td></tr>
            }
        })
        .collect_view();
    let forms = can_admin.then(|| {
        let c1 = c.clone();
        let c2 = c.clone();
        let c3 = c.clone();
        view! {
            <div class="grid cols-2">
            <div class="card"><h2>"Add registry login"</h2>
                <form method="post" action="/registries" class="form-row">
                    <input type="hidden" name="_csrf" value=c1/>
                    <div class="field"><label>"Name"</label><input name="name" required placeholder="ghcr"/></div>
                    <div class="field"><label>"Server"</label><input name="server" required placeholder="ghcr.io"/></div>
                    <div class="field"><label>"Username"</label><input name="username" required/></div>
                    <div class="field"><label>"Password or token"</label><input name="password" type="password" autocomplete="off" required/></div>
                    <button class="btn" type="submit">"Save"</button>
                </form>
                <p class="muted">"For GHCR use a token with read:packages. The password is stored encrypted and is never shown again."</p>
            </div>
            <div class="card"><h2>"Add Git credential"</h2>
                <form method="post" action="/git-credentials" class="form-row">
                    <input type="hidden" name="_csrf" value=c2/>
                    <input type="hidden" name="kind" value="token"/>
                    <div class="field"><label>"Name"</label><input name="name" required placeholder="github-token"/></div>
                    <div class="field"><label>"Username (optional)"</label><input name="username" placeholder="x-access-token"/></div>
                    <div class="field"><label>"Access token"</label><input name="secret" type="password" autocomplete="off" required/></div>
                    <button class="btn" type="submit">"Save token"</button>
                </form>
                <form method="post" action="/git-credentials" class="form-row" style="margin-top:12px">
                    <input type="hidden" name="_csrf" value=c3/>
                    <input type="hidden" name="kind" value="ssh"/>
                    <div class="field"><label>"Name"</label><input name="name" required placeholder="deploy-key"/></div>
                    <div class="field wide"><label>"SSH private key"</label><textarea class="pem" name="secret" rows="5" required placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></div>
                    <div class="field wide"><label>"Extra known_hosts lines (GitHub and GitLab are built in)"</label><textarea class="pem" name="known_hosts" rows="2" placeholder="git.example.com ssh-ed25519 AAAA…"></textarea></div>
                    <button class="btn" type="submit">"Save deploy key"</button>
                </form>
                <p class="muted">"GitHub: a fine-grained token with Contents: read, or a deploy key. GitLab: a project access token with read_repository."</p>
            </div>
            </div>
        }
    });
    layout(
        ctx,
        "Registries",
        view! {
            <div class="card"><h2>"Registry logins"</h2>
                <table><thead><tr><th>"Name"</th><th>"Server"</th><th>"Username"</th><th></th></tr></thead><tbody>{reg_rows}</tbody></table>
            </div>
            <div class="card"><h2>"Git credentials"</h2>
                <table><thead><tr><th>"Name"</th><th>"Type"</th><th>"Username"</th><th></th></tr></thead><tbody>{cred_rows}</tbody></table>
            </div>
            {forms}
        },
    )
}
