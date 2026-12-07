//! Databases and backups pages.

use leptos::prelude::*;

use crate::pages::Choice;
use crate::{PageCtx, fmt_bytes, fmt_time, layout, status_class};

#[derive(Clone, Debug)]
pub struct DatabaseRow {
    pub id: String,
    pub name: String,
    pub project: String,
    pub engine: String,
    pub version: String,
    pub status: String,
    pub public_port: Option<i64>,
    pub created_at: i64,
}

/// (engine value, label, default version, suggested versions)
pub type EngineChoice = (String, String, String, Vec<String>);

pub fn databases(
    ctx: &PageCtx,
    rows: Vec<DatabaseRow>,
    projects: Vec<Choice>,
    engines: Vec<EngineChoice>,
    can_write: bool,
) -> String {
    let empty = rows.is_empty();
    let rows = rows
        .into_iter()
        .map(|d| {
            let href = format!("/databases/{}", d.id);
            let exposure = match d.public_port {
                Some(p) => format!("port {p} (public)"),
                None => "private".into(),
            };
            view! {
                <tr>
                    <td><a href=href>{d.name}</a></td>
                    <td>{d.project}</td>
                    <td>{d.engine}" "<span class="muted">{d.version}</span></td>
                    <td><span class=status_class(&d.status)>{d.status.clone()}</span></td>
                    <td class="muted">{exposure}</td>
                    <td class="muted">{fmt_time(d.created_at)}</td>
                </tr>
            }
        })
        .collect_view();
    let c = ctx.csrf.clone();
    let form = (can_write && !projects.is_empty()).then(|| {
        let versions = engines
            .iter()
            .map(|(_, label, _, vs)| format!("{label}: {}", vs.join(", ")))
            .collect::<Vec<_>>()
            .join(" · ");
        view! {
            <div class="card"><h2>"New database"</h2>
                <form method="post" action="/databases" class="form-row">
                    <input type="hidden" name="_csrf" value=c/>
                    <div class="field"><label>"Project"</label>
                        <select name="project_id">{projects.into_iter().map(|(id, n)| view! { <option value=id>{n}</option> }).collect_view()}</select></div>
                    <div class="field"><label>"Name (host name for your apps)"</label><input name="name" required placeholder="postgres"/></div>
                    <div class="field"><label>"Engine"</label>
                        <select name="engine">{engines.into_iter().map(|(v, l, d, _)| view! { <option value=v>{format!("{l} (default {d})")}</option> }).collect_view()}</select></div>
                    <div class="field"><label>"Version (empty: default)"</label><input name="version" placeholder="17"/></div>
                    <div class="field"><label>"Memory limit MiB"</label><input name="memory_limit_mb" type="number" min="64" value="512"/></div>
                    <button class="btn" type="submit">"Create"</button>
                </form>
                <p class="muted">"Databases run on the project's private network and are not reachable from the internet. Passwords are generated and stored encrypted. Versions: "{versions}</p>
            </div>
        }
    });
    layout(
        ctx,
        "Databases",
        view! {
            <div class="card">
                {if empty {
                    view! { <p class="muted">"No databases yet."</p> }.into_any()
                } else {
                    view! {
                        <table><thead><tr><th>"Name"</th><th>"Project"</th><th>"Engine"</th><th>"Status"</th><th>"Access"</th><th>"Created"</th></tr></thead>
                        <tbody>{rows}</tbody></table>
                    }.into_any()
                }}
            </div>
            {form}
        },
    )
}

#[derive(Clone, Debug)]
pub struct BackupRow {
    pub id: String,
    pub source: String,
    pub trigger: String,
    pub status: String,
    pub message: Option<String>,
    pub size: Option<i64>,
    pub remote: Option<String>,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct ConnectionVm {
    pub internal_url: String,
    pub external_url: Option<String>,
    pub username: String,
    pub password: String,
    pub root_password: String,
}

#[derive(Clone, Debug)]
pub struct DatabaseDetailVm {
    pub id: String,
    pub name: String,
    pub project: String,
    pub engine_label: String,
    pub engine: String,
    pub version: String,
    pub status: String,
    pub status_message: Option<String>,
    pub health: Option<String>,
    pub db_name: String,
    pub host: String,
    pub port: u16,
    pub public_port: Option<i64>,
    pub cpu_limit_millis: Option<i64>,
    pub memory_limit_mb: Option<i64>,
    pub backup_interval_hours: Option<i64>,
    pub backup_retention: i64,
    pub backup_destination_id: Option<String>,
    pub destinations: Vec<Choice>,
    pub connection: Option<ConnectionVm>,
    pub backups: Vec<BackupRow>,
    pub can_write: bool,
    pub can_admin: bool,
}

fn backup_table(
    rows: Vec<BackupRow>,
    csrf: &str,
    can_write: bool,
    can_admin: bool,
    restore: bool,
) -> AnyView {
    if rows.is_empty() {
        return view! { <p class="muted">"No backups yet."</p> }.into_any();
    }
    let rows = rows
        .into_iter()
        .map(|b| {
            let ok = b.status == "success";
            let verify = format!("/backups/{}/verify", b.id);
            let restore_url = format!("/backups/{}/restore", b.id);
            let delete = format!("/backups/{}/delete", b.id);
            let download = format!("/api/v1/backups/{}/download", b.id);
            let (c1, c2, c3) = (csrf.to_string(), csrf.to_string(), csrf.to_string());
            let remote = match b.remote.as_deref() {
                Some("uploaded") => "offsite copy",
                Some("failed") => "offsite upload failed",
                _ => "local",
            };
            view! {
                <tr>
                    <td class="muted">{fmt_time(b.created_at)}</td>
                    <td>{b.source}</td>
                    <td>{b.trigger.replace('_', " ")}</td>
                    <td><span class=match b.status.as_str() { "success" => "pill ok", "failed" => "pill err", _ => "pill warn" }>{b.status.clone()}</span>
                        {b.message.map(|m| view! { <div class="muted small">{m}</div> })}</td>
                    <td class="muted">{b.size.map(|s| fmt_bytes(s.max(0) as u64)).unwrap_or_default()}</td>
                    <td class="muted">{remote}</td>
                    <td>
                        {(ok && can_write).then(|| view! { <form class="inline" method="post" action=verify><input type="hidden" name="_csrf" value=c1/><button class="btn ghost small" type="submit">"Verify"</button></form> })}
                        {(ok && can_admin && restore).then(|| view! { <form class="inline" method="post" action=restore_url title="Replaces the current data; a safety backup is taken first"><input type="hidden" name="_csrf" value=c2/><label class="check small"><input type="checkbox" name="confirm" value="1" required/>"replace data"</label><button class="btn ghost small" type="submit">"Restore"</button></form> })}
                        {(ok && can_admin).then(|| view! { <a class="btn ghost small" href=download>"Download"</a> })}
                        {(b.status != "running" && can_admin).then(|| view! { <form class="inline" method="post" action=delete><input type="hidden" name="_csrf" value=c3/><button class="btn ghost small" type="submit">"Delete"</button></form> })}
                    </td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <table><thead><tr><th>"Created"</th><th>"Source"</th><th>"Trigger"</th><th>"Status"</th><th>"Size"</th><th>"Stored"</th><th></th></tr></thead>
        <tbody>{rows}</tbody></table>
    }
    .into_any()
}

pub fn database_detail(ctx: &PageCtx, vm: DatabaseDetailVm) -> String {
    let c = ctx.csrf.clone();
    let base = format!("/databases/{}", vm.id);
    let health = vm.health.clone().unwrap_or_else(|| "unknown".into());
    let conn = vm.connection.clone().map(|k| {
        view! {
            <div class="card"><h2>"Connection"</h2>
                <dl class="kv">
                    <dt>"From apps in this project"</dt><dd><details><summary class="mono">{format!("{}:{}", vm.host, vm.port)}</summary><span class="mono">{k.internal_url.clone()}</span></details></dd>
                    {k.external_url.clone().map(|u| view! { <dt>"External"</dt><dd><details><summary>"show"</summary><span class="mono">{u}</span></details></dd> })}
                    <dt>"User"</dt><dd class="mono">{k.username.clone()}</dd>
                    <dt>"Password"</dt><dd><details><summary>"show"</summary><span class="mono">{k.password.clone()}</span></details></dd>
                    <dt>"Admin password"</dt><dd><details><summary>"show"</summary><span class="mono">{k.root_password.clone()}</span></details></dd>
                </dl>
                <p class="muted">"Add the URL to an application as a secret environment variable, for example DATABASE_URL."</p>
            </div>
        }
    });
    let actions = vm.can_write.then(|| {
        let (c1, c2, c3) = (c.clone(), c.clone(), c.clone());
        let start = format!("{base}/actions/start");
        let stop = format!("{base}/actions/stop");
        let backup = format!("{base}/backup");
        view! {
            <div class="form-row">
                <form class="inline" method="post" action=backup><input type="hidden" name="_csrf" value=c1/><button class="btn" type="submit">"Back up now"</button></form>
                <form class="inline" method="post" action=start><input type="hidden" name="_csrf" value=c2/><button class="btn ghost" type="submit">"Start"</button></form>
                <form class="inline" method="post" action=stop><input type="hidden" name="_csrf" value=c3/><button class="btn ghost" type="submit">"Stop"</button></form>
            </div>
        }
    });
    let settings = vm.can_write.then(|| {
        let c = c.clone();
        let action = format!("{base}/settings");
        let dests = vm.destinations.clone();
        let sel = vm.backup_destination_id.clone().unwrap_or_default();
        let port_field = if vm.can_admin {
            view! { <div class="field"><label>"External port (empty: private)"</label><input name="public_port" type="number" min="1024" max="65535" value=vm.public_port.map(|p| p.to_string()).unwrap_or_default()/></div> }.into_any()
        } else {
            view! { <input type="hidden" name="public_port" value=vm.public_port.map(|p| p.to_string()).unwrap_or_default()/> }.into_any()
        };
        view! {
            <div class="card"><h2>"Settings and backups"</h2>
                <form method="post" action=action class="form-row">
                    <input type="hidden" name="_csrf" value=c/>
                    <div class="field"><label>"Version"</label><input name="version" required value=vm.version.clone()/></div>
                    <div class="field"><label>"Memory limit MiB"</label><input name="memory_limit_mb" type="number" min="64" value=vm.memory_limit_mb.map(|m| m.to_string()).unwrap_or_default()/></div>
                    <div class="field"><label>"CPU limit (millicores)"</label><input name="cpu_limit_millis" type="number" min="10" value=vm.cpu_limit_millis.map(|m| m.to_string()).unwrap_or_default()/></div>
                    {port_field}
                    <div class="field"><label>"Back up every (hours, empty: off)"</label><input name="backup_interval_hours" type="number" min="1" max="720" value=vm.backup_interval_hours.map(|h| h.to_string()).unwrap_or_default()/></div>
                    <div class="field"><label>"Keep backups"</label><input name="backup_retention" type="number" min="1" max="365" value=vm.backup_retention.to_string()/></div>
                    <div class="field"><label>"Offsite copy"</label>
                        <select name="backup_destination_id"><option value="">"none (this server only)"</option>
                        {dests.into_iter().map(|(id, n)| { let s = id == sel; view! { <option value=id selected=s>{n}</option> } }).collect_view()}</select></div>
                    <button class="btn" type="submit">"Save"</button>
                </form>
                <p class="muted">"Changing the version, limits or port re-creates the container (a short interruption); data stays in its volume. Major-version upgrades need the engine's own upgrade procedure: back up first."</p>
            </div>
        }
    });
    let danger = vm.can_admin.then(|| {
        let c = c.clone();
        let action = format!("{base}/delete");
        view! {
            <div class="card danger-zone"><h2>"Danger zone"</h2>
                <p class="muted">"Deleting removes the container. The data volume is kept unless you also tick “delete data”. Backups are always kept."</p>
                <form method="post" action=action class="form-row">
                    <input type="hidden" name="_csrf" value=c/>
                    <div class="field"><label>"Type the database name to confirm"</label><input name="confirm" required/></div>
                    <label class="check"><input type="checkbox" name="purge" value="1"/>"delete data (volume)"</label>
                    <button class="btn danger" type="submit">"Delete database"</button>
                </form>
            </div>
        }
    });
    let backups = backup_table(vm.backups, &c, vm.can_write, vm.can_admin, true);
    let title = vm.name.clone();
    layout(
        ctx,
        &title,
        view! {
            <div class="card">
                <dl class="kv">
                    <dt>"Engine"</dt><dd>{vm.engine_label.clone()}" "{vm.version.clone()}</dd>
                    <dt>"Project"</dt><dd>{vm.project.clone()}</dd>
                    <dt>"Status"</dt><dd><span class=status_class(&vm.status)>{vm.status.clone()}</span>" "<span class=status_class(&health)>{health.clone()}</span></dd>
                    {vm.status_message.clone().map(|m| view! { <dt>"Last event"</dt><dd>{m}</dd> })}
                    <dt>"Database"</dt><dd class="mono">{if vm.engine == "redis" || vm.engine == "valkey" { "—".to_string() } else { vm.db_name.clone() }}</dd>
                    <dt>"Access"</dt><dd>{match vm.public_port { Some(p) => format!("private network and public port {p}"), None => "private network only".into() }}</dd>
                </dl>
                {actions}
            </div>
            {conn}
            <div class="card"><h2>"Backups"</h2>{backups}</div>
            {settings}
            {danger}
        },
    )
}

#[derive(Clone, Debug)]
pub struct DestinationRow {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
}

#[derive(Clone, Debug)]
pub struct BackupsVm {
    pub control_plane: Vec<BackupRow>,
    pub databases: Vec<BackupRow>,
    pub destinations: Vec<DestinationRow>,
    pub interval_hours: Option<i64>,
    pub retention: i64,
    pub destination_id: Option<String>,
    pub backups_dir: String,
    pub can_write: bool,
    pub can_admin: bool,
}

pub fn backups(ctx: &PageCtx, vm: BackupsVm) -> String {
    let c = ctx.csrf.clone();
    let cp = backup_table(vm.control_plane, &c, vm.can_write, vm.can_admin, false);
    let dbs = backup_table(vm.databases, &c, vm.can_write, vm.can_admin, true);
    let dest_rows = vm
        .destinations
        .iter()
        .cloned()
        .map(|d| {
            let del = format!("/backups/destinations/{}/delete", d.id);
            let c = c.clone();
            view! {
                <tr><td>{d.name}</td><td class="mono">{d.endpoint}</td><td class="mono">{format!("{}/{}", d.bucket, d.prefix)}</td>
                <td>{vm.can_admin.then(|| view! { <form class="inline" method="post" action=del><input type="hidden" name="_csrf" value=c/><button class="btn ghost small" type="submit">"Remove"</button></form> })}</td></tr>
            }
        })
        .collect_view();
    let admin = vm.can_admin.then(|| {
        let (c1, c2, c3) = (c.clone(), c.clone(), c.clone());
        let sel = vm.destination_id.clone().unwrap_or_default();
        let dests: Vec<Choice> = vm
            .destinations
            .iter()
            .map(|d| (d.id.clone(), d.name.clone()))
            .collect();
        view! {
            <div class="card"><h2>"Control-plane backups"</h2>
                <form class="inline" method="post" action="/backups/control-plane"><input type="hidden" name="_csrf" value=c1/><button class="btn" type="submit">"Back up now"</button></form>
                <form method="post" action="/backups/settings" class="form-row" style="margin-top:12px">
                    <input type="hidden" name="_csrf" value=c2/>
                    <div class="field"><label>"Back up every (hours, empty: off)"</label><input name="interval_hours" type="number" min="1" max="720" value=vm.interval_hours.map(|h| h.to_string()).unwrap_or_default()/></div>
                    <div class="field"><label>"Keep backups"</label><input name="retention" type="number" min="1" max="365" value=vm.retention.to_string()/></div>
                    <div class="field"><label>"Offsite copy"</label>
                        <select name="destination_id"><option value="">"none (this server only)"</option>
                        {dests.into_iter().map(|(id, n)| { let s = id == sel; view! { <option value=id selected=s>{n}</option> } }).collect_view()}</select></div>
                    <button class="btn" type="submit">"Save schedule"</button>
                </form>
                <p class="muted">"Includes the SQLite database (applications, domains, certificates, encrypted secrets) and the configuration. Files are encrypted with this server's master key and stored in "<span class="mono">{vm.backups_dir.clone()}</span>". Keep a copy of the master key elsewhere, or make portable backups with "<span class="mono">"ambideploy backup --passphrase-file"</span>". Restore with "<span class="mono">"ambideploy restore"</span>"."</p>
            </div>
            <div class="card"><h2>"Add offsite storage (S3-compatible)"</h2>
                <form method="post" action="/backups/destinations" class="form-row">
                    <input type="hidden" name="_csrf" value=c3/>
                    <div class="field"><label>"Name"</label><input name="name" required placeholder="offsite"/></div>
                    <div class="field"><label>"Endpoint"</label><input name="endpoint" required placeholder="https://s3.eu-central-1.amazonaws.com"/></div>
                    <div class="field"><label>"Region"</label><input name="region" required placeholder="eu-central-1 (R2: auto)"/></div>
                    <div class="field"><label>"Bucket"</label><input name="bucket" required/></div>
                    <div class="field"><label>"Prefix"</label><input name="prefix" placeholder="ambideploy/server1"/></div>
                    <div class="field"><label>"Access key"</label><input name="access_key" required autocomplete="off"/></div>
                    <div class="field"><label>"Secret key"</label><input name="secret_key" type="password" required autocomplete="off"/></div>
                    <label class="check"><input type="checkbox" name="path_style" value="1" checked/>"path-style URLs"</label>
                    <button class="btn" type="submit">"Check and save"</button>
                </form>
                <p class="muted">"The credentials are checked by writing, reading and deleting a small test object. Backups are encrypted before upload."</p>
            </div>
        }
    });
    layout(
        ctx,
        "Backups",
        view! {
            {admin}
            <div class="card"><h2>"Control plane"</h2>{cp}</div>
            <div class="card"><h2>"Databases"</h2>{dbs}
                <p class="muted">"Database backups are configured on each database's page."</p></div>
            <div class="card"><h2>"Offsite storage"</h2>
                <table><thead><tr><th>"Name"</th><th>"Endpoint"</th><th>"Bucket/prefix"</th><th></th></tr></thead><tbody>{dest_rows}</tbody></table>
            </div>
        },
    )
}
