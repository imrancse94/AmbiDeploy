//! AmbiDeploy updates page (administrators).

use leptos::prelude::*;

use crate::{PageCtx, fmt_time, layout};

pub struct UpdatesView {
    pub current: String,
    pub latest: Option<String>,
    pub available: bool,
    pub checked_at: Option<i64>,
    pub check_error: Option<String>,
    pub checks_enabled: bool,
    /// `ready`, `setup` or `compose`.
    pub mode: String,
    pub auto: bool,
    pub in_progress: bool,
    /// Last update run: state, from, to, message, time.
    pub last: Option<(String, String, String, String, i64)>,
    pub repository: String,
}

pub fn updates(ctx: &PageCtx, v: UpdatesView) -> String {
    let release_url = |t: &str| format!("https://github.com/{}/releases/tag/{t}", v.repository);
    let latest_line = match (&v.latest, v.checks_enabled) {
        (Some(t), _) => {
            let href = release_url(t);
            let t = t.clone();
            view! { <a href=href target="_blank" rel="noopener noreferrer">{t}</a> }.into_any()
        }
        (None, true) => view! { <span class="muted">"not checked yet"</span> }.into_any(),
        (None, false) => {
            view! { <span class="muted">"checks are off ([update] check = false)"</span> }
                .into_any()
        }
    };
    let checked = v.checked_at.map(fmt_time).unwrap_or_else(|| "never".into());
    let check_error = v
        .check_error
        .clone()
        .map(|e| view! { <p class="flash err">{format!("Last check failed: {e}")}</p> });

    let action = if v.in_progress {
        view! {
            <p class="flash ok">"An update is in progress. The dashboard restarts during it; reload this page in a minute or two."</p>
        }
        .into_any()
    } else if !v.available {
        view! { <p>"AmbiDeploy is up to date."</p> }.into_any()
    } else {
        let tag = v.latest.clone().unwrap_or_default();
        match v.mode.as_str() {
            "ready" => {
                let csrf = ctx.csrf.clone();
                view! {
                    <form method="post" action="/updates/apply">
                        <input type="hidden" name="_csrf" value=csrf/>
                        <p>"The update verifies the signed release, backs up the control plane, and restarts AmbiDeploy's services. Applications keep running; the dashboard is unavailable for about a minute. If the new version does not start, the previous one is restored."</p>
                        <button class="btn" type="submit">{format!("Update to {tag} now")}</button>
                    </form>
                }
                .into_any()
            }
            "setup" => view! {
                <p>"Updates from the dashboard are not set up on this server yet. Run once on the server:"</p>
                <pre><code>"sudo ambideploy update --refresh-units"</code></pre>
                <p>"Or update directly:"</p>
                <pre><code>{format!("sudo ambideploy update --version {tag}")}</code></pre>
            }
            .into_any(),
            _ => view! {
                <p>"This is a Docker Compose installation. Update it on the server:"</p>
                <pre><code>{format!("AMBIDEPLOY_IMAGE=ghcr.io/imrancse94/ambideploy:{tag} docker compose up -d")}</code></pre>
            }
            .into_any(),
        }
    };

    let last = v.last.clone().map(|(state, from, to, msg, at)| {
        let class = match state.as_str() {
            "succeeded" => "pill ok",
            "failed" => "pill err",
            _ => "pill warn",
        };
        let what = if to.is_empty() {
            String::new()
        } else {
            format!("{from} → {to}")
        };
        view! {
            <div class="card">
                <h2>"Last update"</h2>
                <p><span class=class>{state}</span>" "{what}" "<span class="muted">{fmt_time(at)}</span></p>
                <p class="muted">{msg}</p>
            </div>
        }
    });

    let csrf_check = ctx.csrf.clone();
    let csrf_auto = ctx.csrf.clone();
    let auto_form = (v.mode == "ready").then(|| {
        let auto = v.auto;
        view! {
            <div class="card">
                <h2>"Automatic updates"</h2>
                <p class="muted">"When on, a new release is installed soon after the twice-daily check finds it. A release that failed to install is not retried automatically."</p>
                <form method="post" action="/updates/auto">
                    <input type="hidden" name="_csrf" value=csrf_auto/>
                    <input type="hidden" name="enabled" value=if auto { "false" } else { "true" }/>
                    <p>{if auto { "Automatic updates are on." } else { "Automatic updates are off." }}</p>
                    <button class="btn ghost" type="submit">{if auto { "Turn off" } else { "Turn on" }}</button>
                </form>
            </div>
        }
    });

    layout(
        ctx,
        "Updates",
        view! {
            <div class="card">
                <table>
                    <tbody>
                        <tr><th>"Installed"</th><td>{format!("v{}", v.current)}</td></tr>
                        <tr><th>"Latest release"</th><td>{latest_line}</td></tr>
                        <tr><th>"Last checked"</th><td class="muted">{checked}</td></tr>
                    </tbody>
                </table>
                {check_error}
                {action}
                <form method="post" action="/updates/check">
                    <input type="hidden" name="_csrf" value=csrf_check/>
                    <button class="btn ghost small" type="submit">"Check now"</button>
                </form>
            </div>
            {last}
            {auto_form}
        },
    )
}
