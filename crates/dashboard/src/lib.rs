//! Leptos server-rendered dashboard.
//!
//! Pages are rendered with Leptos SSR (`to_html`) from view models built by
//! the API crate from real backend data. Every form posts to a real handler;
//! there are no placeholder widgets. All dynamic text is HTML-escaped by
//! Leptos.

pub mod account;
pub mod data;
pub mod notifications;
pub mod pages;
pub mod routing;
pub mod servers;
pub mod updates;
pub mod users;

use leptos::prelude::*;

pub const CSS: &str = include_str!("../../../assets/app.css");

/// Per-request page context.
#[derive(Clone, Debug, Default)]
pub struct PageCtx {
    pub username: String,
    pub role: String,
    pub csrf: String,
    pub nav: &'static str,
    pub flash: Option<Flash>,
    /// A newer AmbiDeploy release to announce (administrators only).
    pub update: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Flash {
    pub ok: bool,
    pub message: String,
}

const NAV: &[(&str, &str, &str)] = &[
    ("overview", "/", "Overview"),
    ("projects", "/projects", "Projects"),
    ("apps", "/apps", "Applications"),
    ("deployments", "/deployments", "Deployments"),
    ("containers", "/containers", "Containers"),
    ("proxy", "/proxy", "Reverse Proxy"),
    ("domains", "/domains", "Domains"),
    ("certificates", "/certificates", "SSL Certificates"),
    ("databases", "/databases", "Databases"),
    ("backups", "/backups", "Backups"),
    ("registries", "/registries", "Registries"),
    ("audit", "/audit", "Audit Log"),
    ("servers", "/servers", "Servers"),
    ("notifications", "/notifications", "Notifications"),
    ("users", "/users", "Users"),
    ("updates", "/updates", "Updates"),
    ("account", "/account", "Account"),
];

/// Render a full authenticated page.
pub fn layout(ctx: &PageCtx, title: &str, body: impl IntoView + 'static) -> String {
    let nav = NAV
        .iter()
        .filter(|(key, ..)| {
            matches!(ctx.role.as_str(), "owner" | "admin")
                || !matches!(
                    *key,
                    "users" | "servers" | "notifications" | "proxy" | "certificates" | "registries" | "audit" | "updates"
                )
        })
        .map(|(key, href, label)| {
            let active = *key == ctx.nav;
            view! { <a href=*href class=if active { "nav-item active" } else { "nav-item" }>{*label}</a> }
        })
        .collect_view();
    let flash = ctx.flash.clone().map(|f| {
        view! { <div class=if f.ok { "flash ok" } else { "flash err" } role="status">{f.message}</div> }
    });
    let update = ctx
        .update
        .clone()
        .filter(|_| ctx.nav != "updates")
        .map(|tag| {
            view! {
                <div class="flash update" role="status">
                    {format!("AmbiDeploy {tag} is available. ")}
                    <a href="/updates">"See the update"</a>
                </div>
            }
        });
    let user = ctx.username.clone();
    let role = ctx.role.clone();
    let csrf = ctx.csrf.clone();
    let title_s = format!("{title} · AmbiDeploy");
    let heading = title.to_string();
    let html = view! {
        <html lang="en">
            <head>
                <meta charset="utf-8"/>
                <meta name="viewport" content="width=device-width,initial-scale=1"/>
                <meta name="color-scheme" content="light dark"/>
                <title>{title_s}</title>
                <link rel="stylesheet" href="/assets/app.css"/>
            </head>
            <body>
                <aside class="sidebar">
                    <div class="brand"><span class="logo">"◆"</span>" AmbiDeploy"</div>
                    <nav>{nav}</nav>
                    <div class="sidebar-foot">
                        <div class="who">{user}<span class="badge">{role}</span></div>
                        <form method="post" action="/logout">
                            <input type="hidden" name="_csrf" value=csrf/>
                            <button class="btn ghost small" type="submit">"Sign out"</button>
                        </form>
                    </div>
                </aside>
                <main class="content">
                    <h1>{heading}</h1>
                    {update}
                    {flash}
                    {body}
                </main>
            </body>
        </html>
    };
    format!("<!DOCTYPE html>{}", html.to_html())
}

/// Render a standalone page (login, setup) without navigation.
pub fn bare(title: &str, body: impl IntoView + 'static) -> String {
    let title_s = format!("{title} · AmbiDeploy");
    let html = view! {
        <html lang="en">
            <head>
                <meta charset="utf-8"/>
                <meta name="viewport" content="width=device-width,initial-scale=1"/>
                <meta name="color-scheme" content="light dark"/>
                <title>{title_s}</title>
                <link rel="stylesheet" href="/assets/app.css"/>
            </head>
            <body class="bare">
                <main class="auth-card">
                    <div class="brand big"><span class="logo">"◆"</span>" AmbiDeploy"</div>
                    {body}
                </main>
            </body>
        </html>
    };
    format!("<!DOCTYPE html>{}", html.to_html())
}

/// `YYYY-MM-DD HH:MM UTC` from unix seconds (no external time crate).
pub fn fmt_time(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60
    )
}

pub fn fmt_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// CSS class for a deployment status pill.
pub fn status_class(status: &str) -> &'static str {
    match status {
        "SUCCESS" | "running" | "healthy" | "valid" => "pill ok",
        "failed" | "expired" => "pill err",
        "FAILED" | "exited" | "dead" | "unhealthy" => "pill err",
        "CANCELLED" | "ROLLED_BACK" | "stopped" | "removed" => "pill muted",
        _ => "pill warn",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format() {
        assert_eq!(fmt_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(fmt_time(1_765_000_000), "2025-12-06 05:46 UTC");
    }

    #[test]
    fn layout_escapes_user_content() {
        let ctx = PageCtx {
            username: "<img src=x>".into(),
            role: "owner".into(),
            csrf: "c\"sr<f".into(),
            nav: "overview",
            flash: Some(Flash {
                ok: false,
                message: "<script>alert(1)</script>".into(),
            }),
            update: None,
        };
        let html = layout(&ctx, "T", view! { <p>"x"</p> });
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("<img src=x>"));
        assert!(html.contains("nav-item active"));
    }

    #[test]
    fn update_banner_for_administrators_only() {
        let mut ctx = PageCtx {
            role: "owner".into(),
            nav: "overview",
            update: Some("v9.9.9".into()),
            ..Default::default()
        };
        let html = layout(&ctx, "T", view! { <p>"x"</p> });
        assert!(html.contains("AmbiDeploy v9.9.9 is available"));
        assert!(html.contains(r#"href="/updates""#));
        ctx.nav = "updates";
        assert!(!layout(&ctx, "T", view! { <p>"x"</p> }).contains("is available"));
        // Core only sets `update` for administrators.
        ctx.role = "viewer".into();
        ctx.update = None;
        ctx.nav = "overview";
        let html = layout(&ctx, "T", view! { <p>"x"</p> });
        assert!(
            !html.contains(r#"href="/updates""#),
            "no nav item for viewers"
        );
    }

    #[test]
    fn bytes() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
    }
}
