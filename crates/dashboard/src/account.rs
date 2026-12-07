//! Account page: two-factor authentication.

use leptos::prelude::*;
use qrcodegen::{QrCode, QrCodeEcc};

use crate::{PageCtx, layout};

pub struct Enrollment {
    pub uri: String,
    pub secret: String,
}

pub enum TwoFactorVm {
    Disabled,
    Enrolling(Enrollment),
    Enabled { recovery_left: i64 },
}

/// Inline SVG, so the secret never leaves the server in an image request.
fn qr(text: &str) -> Option<impl IntoView + use<>> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let size = qr.size();
    let mut path = String::new();
    for y in 0..size {
        for x in 0..size {
            if qr.get_module(x, y) {
                path.push_str(&format!("M{x} {y}h1v1h-1z"));
            }
        }
    }
    // Four modules of quiet zone, always dark on white so scanners read it.
    let view_box = format!("-4 -4 {} {}", size + 8, size + 8);
    Some(view! {
        <svg class="qr" viewBox=view_box width="220" height="220" role="img" aria-label="Enrollment QR code" shape-rendering="crispEdges">
            <rect x="-4" y="-4" width="100%" height="100%" fill="#fff"/>
            <path d=path fill="#000"/>
        </svg>
    })
}

fn password_field() -> impl IntoView {
    view! { <div class="field"><label>"Password"</label><input name="password" type="password" autocomplete="current-password" required/></div> }
}

fn code_field(label: &'static str) -> impl IntoView {
    view! { <div class="field"><label>{label}</label><input name="code" autocomplete="one-time-code" required/></div> }
}

pub fn account(ctx: &PageCtx, vm: TwoFactorVm) -> String {
    let csrf = ctx.csrf.clone();
    let hidden = move || view! { <input type="hidden" name="_csrf" value=csrf.clone()/> };
    let body = match vm {
        TwoFactorVm::Disabled => view! {
            <div class="card">
                <h2>"Two-factor authentication is off"</h2>
                <p class="muted">"Add a second step to sign-in with an authenticator app. Enter your password to start."</p>
                <form method="post" action="/account/2fa/start">
                    {hidden()}
                    {password_field()}
                    <button class="btn" type="submit">"Set up"</button>
                </form>
            </div>
        }
        .into_any(),
        TwoFactorVm::Enrolling(e) => view! {
            <div class="card">
                <h2>"Set up your authenticator app"</h2>
                <p>"Scan this code, or type the key in by hand."</p>
                {qr(&e.uri)}
                <p><code>{e.secret}</code></p>
                <form method="post" action="/account/2fa/enable">
                    {hidden()}
                    {code_field("6-digit code")}
                    <button class="btn" type="submit">"Turn on"</button>
                </form>
                <form method="post" action="/account/2fa/cancel">
                    {hidden()}
                    <button class="btn ghost small" type="submit">"Cancel"</button>
                </form>
            </div>
        }
        .into_any(),
        TwoFactorVm::Enabled { recovery_left } => view! {
            <div class="card">
                <h2>"Two-factor authentication is on"</h2>
                <p class="muted">{format!("{recovery_left} unused recovery codes.")}</p>
            </div>
            <div class="card">
                <h2>"New recovery codes"</h2>
                <p class="muted">"The old codes stop working."</p>
                <form method="post" action="/account/2fa/recovery">
                    {hidden()}
                    {password_field()}
                    {code_field("Authenticator or recovery code")}
                    <button class="btn" type="submit">"Generate"</button>
                </form>
            </div>
            <div class="card">
                <h2>"Turn off"</h2>
                <form method="post" action="/account/2fa/disable">
                    {hidden()}
                    {password_field()}
                    {code_field("Authenticator or recovery code")}
                    <button class="btn danger" type="submit">"Turn off two-factor authentication"</button>
                </form>
            </div>
        }
        .into_any(),
    };
    layout(ctx, "Account", body)
}

pub fn recovery_codes(ctx: &PageCtx, codes: Vec<String>) -> String {
    let items = codes
        .into_iter()
        .map(|c| view! { <li><code>{c}</code></li> })
        .collect_view();
    layout(
        ctx,
        "Recovery codes",
        view! {
            <div class="card">
                <h2>"Save these now"</h2>
                <p>"Each code signs you in once if you lose your authenticator. They are not shown again."</p>
                <ul>{items}</ul>
                <p><a href="/account">"I have saved them"</a></p>
            </div>
        },
    )
}
