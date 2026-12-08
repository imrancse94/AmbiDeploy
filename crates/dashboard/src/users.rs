//! Users page.

use leptos::prelude::*;

use crate::{PageCtx, layout};

pub struct UserRow {
    pub id: String,
    pub username: String,
    pub role: String,
    pub disabled: bool,
    pub two_factor: bool,
    pub is_self: bool,
}

fn assignable(actor: &str) -> &'static [&'static str] {
    match actor {
        "owner" => &["admin", "developer", "viewer"],
        _ => &["developer", "viewer"],
    }
}

fn role_options(actor: &str, current: &str) -> impl IntoView + use<> {
    let current = current.to_string();
    assignable(actor)
        .iter()
        .map(|r| view! { <option value=*r selected=*r == current>{*r}</option> })
        .collect_view()
}

fn row(actor: &str, csrf: &str, u: UserRow) -> impl IntoView + use<> {
    let hidden = {
        let csrf = csrf.to_string();
        move || view! { <input type="hidden" name="_csrf" value=csrf.clone()/> }
    };
    // Only accounts this user may manage get controls.
    let editable = !u.is_self && assignable(actor).contains(&u.role.as_str());
    let actions = editable.then(|| {
        let base = format!("/users/{}", u.id);
        let reset_2fa = u.two_factor.then(|| {
            view! {
                <form method="post" action=format!("{base}/2fa/reset")>
                    {hidden()}
                    <button class="btn ghost small" type="submit">"Reset 2FA"</button>
                </form>
            }
        });
        view! {
            <form method="post" action=base.clone()>
                {hidden()}
                <select name="role">{role_options(actor, &u.role)}</select>
                <button class="btn small" type="submit">"Set role"</button>
            </form>
            <form method="post" action=format!("{base}/password")>
                {hidden()}
                <input name="password" type="password" autocomplete="new-password" placeholder="New password" minlength="12" required/>
                <button class="btn small" type="submit">"Set password"</button>
            </form>
            {reset_2fa}
            <form method="post" action=base.clone()>
                {hidden()}
                <input type="hidden" name="disabled" value=if u.disabled { "false" } else { "true" }/>
                <button class="btn danger small" type="submit">{if u.disabled { "Enable" } else { "Disable" }}</button>
            </form>
        }
    });
    view! {
        <tr>
            <td>{u.username}</td>
            <td>{u.role}</td>
            <td>{if u.disabled { "disabled" } else { "active" }}</td>
            <td>{if u.two_factor { "on" } else { "off" }}</td>
            <td>{actions}</td>
        </tr>
    }
}

pub fn users(ctx: &PageCtx, rows: Vec<UserRow>) -> String {
    let list = rows
        .into_iter()
        .map(|u| row(&ctx.role, &ctx.csrf, u))
        .collect_view();
    let csrf = ctx.csrf.clone();
    let roles = role_options(&ctx.role, "viewer");
    layout(
        ctx,
        "Users",
        view! {
            <div class="card">
                <p class="muted">"Roles apply to every project: developers can change and deploy applications, viewers can only read."</p>
                <table>
                    <thead><tr><th>"Username"</th><th>"Role"</th><th>"State"</th><th>"2FA"</th><th></th></tr></thead>
                    <tbody>{list}</tbody>
                </table>
            </div>
            <div class="card">
                <h2>"Add user"</h2>
                <form method="post" action="/users">
                    <input type="hidden" name="_csrf" value=csrf/>
                    <div class="field"><label>"Username"</label><input name="username" autocomplete="off" required/></div>
                    <div class="field"><label>"Password (at least 12 characters)"</label><input name="password" type="password" autocomplete="new-password" minlength="12" required/></div>
                    <div class="field"><label>"Role"</label><select name="role">{roles}</select></div>
                    <button class="btn" type="submit">"Create user"</button>
                </form>
            </div>
        },
    )
}
