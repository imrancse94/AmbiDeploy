//! Servers page (administrators).

use leptos::prelude::*;

use crate::{PageCtx, fmt_time, layout};

pub struct ServerRow {
    pub id: String,
    pub name: String,
    pub state: String,
    pub last_seen_at: Option<i64>,
    /// Version, platform and load, as reported by the agent.
    pub summary: String,
}

pub fn servers(ctx: &PageCtx, rows: Vec<ServerRow>) -> String {
    let list = rows
        .into_iter()
        .map(|r| {
            let csrf = ctx.csrf.clone();
            view! {
                <tr>
                    <td>{r.name}</td>
                    <td>{r.state}</td>
                    <td class="muted">{r.last_seen_at.map(fmt_time).unwrap_or_else(|| "never".into())}</td>
                    <td class="muted">{r.summary}</td>
                    <td>
                        <form method="post" action=format!("/servers/{}/delete", r.id)>
                            <input type="hidden" name="_csrf" value=csrf/>
                            <button class="btn danger small" type="submit">"Remove"</button>
                        </form>
                    </td>
                </tr>
            }
        })
        .collect_view();
    let csrf = ctx.csrf.clone();
    layout(
        ctx,
        "Servers",
        view! {
            <div class="card">
                <p class="muted">"Image applications can run on a joined server whose agent was started with --docker. For their domains, point DNS at that server and run its proxy (see the agents documentation)."</p>
                <table>
                    <thead><tr><th>"Name"</th><th>"State"</th><th>"Last seen"</th><th>"Reported"</th><th></th></tr></thead>
                    <tbody>{list}</tbody>
                </table>
            </div>
            <div class="card">
                <h2>"Add server"</h2>
                <form method="post" action="/servers">
                    <input type="hidden" name="_csrf" value=csrf/>
                    <div class="field"><label>"Name"</label><input name="name" required pattern="[a-z0-9-]{1,32}"/></div>
                    <button class="btn" type="submit">"Create join code"</button>
                </form>
            </div>
        },
    )
}

pub fn join_code(ctx: &PageCtx, code: String) -> String {
    layout(
        ctx,
        "Join code",
        view! {
            <div class="card">
                <h2>"Run this on the new server"</h2>
                <p>"The code works once, for 15 minutes, and is not shown again."</p>
                <pre><code>{format!("sudo ambideploy agent join {code}\nsudo ambideploy agent run --docker")}</code></pre>
                <p><a href="/servers">"Back to servers"</a></p>
            </div>
        },
    )
}
