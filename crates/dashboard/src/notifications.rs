//! Notifications page (administrators).

use leptos::prelude::*;

use crate::{PageCtx, layout};

pub struct ChannelRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub events: String,
    pub last_error: String,
}

pub fn notifications(
    ctx: &PageCtx,
    rows: Vec<ChannelRow>,
    events: &[(&'static str, &'static str)],
) -> String {
    let list = rows
        .into_iter()
        .map(|r| {
            let hidden = {
                let csrf = ctx.csrf.clone();
                move || view! { <input type="hidden" name="_csrf" value=csrf.clone()/> }
            };
            view! {
                <tr>
                    <td>{r.name}</td>
                    <td>{r.kind}</td>
                    <td class="muted">{r.events.replace(',', ", ")}</td>
                    <td class="muted">{r.last_error}</td>
                    <td>
                        <form class="inline" method="post" action=format!("/notifications/{}/test", r.id)>
                            {hidden()}
                            <button class="btn small" type="submit">"Send test"</button>
                        </form>
                        <form class="inline" method="post" action=format!("/notifications/{}/delete", r.id)>
                            {hidden()}
                            <button class="btn danger small" type="submit">"Delete"</button>
                        </form>
                    </td>
                </tr>
            }
        })
        .collect_view();
    let boxes = events
        .iter()
        .map(|(key, label)| {
            let checked = *key != "deployment_succeeded";
            view! { <label><input type="checkbox" name=*key value="on" checked=checked/> {*label}</label> }
        })
        .collect_view();
    let csrf = ctx.csrf.clone();
    layout(
        ctx,
        "Notifications",
        view! {
            <div class="card">
                <table>
                    <thead><tr><th>"Name"</th><th>"Type"</th><th>"Events"</th><th>"Last error"</th><th></th></tr></thead>
                    <tbody>{list}</tbody>
                </table>
            </div>
            <div class="card">
                <h2>"Add channel"</h2>
                <p class="muted">"Messages name the application or domain and may include an error line. Send them only to places you trust."</p>
                <form method="post" action="/notifications">
                    <input type="hidden" name="_csrf" value=csrf/>
                    <div class="field"><label>"Name"</label><input name="name" maxlength="64" required/></div>
                    <div class="field"><label>"Type"</label><select name="kind">
                        <option value="slack">"Slack incoming webhook"</option>
                        <option value="discord">"Discord webhook"</option>
                        <option value="telegram">"Telegram bot"</option>
                        <option value="webhook">"Generic webhook (JSON)"</option>
                    </select></div>
                    <div class="field"><label>"Webhook URL (not for Telegram)"</label><input name="url" type="password" autocomplete="off"/></div>
                    <div class="field"><label>"Signing secret (generic webhook, optional)"</label><input name="secret" type="password" autocomplete="off"/></div>
                    <div class="field"><label>"Telegram bot token"</label><input name="telegram_token" type="password" autocomplete="off"/></div>
                    <div class="field"><label>"Telegram chat id"</label><input name="telegram_chat_id" autocomplete="off"/></div>
                    <div class="field">{boxes}</div>
                    <button class="btn" type="submit">"Add"</button>
                </form>
            </div>
        },
    )
}
