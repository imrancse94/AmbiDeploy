//! Per-domain routing settings: maintenance, limits, IP rules and headers.

use leptos::prelude::*;

use crate::{PageCtx, layout};

#[derive(Clone, Debug, Default)]
pub struct DomainSettingsVm {
    pub id: String,
    pub domain: String,
    pub path_prefix: String,
    pub app_id: String,
    pub app_name: String,
    pub ssl_enabled: bool,
    pub websocket_enabled: bool,
    pub maintenance: bool,
    pub priority: i64,
    /// Route body limit in MiB; `None` uses the proxy default.
    pub max_body_mb: Option<u64>,
    pub default_body_mb: u64,
    pub rate_rps: Option<u32>,
    pub rate_burst: Option<u32>,
    /// Proxy-wide default rate, for the hint (`rps/burst`).
    pub default_rate: Option<(u32, u32)>,
    /// One entry per line.
    pub ip_allow: String,
    pub ip_deny: String,
    /// `Name: value` per line.
    pub request_set: String,
    pub request_remove: String,
    pub response_set: String,
    pub response_remove: String,
    pub can_write: bool,
}

pub fn domain_settings(ctx: &PageCtx, vm: DomainSettingsVm) -> String {
    let c = ctx.csrf.clone();
    let action = format!("/domains/{}/settings", vm.id);
    let app = format!("/apps/{}", vm.app_id);
    let w = vm.can_write;
    let default_rate = match vm.default_rate {
        Some((r, b)) => format!("Empty: the proxy default ({r}/s, burst {b})."),
        None => "Empty: no limit (the proxy has no default rate).".into(),
    };
    let body_hint = format!("Empty: the proxy default ({} MiB).", vm.default_body_mb);
    let title = format!(
        "{}{}",
        vm.domain,
        if vm.path_prefix == "/" {
            ""
        } else {
            &vm.path_prefix
        }
    );
    let scheme = if vm.ssl_enabled { "HTTPS" } else { "HTTP only" };
    let body = view! {
        <div class="card">
            <dl class="kv">
                <dt>"Application"</dt><dd><a href=app>{vm.app_name.clone()}</a></dd>
                <dt>"Serving"</dt><dd>{scheme}" · HTTPS and redirects are changed on the application page"</dd>
            </dl>
        </div>
        <form method="post" action=action>
            <input type="hidden" name="_csrf" value=c/>
            <fieldset disabled=!w>
            <div class="card"><h2>"Routing"</h2>
                <div class="form-row">
                    <div class="field"><label><input type="checkbox" name="maintenance" value="1" checked=vm.maintenance/>" Maintenance mode (answer 503 with the maintenance page)"</label></div>
                    <div class="field"><label><input type="checkbox" name="websocket_enabled" value="1" checked=vm.websocket_enabled/>" Allow WebSocket upgrades"</label></div>
                </div>
                <div class="form-row">
                    <div class="field"><label>"Priority (higher wins on equal paths)"</label><input name="priority" type="number" min="-1000" max="1000" value=vm.priority.to_string()/></div>
                    <div class="field"><label>"Request body limit (MiB)"</label><input name="max_body_mb" type="number" min="1" max="16384" value=vm.max_body_mb.map(|m| m.to_string()).unwrap_or_default()/><small class="muted">{body_hint}</small></div>
                </div>
            </div>
            <div class="card"><h2>"Rate limit per client"</h2>
                <div class="form-row">
                    <div class="field"><label>"Requests per second"</label><input name="rate_rps" type="number" min="1" max="100000" value=vm.rate_rps.map(|m| m.to_string()).unwrap_or_default()/></div>
                    <div class="field"><label>"Burst"</label><input name="rate_burst" type="number" min="1" max="100000" value=vm.rate_burst.map(|m| m.to_string()).unwrap_or_default()/></div>
                </div>
                <p class="muted">{default_rate}" Clients over the limit get 429 with Retry-After. IPv6 clients are counted per /64. Behind a CDN, list it in proxy.trusted_proxies so the real client address is used."</p>
            </div>
            <div class="card"><h2>"IP rules"</h2>
                <div class="form-row">
                    <div class="field wide"><label>"Allow only (IP or CIDR per line; empty: everyone)"</label><textarea class="pem" name="ip_allow" rows="4" placeholder="203.0.113.0/24">{vm.ip_allow.clone()}</textarea></div>
                    <div class="field wide"><label>"Deny (checked first)"</label><textarea class="pem" name="ip_deny" rows="4" placeholder="198.51.100.7">{vm.ip_deny.clone()}</textarea></div>
                </div>
                <p class="muted">"Refused clients get 403. ACME HTTP-01 challenges are answered before these rules, so certificates keep renewing."</p>
            </div>
            <div class="card"><h2>"Headers"</h2>
                <div class="form-row">
                    <div class="field wide"><label>"Set on requests to the application (Name: value per line)"</label><textarea class="pem" name="request_set" rows="3">{vm.request_set.clone()}</textarea></div>
                    <div class="field wide"><label>"Remove from requests (name per line)"</label><textarea class="pem" name="request_remove" rows="3">{vm.request_remove.clone()}</textarea></div>
                </div>
                <div class="form-row">
                    <div class="field wide"><label>"Set on responses (Name: value per line)"</label><textarea class="pem" name="response_set" rows="3" placeholder="Strict-Transport-Security: max-age=31536000">{vm.response_set.clone()}</textarea></div>
                    <div class="field wide"><label>"Remove from responses (name per line)"</label><textarea class="pem" name="response_remove" rows="3" placeholder="X-Powered-By">{vm.response_remove.clone()}</textarea></div>
                </div>
                <p class="muted">"Framing, hop-by-hop and forwarding headers (Host, Content-Length, X-Forwarded-*, ...) are managed by the proxy and cannot be changed here."</p>
            </div>
            </fieldset>
            {w.then(|| view! { <button class="btn" type="submit">"Save and apply"</button> })}
        </form>
    };
    layout(ctx, &title, body)
}
