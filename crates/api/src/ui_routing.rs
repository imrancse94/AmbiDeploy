//! Dashboard page for a domain's routing settings.

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use ambideploy_core::routing::{HeaderRules, HeaderValue, RateLimit, RoutePolicy};
use ambideploy_dashboard::routing::{DomainSettingsVm, domain_settings};

use crate::auth::UiUser;
use crate::error::ApiError;
use crate::service::{self, DomainUpdate};
use crate::state::AppState;
use crate::ui::{ctx, done, page};

const MIB: u64 = 1024 * 1024;

fn lines(s: &str) -> impl Iterator<Item = &str> {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// IP rules: one per line, commas also accepted.
pub(crate) fn parse_ip_list(s: &str) -> Vec<String> {
    lines(s)
        .flat_map(|l| l.split(','))
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

pub(crate) fn parse_header_set(s: &str) -> Result<Vec<HeaderValue>, ApiError> {
    lines(s)
        .map(|l| {
            let (n, v) = l
                .split_once(':')
                .ok_or_else(|| ApiError::BadRequest(format!("'{l}': expected 'Name: value'")))?;
            Ok(HeaderValue {
                name: n.trim().to_string(),
                value: v.trim().to_string(),
            })
        })
        .collect()
}

fn parse_names(s: &str) -> Vec<String> {
    lines(s).map(String::from).collect()
}

fn opt_u64(field: &str, s: &str) -> Result<Option<u64>, ApiError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    s.parse()
        .map(Some)
        .map_err(|_| ApiError::BadRequest(format!("{field} must be a whole number")))
}

#[derive(Deserialize)]
struct SettingsForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    maintenance: Option<String>,
    #[serde(default)]
    websocket_enabled: Option<String>,
    #[serde(default)]
    priority: String,
    #[serde(default)]
    max_body_mb: String,
    #[serde(default)]
    rate_rps: String,
    #[serde(default)]
    rate_burst: String,
    #[serde(default)]
    ip_allow: String,
    #[serde(default)]
    ip_deny: String,
    #[serde(default)]
    request_set: String,
    #[serde(default)]
    request_remove: String,
    #[serde(default)]
    response_set: String,
    #[serde(default)]
    response_remove: String,
}

fn form_to_update(f: SettingsForm) -> Result<DomainUpdate, ApiError> {
    let priority = opt_u64_signed(&f.priority)?;
    let max_body = opt_u64("Request body limit", &f.max_body_mb)?
        .map(|m| {
            m.checked_mul(MIB)
                .ok_or_else(|| ApiError::BadRequest("request body limit is too large".into()))
        })
        .transpose()?
        .unwrap_or(0);
    let rps = opt_u64("Requests per second", &f.rate_rps)?;
    let burst = opt_u64("Burst", &f.rate_burst)?;
    let to_u32 = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    let rate_limit = match (rps, burst) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err(ApiError::BadRequest(
                "set requests per second together with the burst".into(),
            ));
        }
        // Default burst: two seconds' worth.
        (Some(r), b) => Some(RateLimit {
            requests_per_second: to_u32(r),
            burst: to_u32(b.unwrap_or(r.saturating_mul(2))),
        }),
    };
    Ok(DomainUpdate {
        maintenance: Some(f.maintenance.as_deref() == Some("1")),
        websocket_enabled: Some(f.websocket_enabled.as_deref() == Some("1")),
        priority,
        max_body_bytes: Some(max_body),
        policy: Some(RoutePolicy {
            rate_limit,
            ip_allow: parse_ip_list(&f.ip_allow),
            ip_deny: parse_ip_list(&f.ip_deny),
            request_headers: HeaderRules {
                set: parse_header_set(&f.request_set)?,
                remove: parse_names(&f.request_remove),
            },
            response_headers: HeaderRules {
                set: parse_header_set(&f.response_set)?,
                remove: parse_names(&f.response_remove),
            },
        }),
        ..Default::default()
    })
}

fn opt_u64_signed(s: &str) -> Result<Option<i64>, ApiError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    s.parse()
        .map(Some)
        .map_err(|_| ApiError::BadRequest("priority must be a whole number".into()))
}

fn join_set(rules: &[HeaderValue]) -> String {
    rules
        .iter()
        .map(|h| format!("{}: {}", h.name, h.value))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn detail(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let c = ctx(&u, "domains", &headers);
    let Some(d) = st.db.get_domain(&id).await.ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            page(ambideploy_dashboard::pages::not_found(&c), &headers),
        )
            .into_response();
    };
    let app_name = st
        .db
        .get_application(&d.app_id)
        .await
        .ok()
        .flatten()
        .map(|a| a.name)
        .unwrap_or_default();
    let p = &d.policy;
    let proxy = &st.cfg.proxy;
    let vm = DomainSettingsVm {
        id: d.id.clone(),
        domain: d.domain.clone(),
        path_prefix: d.path_prefix.clone(),
        app_id: d.app_id.clone(),
        app_name,
        ssl_enabled: d.ssl_enabled,
        websocket_enabled: d.websocket_enabled,
        maintenance: d.maintenance,
        priority: d.priority,
        max_body_mb: d.max_body_bytes.map(|b| (b as u64).div_ceil(MIB)),
        default_body_mb: proxy.max_body_bytes.div_ceil(MIB),
        rate_rps: p.rate_limit.map(|r| r.requests_per_second),
        rate_burst: p.rate_limit.map(|r| r.burst),
        default_rate: proxy.rate_limit.map(|r| (r.requests_per_second, r.burst)),
        ip_allow: p.ip_allow.join("\n"),
        ip_deny: p.ip_deny.join("\n"),
        request_set: join_set(&p.request_headers.set),
        request_remove: p.request_headers.remove.join("\n"),
        response_set: join_set(&p.response_headers.set),
        response_remove: p.response_headers.remove.join("\n"),
        can_write: u.can_write(),
    };
    page(domain_settings(&c, vm), &headers)
}

async fn save(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<SettingsForm>,
) -> Response {
    let back = format!("/domains/{id}");
    let res = async {
        u.check_csrf(&f.csrf)?;
        let update = form_to_update(f)?;
        let d = service::update_domain(&st, &u, &id, update).await?;
        Ok(format!("{}: settings applied to the proxy.", d.domain))
    }
    .await;
    done(&back, res)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/domains/{id}", get(detail))
        .route("/domains/{id}/settings", post(save))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_parsing() {
        assert_eq!(
            parse_ip_list("10.0.0.0/8, 1.2.3.4\n# office\n\n2001:db8::/32"),
            vec!["10.0.0.0/8", "1.2.3.4", "2001:db8::/32"]
        );
        let h = parse_header_set("X-A: 1\nCache-Control: no-store, private").unwrap();
        assert_eq!(h[1].name, "Cache-Control");
        assert_eq!(h[1].value, "no-store, private");
        assert!(parse_header_set("no colon").is_err());
    }
}
