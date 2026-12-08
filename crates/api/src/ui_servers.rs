//! The Servers page.

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use ambideploy_dashboard::servers::{self as view, ServerRow};

use crate::agents::{self, Heartbeat, OFFLINE_AFTER_SECS};
use crate::auth::UiUser;
use crate::state::AppState;
use crate::ui::{CsrfOnly, ctx, done, page, redirect_with};

const PAGE: &str = "/servers";

async fn show(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let list = match agents::list(&st, &u).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let now = ambideploy_database::now();
    let rows = list
        .into_iter()
        .map(|s| {
            let state = match (s.cert_fingerprint.is_some(), s.last_seen_at) {
                (false, _) => "not joined",
                (true, Some(t)) if now - t < OFFLINE_AFTER_SECS => "online",
                _ => "offline",
            };
            let summary = s
                .info
                .as_deref()
                .and_then(|i| serde_json::from_str::<Heartbeat>(i).ok())
                .map(|h| {
                    format!(
                        "{} {}/{}, CPU {:.0}%, memory {} of {}",
                        h.version,
                        h.os,
                        h.arch,
                        h.cpu_percent,
                        ambideploy_dashboard::fmt_bytes(h.memory_used),
                        ambideploy_dashboard::fmt_bytes(h.memory_total),
                    )
                })
                .unwrap_or_default();
            ServerRow {
                id: s.id,
                name: s.name,
                state: state.into(),
                last_seen_at: s.last_seen_at,
                summary,
            }
        })
        .collect();
    page(view::servers(&ctx(&u, "servers", &headers), rows), &headers)
}

#[derive(Deserialize)]
struct NewServer {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
}

async fn add(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    headers: HeaderMap,
    Form(f): Form<NewServer>,
) -> Response {
    if u.check_csrf(&f.csrf).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match agents::add(&st, &u, &f.name).await {
        Ok((_, code)) => page(
            view::join_code(&ctx(&u, "servers", &headers), code),
            &headers,
        ),
        Err(e) => redirect_with(PAGE, false, &e.to_string()),
    }
}

async fn delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        agents::delete(&st, &u, &id).await?;
        Ok("Server removed; its certificate is no longer accepted.".to_string())
    }
    .await;
    done(PAGE, res)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(PAGE, get(show).post(add))
        .route("/servers/{id}/delete", post(delete))
}
