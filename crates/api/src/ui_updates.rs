//! The Updates page: AmbiDeploy's own version.

use axum::Form;
use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use ambideploy_dashboard::updates::{self as view, UpdatesView};

use crate::auth::UiUser;
use crate::state::AppState;
use crate::ui::{CsrfOnly, ctx, done, page};
use crate::updates;

const PAGE: &str = "/updates";

async fn show(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let o = match updates::overview(&st, &u).await {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    let v = UpdatesView {
        current: o.current,
        latest: o.latest,
        available: o.available,
        checked_at: o.checked_at,
        check_error: o.check_error,
        checks_enabled: o.checks_enabled,
        mode: o.mode.into(),
        auto: o.auto,
        in_progress: o.in_progress,
        last: o.last.map(|s| (s.state, s.from, s.to, s.message, s.at)),
        repository: o.repository,
    };
    page(view::updates(&ctx(&u, "updates", &headers), v), &headers)
}

async fn apply(State(st): State<AppState>, UiUser(u): UiUser, Form(f): Form<CsrfOnly>) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let tag = updates::apply(&st, &u).await?;
        Ok(format!(
            "Updating to {tag}. The dashboard restarts in a moment; reload this page in a minute or two."
        ))
    }
    .await;
    done(PAGE, res)
}

async fn check(State(st): State<AppState>, UiUser(u): UiUser, Form(f): Form<CsrfOnly>) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        Ok(match updates::check_now(&st, &u).await? {
            Some(t) if ambideploy_core::selfupdate::is_newer(&t, ambideploy_core::VERSION) => {
                format!("{t} is available.")
            }
            _ => "AmbiDeploy is up to date.".to_string(),
        })
    }
    .await;
    done(PAGE, res)
}

#[derive(Deserialize)]
struct AutoForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    enabled: String,
}

async fn auto(State(st): State<AppState>, UiUser(u): UiUser, Form(f): Form<AutoForm>) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let on = f.enabled == "true";
        updates::set_auto(&st, &u, on).await?;
        Ok(if on {
            "Automatic updates are on."
        } else {
            "Automatic updates are off."
        }
        .to_string())
    }
    .await;
    done(PAGE, res)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(PAGE, get(show))
        .route("/updates/apply", post(apply))
        .route("/updates/check", post(check))
        .route("/updates/auto", post(auto))
}
