//! The Notifications page.

use std::collections::HashMap;

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use ambideploy_dashboard::notifications::{self as view, ChannelRow};

use crate::auth::UiUser;
use crate::notifications::{self, ChannelInput, EVENTS};
use crate::state::AppState;
use crate::ui::{CsrfOnly, ctx, done, page};

const PAGE: &str = "/notifications";

async fn show(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let list = match notifications::list(&st, &u).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let rows = list
        .into_iter()
        .map(|c| ChannelRow {
            id: c.id,
            name: c.name,
            kind: c.kind,
            events: c.events,
            last_error: c.last_error.unwrap_or_default(),
        })
        .collect();
    page(
        view::notifications(&ctx(&u, "notifications", &headers), rows, EVENTS),
        &headers,
    )
}

async fn create(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(mut f): Form<HashMap<String, String>>,
) -> Response {
    let res = async {
        let mut take = |k: &str| f.remove(k).unwrap_or_default();
        u.check_csrf(&take("_csrf"))?;
        let input = ChannelInput {
            name: take("name"),
            kind: take("kind"),
            url: take("url"),
            secret: take("secret"),
            telegram_token: take("telegram_token"),
            telegram_chat_id: take("telegram_chat_id"),
            events: EVENTS
                .iter()
                .filter(|(k, _)| !take(k).is_empty())
                .map(|(k, _)| k.to_string())
                .collect(),
        };
        notifications::create(&st, &u, input).await?;
        Ok("Channel added. Send a test to check it.".to_string())
    }
    .await;
    done(PAGE, res)
}

async fn test(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        notifications::test(&st, &u, &id).await?;
        Ok("Test sent.".to_string())
    }
    .await;
    done(PAGE, res)
}

async fn delete(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        notifications::delete(&st, &u, &id).await?;
        Ok("Channel deleted.".to_string())
    }
    .await;
    done(PAGE, res)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(PAGE, get(show).post(create))
        .route("/notifications/{id}/test", post(test))
        .route("/notifications/{id}/delete", post(delete))
}
