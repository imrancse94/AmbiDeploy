//! The Users page (administrators).

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use ambideploy_dashboard::users::{self as view, UserRow};

use crate::auth::UiUser;
use crate::state::AppState;
use crate::ui::{CsrfOnly, ctx, done, page};
use crate::users;

const USERS: &str = "/users";

async fn show(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let list = match users::list(&st, &u).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let rows = list
        .into_iter()
        .map(|x| UserRow {
            is_self: x.id == u.user.id,
            two_factor: x.totp_secret_enc.is_some(),
            id: x.id,
            username: x.username,
            role: x.role,
            disabled: x.disabled,
        })
        .collect();
    page(view::users(&ctx(&u, "users", &headers), rows), &headers)
}

#[derive(Deserialize)]
struct NewUser {
    #[serde(rename = "_csrf")]
    csrf: String,
    username: String,
    password: String,
    role: String,
}

async fn create(State(st): State<AppState>, UiUser(u): UiUser, Form(f): Form<NewUser>) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        let x = users::create(&st, &u, &f.username, &f.password, &f.role).await?;
        Ok(format!("User {} created.", x.username))
    }
    .await;
    done(USERS, res)
}

#[derive(Deserialize)]
struct Change {
    #[serde(rename = "_csrf")]
    csrf: String,
    role: Option<String>,
    disabled: Option<bool>,
}

async fn update(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<Change>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        users::update(&st, &u, &id, f.role.as_deref(), f.disabled).await?;
        Ok("User updated.".to_string())
    }
    .await;
    done(USERS, res)
}

#[derive(Deserialize)]
struct Password {
    #[serde(rename = "_csrf")]
    csrf: String,
    password: String,
}

async fn password(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<Password>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        users::reset_password(&st, &u, &id, &f.password).await?;
        Ok("Password set; their sessions and API tokens are revoked.".to_string())
    }
    .await;
    done(USERS, res)
}

async fn two_factor(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        users::reset_two_factor(&st, &u, &id).await?;
        Ok("Two-factor authentication is off for that user.".to_string())
    }
    .await;
    done(USERS, res)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(USERS, get(show).post(create))
        .route("/users/{id}", post(update))
        .route("/users/{id}/password", post(password))
        .route("/users/{id}/2fa/reset", post(two_factor))
}
