//! The account page: two-factor authentication and API tokens.

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use ambideploy_dashboard::account::{self, Enrollment, TokenRow, TwoFactorVm};

use crate::auth::{AuthUser, UiUser};
use crate::error::ApiError;
use crate::state::AppState;
use crate::tokens;
use crate::two_factor;
use crate::ui::{CsrfOnly, ctx, done, page, redirect_with};
use crate::users;

const ACCOUNT: &str = "/account";

async fn show(State(st): State<AppState>, UiUser(u): UiUser, headers: HeaderMap) -> Response {
    let vm = match view_model(&st, &u).await {
        Ok(vm) => vm,
        Err(e) => return e.into_response(),
    };
    let rows = match tokens::list(&st, &u).await {
        Ok(list) => list
            .into_iter()
            .map(|t| TokenRow {
                id: t.id,
                username: t.username,
                name: t.name,
                created_at: t.created_at,
                expires_at: t.expires_at,
                last_used_at: t.last_used_at,
            })
            .collect(),
        Err(e) => return e.into_response(),
    };
    page(
        account::account(&ctx(&u, "account", &headers), vm, rows),
        &headers,
    )
}

#[derive(Deserialize)]
struct NewToken {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    #[serde(default)]
    days: String,
}

async fn create_token(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    headers: HeaderMap,
    Form(f): Form<NewToken>,
) -> Response {
    if u.check_csrf(&f.csrf).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let days = match f.days.trim() {
        "" => None,
        d => match d.parse::<i64>() {
            Ok(d) if d > 0 => Some(d),
            _ => return redirect_with(ACCOUNT, false, "Days must be a positive number."),
        },
    };
    match tokens::create(&st, &u, &f.name, days).await {
        Ok(t) => page(
            account::new_token(&ctx(&u, "account", &headers), t.token),
            &headers,
        ),
        Err(e) => redirect_with(ACCOUNT, false, &e.to_string()),
    }
}

async fn revoke_token(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Path(id): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        tokens::revoke(&st, &u, &id).await?;
        Ok("Token revoked.".to_string())
    }
    .await;
    done(ACCOUNT, res)
}

async fn view_model(st: &AppState, u: &AuthUser) -> Result<TwoFactorVm, ApiError> {
    Ok(if u.user.totp_secret_enc.is_some() {
        TwoFactorVm::Enabled {
            recovery_left: st.db.count_recovery_codes(&u.user.id).await?,
        }
    } else {
        match two_factor::pending(st, &u.user).await? {
            Some((uri, secret)) => TwoFactorVm::Enrolling(Enrollment { uri, secret }),
            None => TwoFactorVm::Disabled,
        }
    })
}

#[derive(Deserialize)]
struct Confirm {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

async fn start(State(st): State<AppState>, UiUser(u): UiUser, Form(f): Form<Confirm>) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        two_factor::start(&st, &u, &f.password).await?;
        Ok("Scan the code, then enter the 6-digit number to finish.".to_string())
    }
    .await;
    done(ACCOUNT, res)
}

#[derive(Deserialize)]
struct NewPassword {
    #[serde(rename = "_csrf")]
    csrf: String,
    current: String,
    new: String,
}

async fn password(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<NewPassword>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        users::change_own_password(&st, &u, &f.current, &f.new).await?;
        Ok("Password changed; other sessions are signed out.".to_string())
    }
    .await;
    done(ACCOUNT, res)
}

async fn cancel(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<CsrfOnly>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        st.db.set_totp_pending(&u.user.id, None).await?;
        Ok("Enrollment cancelled.".to_string())
    }
    .await;
    done(ACCOUNT, res)
}

/// Recovery codes are shown in the response itself, exactly once.
fn codes_page(u: &AuthUser, headers: &HeaderMap, codes: Vec<String>) -> Response {
    page(
        account::recovery_codes(&ctx(u, "account", headers), codes),
        headers,
    )
}

async fn enable(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    headers: HeaderMap,
    Form(f): Form<Confirm>,
) -> Response {
    if u.check_csrf(&f.csrf).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match two_factor::enable(&st, &u, &f.code).await {
        Ok(codes) => codes_page(&u, &headers, codes),
        Err(e) => redirect_with(ACCOUNT, false, &e.to_string()),
    }
}

async fn regenerate(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    headers: HeaderMap,
    Form(f): Form<Confirm>,
) -> Response {
    if u.check_csrf(&f.csrf).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match two_factor::regenerate(&st, &u, &f.password, &f.code).await {
        Ok(codes) => codes_page(&u, &headers, codes),
        Err(e) => redirect_with(ACCOUNT, false, &e.to_string()),
    }
}

async fn disable(
    State(st): State<AppState>,
    UiUser(u): UiUser,
    Form(f): Form<Confirm>,
) -> Response {
    let res = async {
        u.check_csrf(&f.csrf)?;
        two_factor::disable(&st, &u, &f.password, &f.code).await?;
        Ok("Two-factor authentication is off.".to_string())
    }
    .await;
    done(ACCOUNT, res)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(ACCOUNT, get(show))
        .route("/account/password", post(password))
        .route("/account/tokens", post(create_token))
        .route("/account/tokens/{id}/revoke", post(revoke_token))
        .route("/account/2fa/start", post(start))
        .route("/account/2fa/cancel", post(cancel))
        .route("/account/2fa/enable", post(enable))
        .route("/account/2fa/recovery", post(regenerate))
        .route("/account/2fa/disable", post(disable))
}
