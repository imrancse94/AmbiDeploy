//! Account administration, shared by the REST API and the dashboard.
//!
//! The owner manages every other account; administrators manage developers
//! and viewers. Nobody changes their own role or disables themselves, so the
//! owner can never be locked out.

use ambideploy_database::User;
use ambideploy_security as sec;

use crate::auth::{self, AuthUser};
use crate::error::ApiError;
use crate::state::AppState;

pub fn check_username(name: &str) -> Result<(), ApiError> {
    if (3..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "username must be 3-32 characters: letters, digits, '_', '.', '-'".into(),
        ))
    }
}

async fn hash(password: &str) -> Result<String, ApiError> {
    sec::check_password_policy(password).map_err(|m| ApiError::BadRequest(m.into()))?;
    let pw = password.to_string();
    tokio::task::spawn_blocking(move || sec::hash_password(&pw))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// Roles `u` may give or manage.
fn manages(u: &AuthUser, role: &str) -> bool {
    match u.user.role.as_str() {
        "owner" => matches!(role, "admin" | "developer" | "viewer"),
        "admin" => matches!(role, "developer" | "viewer"),
        _ => false,
    }
}

/// Changing accounts needs a signed-in administrator, not an API token.
fn require_session_admin(u: &AuthUser) -> Result<(), ApiError> {
    u.require_admin()?;
    if u.via_token {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

async fn target(st: &AppState, u: &AuthUser, id: &str) -> Result<User, ApiError> {
    require_session_admin(u)?;
    let t = st.db.get_user(id).await?.ok_or(ApiError::NotFound)?;
    if t.id == u.user.id || !manages(u, &t.role) {
        return Err(ApiError::Forbidden);
    }
    Ok(t)
}

async fn audit(st: &AppState, u: &AuthUser, action: &str, username: &str) {
    let _ = st
        .db
        .audit(
            Some(&u.user.id),
            action,
            Some(username),
            u.ip_string().as_deref(),
            None,
        )
        .await;
}

pub async fn list(st: &AppState, u: &AuthUser) -> Result<Vec<User>, ApiError> {
    u.require_admin()?;
    Ok(st.db.list_users().await?)
}

pub async fn create(
    st: &AppState,
    u: &AuthUser,
    username: &str,
    password: &str,
    role: &str,
) -> Result<User, ApiError> {
    require_session_admin(u)?;
    if !manages(u, role) {
        return Err(ApiError::Forbidden);
    }
    let username = username.trim();
    check_username(username)?;
    let h = hash(password).await?;
    let user = st.db.create_user(username, &h, role).await?;
    audit(st, u, "user.create", &user.username).await;
    Ok(user)
}

/// Change role and/or disabled state.
pub async fn update(
    st: &AppState,
    u: &AuthUser,
    id: &str,
    role: Option<&str>,
    disabled: Option<bool>,
) -> Result<(), ApiError> {
    let t = target(st, u, id).await?;
    let role = role.unwrap_or(&t.role);
    if !manages(u, role) {
        return Err(ApiError::Forbidden);
    }
    st.db
        .update_user(&t.id, role, disabled.unwrap_or(t.disabled))
        .await?;
    audit(st, u, "user.update", &t.username).await;
    Ok(())
}

/// Set someone's password; ends their sessions and revokes their tokens.
pub async fn reset_password(
    st: &AppState,
    u: &AuthUser,
    id: &str,
    password: &str,
) -> Result<(), ApiError> {
    let t = target(st, u, id).await?;
    let h = hash(password).await?;
    st.db.set_password(&t.id, &h, "", true).await?;
    audit(st, u, "user.password_reset", &t.username).await;
    Ok(())
}

pub async fn reset_two_factor(st: &AppState, u: &AuthUser, id: &str) -> Result<(), ApiError> {
    let t = target(st, u, id).await?;
    st.db.disable_totp(&t.id).await?;
    audit(st, u, "user.2fa_reset", &t.username).await;
    Ok(())
}

/// Change one's own password; other sessions end, API tokens stay.
pub async fn change_own_password(
    st: &AppState,
    u: &AuthUser,
    current: &str,
    new: &str,
) -> Result<(), ApiError> {
    let Some(session) = &u.session_hash else {
        return Err(ApiError::Forbidden);
    };
    match auth::check_password(st, &u.user.username, current, u.ip).await {
        Ok(_) => {}
        Err(ApiError::Unauthorized) => {
            return Err(ApiError::BadRequest("wrong password".into()));
        }
        Err(e) => return Err(e),
    }
    let h = hash(new).await?;
    st.db.set_password(&u.user.id, &h, session, false).await?;
    audit(st, u, "user.password_change", &u.user.username).await;
    Ok(())
}
