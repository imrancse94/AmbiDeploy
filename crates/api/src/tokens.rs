//! API tokens: shared by the REST API and the dashboard.

use ambideploy_database::ApiTokenInfo;

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::AppState;

pub struct Created {
    pub id: String,
    /// Shown once; only the hash is stored.
    pub token: String,
    pub expires_at: Option<i64>,
}

/// Needs a signed-in session: a leaked token must not be able to mint
/// replacements that survive its revocation.
pub async fn create(
    st: &AppState,
    u: &AuthUser,
    name: &str,
    expires_in_days: Option<i64>,
) -> Result<Created, ApiError> {
    if u.via_token {
        return Err(ApiError::Forbidden);
    }
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::BadRequest(
            "token name must be 1-64 characters".into(),
        ));
    }
    let token = format!("ambi_{}", ambideploy_security::random_token(32));
    let expires_at = expires_in_days
        .filter(|d| *d > 0)
        .map(|d| ambideploy_database::now() + d.min(3650) * 86400);
    let id = st
        .db
        .create_api_token(
            &u.user.id,
            name,
            &ambideploy_security::sha256_hex(token.as_bytes()),
            expires_at,
        )
        .await?;
    audit(st, u, "token.create", &id).await;
    Ok(Created {
        id,
        token,
        expires_at,
    })
}

/// Administrators see and revoke everyone's tokens, others only their own.
fn scope(u: &AuthUser) -> Option<&str> {
    (!u.is_admin()).then_some(u.user.id.as_str())
}

pub async fn list(st: &AppState, u: &AuthUser) -> Result<Vec<ApiTokenInfo>, ApiError> {
    Ok(st.db.list_api_tokens(scope(u)).await?)
}

pub async fn revoke(st: &AppState, u: &AuthUser, id: &str) -> Result<(), ApiError> {
    if !st.db.delete_api_token(id, scope(u)).await? {
        return Err(ApiError::NotFound);
    }
    audit(st, u, "token.revoke", id).await;
    Ok(())
}

async fn audit(st: &AppState, u: &AuthUser, action: &str, id: &str) {
    let _ = st
        .db
        .audit(
            Some(&u.user.id),
            action,
            Some(id),
            u.ip_string().as_deref(),
            None,
        )
        .await;
}
