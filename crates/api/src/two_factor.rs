//! Two-factor authentication: enrollment and verification. Secrets are
//! encrypted with the master key and bound to their user.

use ambideploy_database::User;
use ambideploy_security::totp;

use crate::auth::{self, AuthUser};
use crate::error::ApiError;
use crate::state::AppState;

fn aad(user_id: &str) -> String {
    format!("totp:{user_id}")
}

fn decrypt(st: &AppState, user_id: &str, enc: &str) -> Result<Vec<u8>, ApiError> {
    st.secrets
        .decrypt(enc, &aad(user_id))
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn unix_now() -> u64 {
    u64::try_from(ambideploy_database::now()).unwrap_or(0)
}

fn digits(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Accept a current authenticator code (once) or an unused recovery code.
pub async fn check_code(st: &AppState, user: &User, code: &str) -> Result<bool, ApiError> {
    let Some(enc) = &user.totp_secret_enc else {
        return Ok(false);
    };
    if code.len() > 64 {
        return Ok(false);
    }
    let code = digits(code);
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        let secret = decrypt(st, &user.id, enc)?;
        return match totp::verify(&secret, &code, unix_now()) {
            Some(step) => Ok(st
                .db
                .consume_totp_step(&user.id, i64::try_from(step).unwrap_or(i64::MAX))
                .await?),
            None => Ok(false),
        };
    }
    let used = st
        .db
        .consume_recovery_code(&user.id, &totp::recovery_hash(&code))
        .await?;
    if used {
        audit(st, &user.id, "auth.2fa_recovery_used", None).await;
    }
    Ok(used)
}

async fn audit(st: &AppState, user_id: &str, action: &str, ip: Option<&str>) {
    let _ = st.db.audit(Some(user_id), action, None, ip, None).await;
}

/// The account password again, so a stolen session cannot change 2FA.
async fn check_password(st: &AppState, u: &AuthUser, password: &str) -> Result<(), ApiError> {
    match auth::check_password(st, &u.user.username, password, u.ip).await {
        Ok(_) => Ok(()),
        Err(ApiError::Unauthorized) => Err(ApiError::BadRequest("wrong password".into())),
        Err(e) => Err(e),
    }
}

/// Password plus a second factor, for changes to an enabled account.
async fn reauthenticate(
    st: &AppState,
    u: &AuthUser,
    password: &str,
    code: &str,
) -> Result<(), ApiError> {
    if u.user.totp_secret_enc.is_none() {
        return Err(ApiError::Conflict(
            "two-factor authentication is not enabled".into(),
        ));
    }
    match auth::login(st, &u.user.username, password, Some(code), u.ip).await {
        Ok(_) => Ok(()),
        Err(ApiError::Unauthorized | ApiError::TotpRequired) => {
            Err(ApiError::BadRequest("wrong password or code".into()))
        }
        Err(e) => Err(e),
    }
}

pub async fn start(st: &AppState, u: &AuthUser, password: &str) -> Result<(), ApiError> {
    if u.user.totp_secret_enc.is_some() {
        return Err(ApiError::Conflict(
            "two-factor authentication is already enabled".into(),
        ));
    }
    check_password(st, u, password).await?;
    let enc = st
        .secrets
        .encrypt(&totp::generate_secret(), &aad(&u.user.id))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    st.db.set_totp_pending(&u.user.id, Some(&enc)).await?;
    Ok(())
}

/// `(otpauth URI, base32 secret)` of an enrollment in progress.
pub async fn pending(st: &AppState, user: &User) -> Result<Option<(String, String)>, ApiError> {
    let Some(enc) = st.db.totp_pending(&user.id).await? else {
        return Ok(None);
    };
    let secret = decrypt(st, &user.id, &enc)?;
    Ok(Some((
        totp::otpauth_uri(&secret, &user.username),
        totp::base32(&secret),
    )))
}

/// Confirm enrollment with a first code; returns the recovery codes.
pub async fn enable(st: &AppState, u: &AuthUser, code: &str) -> Result<Vec<String>, ApiError> {
    let enc = st
        .db
        .totp_pending(&u.user.id)
        .await?
        .ok_or_else(|| ApiError::Conflict("start enrollment first".into()))?;
    let secret = decrypt(st, &u.user.id, &enc)?;
    let step = totp::verify(&secret, &digits(code), unix_now()).ok_or_else(|| {
        ApiError::BadRequest("that code does not match; check the device clock".into())
    })?;
    let codes = totp::recovery_codes();
    let hashes: Vec<String> = codes.iter().map(|c| totp::recovery_hash(c)).collect();
    let enabled = st
        .db
        .enable_totp(
            &u.user.id,
            &enc,
            i64::try_from(step).unwrap_or(i64::MAX),
            &hashes,
            u.session_hash.as_deref().unwrap_or(""),
        )
        .await?;
    if !enabled {
        return Err(ApiError::Conflict("enrollment changed, try again".into()));
    }
    audit(st, &u.user.id, "auth.2fa_enabled", u.ip_string().as_deref()).await;
    Ok(codes)
}

pub async fn regenerate(
    st: &AppState,
    u: &AuthUser,
    password: &str,
    code: &str,
) -> Result<Vec<String>, ApiError> {
    reauthenticate(st, u, password, code).await?;
    let codes = totp::recovery_codes();
    let hashes: Vec<String> = codes.iter().map(|c| totp::recovery_hash(c)).collect();
    st.db.replace_recovery_codes(&u.user.id, &hashes).await?;
    audit(
        st,
        &u.user.id,
        "auth.2fa_recovery_regenerated",
        u.ip_string().as_deref(),
    )
    .await;
    Ok(codes)
}

pub async fn disable(
    st: &AppState,
    u: &AuthUser,
    password: &str,
    code: &str,
) -> Result<(), ApiError> {
    reauthenticate(st, u, password, code).await?;
    st.db.disable_totp(&u.user.id).await?;
    audit(
        st,
        &u.user.id,
        "auth.2fa_disabled",
        u.ip_string().as_deref(),
    )
    .await;
    Ok(())
}
