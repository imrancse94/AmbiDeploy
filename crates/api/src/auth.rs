//! Sessions, API tokens, CSRF, roles and login rate limiting.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::response::{IntoResponse, Redirect, Response};

use ambideploy_database::User;
use ambideploy_security as sec;

use crate::error::ApiError;
use crate::state::AppState;

pub const SESSION_COOKIE: &str = "ambi_session";
pub const CSRF_HEADER: &str = "x-csrf-token";
const LOGIN_WINDOW_SECS: i64 = 15 * 60;
const MAX_FAILS_PER_USER: i64 = 5;
const MAX_FAILS_PER_IP: i64 = 20;

#[derive(Clone, Debug)]
pub struct AuthUser {
    pub user: User,
    pub csrf: String,
    pub via_token: bool,
    pub token_hash: Option<String>,
    pub session_hash: Option<String>,
    pub ip: Option<IpAddr>,
    /// Project id to project role; unused for administrators.
    pub projects: HashMap<String, String>,
}

impl AuthUser {
    pub fn is_admin(&self) -> bool {
        matches!(self.user.role.as_str(), "owner" | "admin")
    }
    pub fn require_admin(&self) -> Result<(), ApiError> {
        if self.is_admin() {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }
    pub fn ip_string(&self) -> Option<String> {
        self.ip.map(|i| i.to_string())
    }
    /// Verify a CSRF token from a form field (UI) in constant time.
    pub fn check_csrf(&self, token: &str) -> Result<(), ApiError> {
        if self.via_token || sec::constant_time_eq(token.as_bytes(), self.csrf.as_bytes()) {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }
}

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            c.split(';').find_map(|kv| {
                let (k, v) = kv.trim().split_once('=')?;
                (k == name).then(|| v.to_string())
            })
        })
}

/// Client IP. The core listens on localhost; when the peer is loopback the
/// request came through the AmbiDeploy proxy (which overwrites X-Real-IP).
pub fn client_ip(parts: &Parts) -> Option<IpAddr> {
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    match peer {
        Some(p) if p.is_loopback() => parts
            .headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok())
            .or(Some(p)),
        other => other,
    }
}

async fn memberships(state: &AppState, user: &User) -> Result<HashMap<String, String>, ApiError> {
    Ok(state.db.memberships(&user.id).await?.into_iter().collect())
}

async fn resolve(parts: &Parts, state: &AppState) -> Result<AuthUser, ApiError> {
    let ip = client_ip(parts);
    if let Some(tok) = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return from_token(state, sec::sha256_hex(tok.trim().as_bytes()), ip).await;
    }
    let sid = cookie_value(&parts.headers, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
    if sid.len() > 128 {
        return Err(ApiError::Unauthorized);
    }
    from_session(state, sec::sha256_hex(sid.as_bytes()), ip).await
}

async fn from_token(
    state: &AppState,
    hash: String,
    ip: Option<IpAddr>,
) -> Result<AuthUser, ApiError> {
    let user = state
        .db
        .user_for_api_token(&hash)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    Ok(AuthUser {
        projects: memberships(state, &user).await?,
        user,
        csrf: String::new(),
        via_token: true,
        token_hash: Some(hash),
        session_hash: None,
        ip,
    })
}

async fn from_session(
    state: &AppState,
    hash: String,
    ip: Option<IpAddr>,
) -> Result<AuthUser, ApiError> {
    let (session, user) = state
        .db
        .get_session(&hash)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    Ok(AuthUser {
        projects: memberships(state, &user).await?,
        user,
        csrf: session.csrf_token,
        via_token: false,
        token_hash: None,
        session_hash: Some(hash),
        ip,
    })
}

/// The same credential checked again, with the user's current role and
/// memberships. Long-lived connections call this.
pub async fn revalidate(state: &AppState, u: &AuthUser) -> Result<AuthUser, ApiError> {
    match (&u.token_hash, &u.session_hash) {
        (Some(t), _) => from_token(state, t.clone(), u.ip).await,
        (None, Some(s)) => from_session(state, s.clone(), u.ip).await,
        (None, None) => Err(ApiError::Unauthorized),
    }
}

/// JSON API extractor. Cookie-authenticated state-changing requests must
/// carry the session's CSRF token in `X-CSRF-Token`.
pub struct ApiUser(pub AuthUser);

impl FromRequestParts<AppState> for ApiUser {
    type Rejection = ApiError;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let u = resolve(parts, state).await?;
        let safe = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        if !u.via_token && !safe {
            let hdr = parts
                .headers
                .get(CSRF_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !sec::constant_time_eq(hdr.as_bytes(), u.csrf.as_bytes()) {
                return Err(ApiError::Forbidden);
            }
        }
        Ok(Self(u))
    }
}

/// Dashboard extractor: redirects to /login when unauthenticated. Form
/// handlers verify the `_csrf` field with [`AuthUser::check_csrf`].
pub struct UiUser(pub AuthUser);

pub struct LoginRedirect;

impl IntoResponse for LoginRedirect {
    fn into_response(self) -> Response {
        Redirect::to("/login").into_response()
    }
}

impl FromRequestParts<AppState> for UiUser {
    type Rejection = LoginRedirect;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        match resolve(parts, state).await {
            Ok(u) if !u.via_token => Ok(Self(u)),
            _ => Err(LoginRedirect),
        }
    }
}

pub struct ClientIp(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(client_ip(parts)))
    }
}

/// Verify credentials, including the second factor for accounts that have
/// one. A wrong code counts against the same rate limit as a wrong password.
pub async fn login(
    state: &AppState,
    username: &str,
    password: &str,
    code: Option<&str>,
    ip: Option<IpAddr>,
) -> Result<User, ApiError> {
    let user = check_password(state, username, password, ip).await?;
    if user.totp_secret_enc.is_some() {
        let Some(code) = code.map(str::trim).filter(|c| !c.is_empty()) else {
            return Err(ApiError::TotpRequired);
        };
        if !crate::two_factor::check_code(state, &user, code).await? {
            return Err(failed(state, username, ip).await?);
        }
    }
    state.db.clear_login_failures(&user_key(username)).await?;
    Ok(user)
}

fn user_key(username: &str) -> String {
    format!("user:{}", username.to_ascii_lowercase())
}

/// Count and audit a failed attempt.
async fn failed(
    state: &AppState,
    username: &str,
    ip: Option<IpAddr>,
) -> Result<ApiError, ApiError> {
    state.db.record_login_failure(&user_key(username)).await?;
    if let Some(i) = ip {
        state.db.record_login_failure(&format!("ip:{i}")).await?;
    }
    let _ = state
        .db
        .audit(
            None,
            "auth.login_failed",
            Some(username),
            ip.map(|i| i.to_string()).as_deref(),
            None,
        )
        .await;
    Ok(ApiError::Unauthorized)
}

/// Password check with rate limiting and constant-ish timing. Not a login by
/// itself: accounts with a second factor still need it.
pub async fn check_password(
    state: &AppState,
    username: &str,
    password: &str,
    ip: Option<IpAddr>,
) -> Result<User, ApiError> {
    let ukey = user_key(username);
    let ikey = ip.map(|i| format!("ip:{i}"));
    if state
        .db
        .recent_login_failures(&ukey, LOGIN_WINDOW_SECS)
        .await?
        >= MAX_FAILS_PER_USER
    {
        return Err(ApiError::RateLimited);
    }
    if let Some(k) = &ikey
        && state.db.recent_login_failures(k, LOGIN_WINDOW_SECS).await? >= MAX_FAILS_PER_IP
    {
        return Err(ApiError::RateLimited);
    }
    let user = if username.len() <= 64 {
        state.db.get_user_by_username(username).await?
    } else {
        None
    };
    let hash = user
        .as_ref()
        .map(|u| u.password_hash.clone())
        .unwrap_or_else(|| sec::dummy_password_hash().to_string());
    let pw = password.to_string();
    let ok = tokio::task::spawn_blocking(move || sec::verify_password(&pw, &hash))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    match user {
        Some(u) if ok && !u.disabled => Ok(u),
        _ => Err(failed(state, username, ip).await?),
    }
}

/// Create a session; returns the `Set-Cookie` header value and CSRF token.
pub async fn create_session(
    state: &AppState,
    user: &User,
    ip: Option<IpAddr>,
    ua: Option<&str>,
) -> Result<(HeaderValue, String), ApiError> {
    let sid = sec::random_token(32);
    let csrf = sec::random_token(32);
    let ttl = i64::from(state.cfg.core.session_hours.clamp(1, 24 * 30)) * 3600;
    state
        .db
        .create_session(
            &sec::sha256_hex(sid.as_bytes()),
            &user.id,
            &csrf,
            ttl,
            ip.map(|i| i.to_string()).as_deref(),
            ua,
        )
        .await?;
    let cookie = format!(
        "{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ttl}{}",
        if state.secure_cookies { "; Secure" } else { "" }
    );
    Ok((
        HeaderValue::from_str(&cookie).map_err(|e| ApiError::Internal(e.to_string()))?,
        csrf,
    ))
}

pub fn clear_cookie(secure: bool) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    ))
    .expect("static cookie")
}

/// Reject cross-origin state-changing requests (defense in depth on top of
/// SameSite=Strict cookies and CSRF tokens).
pub fn same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true; // non-browser clients
    };
    if origin == "null" {
        return false;
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let origin_host = origin.split_once("://").map(|(_, h)| h).unwrap_or(origin);
    origin_host.eq_ignore_ascii_case(host)
}
