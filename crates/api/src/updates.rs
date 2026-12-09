//! AmbiDeploy's own updates: a twice-daily check for a newer GitHub release,
//! the dashboard alert, and the request that asks the root update service
//! to install it (see `ambideploy_core::selfupdate`).
//!
//! The check only reads a version number. Installing goes through
//! `ambideploy update`, which verifies the signed release manifest and the
//! tarball checksum and refuses downgrades, so a wrong answer from the
//! network cannot install anything that was not signed.

use std::path::Path;
use std::sync::RwLock;
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;

use ambideploy_core::selfupdate::{
    self, PATH_UNIT, UpdateStatus, is_newer, parse_version, request_path, status_path,
};

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::AppState;

const CHECK_EVERY: Duration = Duration::from_secs(12 * 3600);
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE: usize = 1024 * 1024;
const AUTO_KEY: &str = "update.auto";
/// A `running` status older than this is treated as abandoned.
const RUNNING_STALE_SECS: i64 = 3600;

#[derive(Clone, Debug, Default)]
struct Checked {
    latest: Option<String>,
    checked_at: Option<i64>,
    error: Option<String>,
}

static CHECKED: RwLock<Checked> = RwLock::new(Checked {
    latest: None,
    checked_at: None,
    error: None,
});

fn checked() -> Checked {
    CHECKED.read().map(|c| c.clone()).unwrap_or_default()
}

/// The newer release to announce to this user, if any (administrators only).
pub fn banner(u: &AuthUser) -> Option<String> {
    if !u.is_admin() {
        return None;
    }
    checked()
        .latest
        .filter(|t| is_newer(t, ambideploy_core::VERSION))
}

/// Ask GitHub for the latest release tag.
async fn fetch_latest(repo: &str) -> Result<String, String> {
    ambideploy_acme::install_crypto_provider();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_native_roots()
        .map_err(|e| format!("cannot load trusted CA roots: {e}"))?
        .https_only()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new()).build(connector);
    let req = hyper::Request::get(format!(
        "https://api.github.com/repos/{repo}/releases/latest"
    ))
    .header("user-agent", "AmbiDeploy")
    .header("accept", "application/vnd.github+json")
    .body(Empty::<bytes::Bytes>::new())
    .map_err(|_| "invalid request".to_string())?;
    let resp = tokio::time::timeout(HTTP_TIMEOUT, client.request(req))
        .await
        .map_err(|_| "GitHub did not answer in time".to_string())?
        .map_err(|_| "could not connect to api.github.com".to_string())?;
    if !resp.status().is_success() {
        return Err(format!("GitHub answered HTTP {}", resp.status().as_u16()));
    }
    let body = tokio::time::timeout(
        HTTP_TIMEOUT,
        Limited::new(resp.into_body(), MAX_RESPONSE).collect(),
    )
    .await
    .map_err(|_| "GitHub did not answer in time".to_string())?
    .map_err(|_| "unreadable answer from GitHub".to_string())?
    .to_bytes();
    let v: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| "unreadable answer from GitHub".to_string())?;
    v["tag_name"]
        .as_str()
        .and_then(parse_version)
        .map(selfupdate::tag)
        .ok_or_else(|| "the latest GitHub release has no version tag".to_string())
}

/// Check now and remember the answer. With automatic updates on, ask for
/// the new release.
pub async fn check(st: &AppState) -> Result<Option<String>, String> {
    let res = fetch_latest(&st.cfg.update.repository).await;
    let now = ambideploy_database::now();
    if let Ok(mut c) = CHECKED.write() {
        c.checked_at = Some(now);
        match &res {
            Ok(t) => {
                c.latest = Some(t.clone());
                c.error = None;
            }
            Err(e) => c.error = Some(e.clone()),
        }
    }
    let tag = res?;
    if is_newer(&tag, ambideploy_core::VERSION) && auto_enabled(st).await {
        let failed_before = status(st).is_some_and(|s| s.state == "failed" && s.to == tag);
        if failed_before {
            tracing::warn!(%tag, "automatic update skipped: this release failed to install before");
        } else if let Err(e) = request(st, None, &tag).await {
            tracing::warn!(%tag, error = %e, "automatic update not requested");
        } else {
            tracing::info!(%tag, "automatic update requested");
        }
    }
    Ok(Some(tag))
}

/// Background checks, twice a day. Off with `[update] check = false`.
pub async fn run(st: AppState) {
    if !st.cfg.update.check {
        return;
    }
    tokio::time::sleep(FIRST_CHECK_AFTER).await;
    loop {
        if let Err(e) = check(&st).await {
            tracing::info!(error = %e, "update check failed");
        }
        tokio::time::sleep(CHECK_EVERY).await;
    }
}

/// Whether this installation can update itself from the dashboard: a
/// native installation with the root update service installed.
pub fn self_update_ready() -> bool {
    Path::new("/etc/systemd/system").join(PATH_UNIT).exists()
}

fn native(st: &AppState) -> bool {
    st.cfg.base_dir.join("bin/ambideploy").exists()
}

pub fn status(st: &AppState) -> Option<UpdateStatus> {
    let raw = std::fs::read(status_path(&st.cfg)).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn in_progress(st: &AppState) -> bool {
    request_path(&st.cfg).exists()
        || status(st).is_some_and(|s| {
            s.state == "running" && ambideploy_database::now() - s.at < RUNNING_STALE_SECS
        })
}

async fn auto_enabled(st: &AppState) -> bool {
    st.db
        .get_setting(AUTO_KEY)
        .await
        .ok()
        .flatten()
        .is_some_and(|v| v == "true")
}

/// Write the request for the root update service. `u` is None for
/// automatic updates.
async fn request(st: &AppState, u: Option<&AuthUser>, tag: &str) -> Result<String, ApiError> {
    let v = parse_version(tag)
        .ok_or_else(|| ApiError::BadRequest(format!("'{tag}' is not a release version")))?;
    let tag = selfupdate::tag(v);
    if !is_newer(&tag, ambideploy_core::VERSION) {
        return Err(ApiError::Conflict(format!(
            "{tag} is not newer than the installed {}",
            ambideploy_core::VERSION
        )));
    }
    if !self_update_ready() {
        return Err(ApiError::Conflict(
            "updates from the dashboard are not set up on this server".into(),
        ));
    }
    if in_progress(st) {
        return Err(ApiError::Conflict(
            "an update is already in progress".into(),
        ));
    }
    let path = request_path(&st.cfg);
    let dir = path.parent().expect("request has a directory");
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join("request.tmp");
        std::fs::write(&tmp, format!("{tag}\n"))?;
        std::fs::rename(&tmp, &path)
    };
    write().map_err(|e| ApiError::Internal(format!("cannot write the update request: {e}")))?;
    st.db
        .audit(
            u.map(|u| u.user.id.as_str()),
            if u.is_some() {
                "update.requested"
            } else {
                "update.auto_requested"
            },
            Some(&tag),
            u.and_then(AuthUser::ip_string).as_deref(),
            None,
        )
        .await?;
    Ok(tag)
}

/// Everything the Updates page and `GET /api/v1/system/update` show.
#[derive(Serialize, Debug, Clone)]
pub struct Overview {
    pub current: String,
    pub latest: Option<String>,
    pub available: bool,
    pub checked_at: Option<i64>,
    pub check_error: Option<String>,
    pub checks_enabled: bool,
    /// `ready`: one-click updates work. `setup`: native install without the
    /// update service. `compose`: update by changing the image tag.
    pub mode: &'static str,
    pub auto: bool,
    pub in_progress: bool,
    pub last: Option<UpdateStatus>,
    pub repository: String,
}

pub async fn overview(st: &AppState, u: &AuthUser) -> Result<Overview, ApiError> {
    u.require_admin()?;
    let c = checked();
    let current = ambideploy_core::VERSION.to_string();
    Ok(Overview {
        available: c.latest.as_deref().is_some_and(|t| is_newer(t, &current)),
        latest: c.latest,
        current,
        checked_at: c.checked_at,
        check_error: c.error,
        checks_enabled: st.cfg.update.check,
        mode: if self_update_ready() {
            "ready"
        } else if native(st) {
            "setup"
        } else {
            "compose"
        },
        auto: auto_enabled(st).await,
        in_progress: in_progress(st),
        last: status(st),
        repository: st.cfg.update.repository.clone(),
    })
}

/// Install the latest known release now.
pub async fn apply(st: &AppState, u: &AuthUser) -> Result<String, ApiError> {
    u.require_admin()?;
    let latest = checked()
        .latest
        .ok_or_else(|| ApiError::Conflict("check for updates first".into()))?;
    request(st, Some(u), &latest).await
}

pub async fn check_now(st: &AppState, u: &AuthUser) -> Result<Option<String>, ApiError> {
    u.require_admin()?;
    check(st).await.map_err(ApiError::Unavailable)
}

pub async fn set_auto(st: &AppState, u: &AuthUser, enabled: bool) -> Result<(), ApiError> {
    u.require_admin()?;
    st.db
        .set_setting(AUTO_KEY, if enabled { "true" } else { "false" })
        .await?;
    st.db
        .audit(
            Some(&u.user.id),
            "update.auto",
            Some(if enabled { "on" } else { "off" }),
            u.ip_string().as_deref(),
            None,
        )
        .await?;
    Ok(())
}
