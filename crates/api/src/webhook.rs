//! Incoming webhooks that start deployments.
//!
//! * `POST /api/v1/webhooks/github/{app}`: GitHub push events, signed with
//!   `X-Hub-Signature-256` (HMAC-SHA256 of the body).
//! * `POST /api/v1/webhooks/gitlab/{app}`: GitLab push events, with the
//!   secret in `X-Gitlab-Token`.
//! * `POST /api/v1/webhooks/deploy/{app}`: generic deploy hook for CI
//!   (prebuilt images from GitHub Actions), signed with
//!   `X-AmbiDeploy-Signature: sha256=HMAC(secret, "<timestamp>.<body>")` and
//!   `X-AmbiDeploy-Timestamp`.
//!
//! Each application has its own secret. Every delivery id is accepted once
//! (replay protection); signed deploy hooks must also be fresh (5 minutes).
//! Unknown applications and bad signatures get the same answer, so the
//! endpoints do not reveal which application ids exist.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use ambideploy_database::Application;

use crate::service::{enqueue_for_app, webhook_secret};
use crate::state::AppState;

const MAX_SKEW_SECS: i64 = 300;

fn reply(code: StatusCode, msg: &str) -> Response {
    (
        code,
        Json(json!({ "error": { "code": "webhook", "message": msg } })),
    )
        .into_response()
}

fn accepted(msg: &str, deployment: Option<&str>) -> Response {
    (
        if deployment.is_some() {
            StatusCode::ACCEPTED
        } else {
            StatusCode::OK
        },
        Json(json!({ "data": { "message": msg, "deployment_id": deployment } })),
    )
        .into_response()
}

fn unauthorized() -> Response {
    reply(StatusCode::UNAUTHORIZED, "invalid signature")
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

async fn app_and_secret(state: &AppState, id: &str) -> Option<(Application, String)> {
    if id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    let app = state.db.get_application(id).await.ok()??;
    let secret = webhook_secret(state, &app)?;
    Some((app, secret))
}

#[derive(Deserialize)]
struct PushEvent {
    #[serde(rename = "ref")]
    git_ref: String,
    after: Option<String>,
    checkout_sha: Option<String>,
    #[serde(default)]
    deleted: bool,
    repository: Option<Repo>,
    project: Option<Repo>,
}

#[derive(Deserialize)]
struct Repo {
    default_branch: Option<String>,
}

/// Decide whether a push should deploy, then queue it.
async fn handle_push(
    state: &AppState,
    app: &Application,
    provider: &str,
    delivery: &str,
    body: &[u8],
) -> Response {
    if !matches!(app.source_type.as_str(), "git" | "compose") || app.git_url.is_none() {
        return reply(
            StatusCode::BAD_REQUEST,
            "this application does not deploy from a Git repository",
        );
    }
    let ev: PushEvent = match serde_json::from_slice(body) {
        Ok(e) => e,
        Err(e) => {
            return reply(
                StatusCode::BAD_REQUEST,
                &format!("invalid push payload: {e}"),
            );
        }
    };
    let Some(branch) = ev.git_ref.strip_prefix("refs/heads/") else {
        return accepted("ignored: not a branch push", None);
    };
    let wanted = app.git_branch.clone().or_else(|| {
        ev.repository
            .as_ref()
            .or(ev.project.as_ref())
            .and_then(|r| r.default_branch.clone())
    });
    if wanted.as_deref() != Some(branch) {
        return accepted(&format!("ignored: push to {branch}"), None);
    }
    let sha = ev.checkout_sha.or(ev.after).unwrap_or_default();
    if ev.deleted || sha.is_empty() || sha.bytes().all(|b| b == b'0') {
        return accepted("ignored: branch deleted", None);
    }
    if ambideploy_core::source::validate_commit_sha(&sha).is_err() {
        return reply(StatusCode::BAD_REQUEST, "invalid commit id");
    }
    if !app.auto_deploy {
        return accepted("ignored: automatic deployment is off", None);
    }
    match state
        .db
        .record_webhook_delivery(&format!("{provider}:{delivery}"), &app.id)
        .await
    {
        Ok(true) => {}
        Ok(false) => return accepted("duplicate delivery ignored", None),
        Err(e) => return reply(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
    match enqueue_for_app(state, app, "webhook", None, Some(&sha), None).await {
        Ok(d) => {
            let _ = state
                .db
                .audit(
                    None,
                    &format!("webhook.{provider}"),
                    Some(&d.id),
                    None,
                    Some(&sha),
                )
                .await;
            accepted(&format!("deploying {sha}"), Some(&d.id))
        }
        Err(e) => reply(e.status(), &e.to_string()),
    }
}

fn valid_delivery_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub async fn github(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((app, secret)) = app_and_secret(&state, &id).await else {
        return unauthorized();
    };
    let sig = header(&headers, "x-hub-signature-256").unwrap_or("");
    if !ambideploy_security::verify_hmac_sha256(secret.as_bytes(), &body, sig) {
        return unauthorized();
    }
    let delivery = header(&headers, "x-github-delivery").unwrap_or("");
    if !valid_delivery_id(delivery) {
        return reply(StatusCode::BAD_REQUEST, "missing X-GitHub-Delivery");
    }
    match header(&headers, "x-github-event").unwrap_or("") {
        "ping" => accepted("pong", None),
        "push" => handle_push(&state, &app, "github", delivery, &body).await,
        other => accepted(&format!("ignored: event '{other}'"), None),
    }
}

pub async fn gitlab(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((app, secret)) = app_and_secret(&state, &id).await else {
        return unauthorized();
    };
    let token = header(&headers, "x-gitlab-token").unwrap_or("");
    if !ambideploy_security::constant_time_eq(token.as_bytes(), secret.as_bytes()) {
        return unauthorized();
    }
    // GitLab sends the secret itself, so replay protection relies on the
    // per-delivery UUID.
    let delivery = header(&headers, "x-gitlab-event-uuid")
        .or_else(|| header(&headers, "idempotency-key"))
        .unwrap_or("");
    if !valid_delivery_id(delivery) {
        return reply(StatusCode::BAD_REQUEST, "missing X-Gitlab-Event-UUID");
    }
    match header(&headers, "x-gitlab-event").unwrap_or("") {
        "Push Hook" => handle_push(&state, &app, "gitlab", delivery, &body).await,
        other => accepted(&format!("ignored: event '{other}'"), None),
    }
}

#[derive(Deserialize)]
struct DeployHook {
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    commit: Option<String>,
}

/// Repository part of an image reference (no tag or digest).
fn image_repo(image: &str) -> &str {
    let no_digest = image.split('@').next().unwrap_or(image);
    match no_digest.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => repo,
        _ => no_digest,
    }
}

pub async fn deploy(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((app, secret)) = app_and_secret(&state, &id).await else {
        return unauthorized();
    };
    let ts = header(&headers, "x-ambideploy-timestamp").unwrap_or("");
    let sig = header(&headers, "x-ambideploy-signature").unwrap_or("");
    let Ok(t) = ts.parse::<i64>() else {
        return unauthorized();
    };
    let mut signed = Vec::with_capacity(ts.len() + 1 + body.len());
    signed.extend_from_slice(ts.as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(&body);
    if !ambideploy_security::verify_hmac_sha256(secret.as_bytes(), &signed, sig) {
        return unauthorized();
    }
    if (ambideploy_database::now() - t).abs() > MAX_SKEW_SECS {
        return reply(
            StatusCode::UNAUTHORIZED,
            "timestamp is too old or in the future (check the clock)",
        );
    }
    let hook: DeployHook = if body.is_empty() {
        DeployHook {
            image: None,
            commit: None,
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(h) => h,
            Err(e) => return reply(StatusCode::BAD_REQUEST, &format!("invalid body: {e}")),
        }
    };
    let image = hook
        .image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let commit = hook
        .commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(i) = image {
        if app.source_type != "image" {
            return reply(
                StatusCode::BAD_REQUEST,
                "only image applications accept an image",
            );
        }
        if let Err(e) = ambideploy_core::model::validate_image_ref(i) {
            return reply(StatusCode::BAD_REQUEST, &e.to_string());
        }
        // A deploy hook may change the tag or digest, never the repository.
        let configured = app.image.as_deref().unwrap_or("");
        if image_repo(i) != image_repo(configured) {
            return reply(
                StatusCode::BAD_REQUEST,
                &format!("image must be from {}", image_repo(configured)),
            );
        }
    }
    if let Some(c) = commit {
        if app.git_url.is_none() {
            return reply(
                StatusCode::BAD_REQUEST,
                "only Git applications accept a commit",
            );
        }
        if ambideploy_core::source::validate_commit_sha(c).is_err() {
            return reply(StatusCode::BAD_REQUEST, "invalid commit id");
        }
    }
    // The signature is unique per (timestamp, body): accept it once.
    match state
        .db
        .record_webhook_delivery(&format!("deploy:{sig}"), &app.id)
        .await
    {
        Ok(true) => {}
        Ok(false) => return reply(StatusCode::CONFLICT, "replayed request"),
        Err(e) => return reply(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
    match enqueue_for_app(&state, &app, "webhook", None, commit, image).await {
        Ok(d) => {
            let _ = state
                .db
                .audit(None, "webhook.deploy", Some(&d.id), None, image.or(commit))
                .await;
            accepted("deployment queued", Some(&d.id))
        }
        Err(e) => reply(e.status(), &e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_of_image() {
        assert_eq!(image_repo("ghcr.io/o/a:1.0"), "ghcr.io/o/a");
        assert_eq!(image_repo("ghcr.io/o/a@sha256:00"), "ghcr.io/o/a");
        assert_eq!(image_repo("localhost:5000/a"), "localhost:5000/a");
        assert_eq!(image_repo("localhost:5000/a:v1"), "localhost:5000/a");
        assert_eq!(image_repo("nginx"), "nginx");
    }
}
