//! Notifications to webhooks, Slack, Discord and Telegram.
//!
//! A loop turns recorded outcomes (deployments, backups, certificates) into
//! an outbox and sends it with retries, so nothing is lost on restart.
//! Channels are administrator-only; their URLs and tokens are encrypted.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ambideploy_database::NotificationChannel;
use ambideploy_database::notifications::Event;
use ambideploy_security as sec;

use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::state::AppState;

pub const EVENTS: &[(&str, &str)] = &[
    ("deployment_failed", "Deployment failed or rolled back"),
    ("deployment_succeeded", "Deployment succeeded"),
    ("backup_failed", "Backup failed"),
    ("certificate_failed", "Certificate request failed"),
    ("certificate_expiring", "Certificate expires within 14 days"),
];

const POLL: Duration = Duration::from_secs(20);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const LOOKBACK_SECS: i64 = 24 * 3600;
const KEEP_SECS: i64 = 30 * 24 * 3600;
const MAX_ATTEMPTS: i64 = 5;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelInput {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub url: String,
    /// Signs generic webhook bodies.
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub telegram_token: String,
    #[serde(default)]
    pub telegram_chat_id: String,
    pub events: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ChannelConfig {
    url: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    chat_id: String,
}

fn aad(id: &str) -> String {
    format!("notification:{id}")
}

/// HTTPS, or plain HTTP to this machine only.
fn check_url(url: &str) -> Result<(), ApiError> {
    let bad = || {
        ApiError::BadRequest("the URL must be https:// (http:// only for localhost)".to_string())
    };
    let u = url::Url::parse(url).map_err(|_| bad())?;
    let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let allowed = u.scheme() == "https" || (u.scheme() == "http" && local);
    if allowed && u.host_str().is_some() && u.username().is_empty() && u.password().is_none() {
        Ok(())
    } else {
        Err(bad())
    }
}

fn config(i: &ChannelInput) -> Result<ChannelConfig, ApiError> {
    if i.url.len() > 2048 || i.secret.len() > 256 {
        return Err(ApiError::BadRequest("URL or secret is too long".into()));
    }
    match i.kind.as_str() {
        "webhook" | "slack" | "discord" => {
            check_url(i.url.trim())?;
            Ok(ChannelConfig {
                url: i.url.trim().into(),
                secret: i.secret.clone(),
                chat_id: String::new(),
            })
        }
        "telegram" => {
            let (token, chat) = (i.telegram_token.trim(), i.telegram_chat_id.trim());
            let token_ok = token.len() <= 128
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'));
            if token.is_empty() || !token_ok || chat.is_empty() || chat.len() > 64 {
                return Err(ApiError::BadRequest(
                    "Telegram needs a bot token and a chat id".into(),
                ));
            }
            Ok(ChannelConfig {
                url: format!("https://api.telegram.org/bot{token}/sendMessage"),
                secret: String::new(),
                chat_id: chat.into(),
            })
        }
        _ => Err(ApiError::BadRequest(
            "kind must be webhook, slack, discord or telegram".into(),
        )),
    }
}

async fn audit(st: &AppState, u: &AuthUser, action: &str, target: &str) {
    let _ = st
        .db
        .audit(
            Some(&u.user.id),
            action,
            Some(target),
            u.ip_string().as_deref(),
            None,
        )
        .await;
}

pub async fn list(st: &AppState, u: &AuthUser) -> Result<Vec<NotificationChannel>, ApiError> {
    u.require_admin()?;
    Ok(st.db.list_notification_channels().await?)
}

pub async fn create(st: &AppState, u: &AuthUser, i: ChannelInput) -> Result<String, ApiError> {
    u.require_admin()?;
    let name = i.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::BadRequest("name must be 1-64 characters".into()));
    }
    if i.events.is_empty() || i.events.iter().any(|e| !EVENTS.iter().any(|(k, _)| k == e)) {
        return Err(ApiError::BadRequest(
            "choose at least one known event".into(),
        ));
    }
    let cfg = config(&i)?;
    let id = ambideploy_database::new_id();
    let plain = serde_json::to_vec(&cfg).map_err(|e| ApiError::Internal(e.to_string()))?;
    let enc = st
        .secrets
        .encrypt(&plain, &aad(&id))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    st.db
        .insert_notification_channel(Some(&id), name, &i.kind, &enc, &i.events.join(","))
        .await?;
    audit(st, u, "notification.create", name).await;
    Ok(id)
}

pub async fn delete(st: &AppState, u: &AuthUser, id: &str) -> Result<(), ApiError> {
    u.require_admin()?;
    if !st.db.delete_notification_channel(id).await? {
        return Err(ApiError::NotFound);
    }
    audit(st, u, "notification.delete", id).await;
    Ok(())
}

/// Send a test message now.
pub async fn test(st: &AppState, u: &AuthUser, id: &str) -> Result<(), ApiError> {
    u.require_admin()?;
    let c = st
        .db
        .get_notification_channel(id)
        .await?
        .ok_or(ApiError::NotFound)?;
    deliver(st, &c, "test", "AmbiDeploy test notification")
        .await
        .map_err(ApiError::Unavailable)
}

/// The request body for a channel kind.
fn body(kind: &str, cfg: &ChannelConfig, event: &str, message: &str) -> Value {
    match kind {
        // Escaped so text cannot become mentions or links.
        "slack" => json!({ "text": message
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;") }),
        "discord" => json!({ "content": message, "allowed_mentions": { "parse": [] } }),
        "telegram" => json!({ "chat_id": cfg.chat_id, "text": message }),
        _ => json!({ "event": event, "message": message, "at": ambideploy_database::now() }),
    }
}

/// POST once. Errors never include the URL or the response body.
async fn deliver(
    st: &AppState,
    c: &NotificationChannel,
    event: &str,
    message: &str,
) -> Result<(), String> {
    let plain = st
        .secrets
        .decrypt(&c.config_enc, &aad(&c.id))
        .map_err(|e| e.to_string())?;
    let cfg: ChannelConfig = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
    let payload = body(&c.kind, &cfg, event, message).to_string();
    ambideploy_acme::install_crypto_provider();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_native_roots()
        .map_err(|e| format!("cannot load trusted CA roots: {e}"))?
        .https_or_http()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new()).build(connector);
    let mut req = hyper::Request::post(&cfg.url)
        .header("content-type", "application/json")
        .header("user-agent", "AmbiDeploy");
    if c.kind == "webhook" && !cfg.secret.is_empty() {
        req = req.header(
            "x-ambideploy-signature",
            sec::sign_hmac_sha256(cfg.secret.as_bytes(), payload.as_bytes()),
        );
    }
    let req = req
        .body(Full::new(Bytes::from(payload)))
        .map_err(|_| "invalid request".to_string())?;
    let resp = tokio::time::timeout(SEND_TIMEOUT, client.request(req))
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|_| "could not connect".to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!(
            "the receiver answered HTTP {}",
            resp.status().as_u16()
        ))
    }
}

fn message(e: &Event) -> String {
    let title = EVENTS
        .iter()
        .find(|(k, _)| *k == e.event)
        .map_or(e.event.as_str(), |(_, t)| t);
    let mut m = format!("AmbiDeploy: {title}: {}", e.subject);
    if let Some(d) = e.detail.as_deref().filter(|d| !d.is_empty())
        && e.event != "deployment_succeeded"
    {
        let d: String = sec::redact(d, &[]).chars().take(300).collect();
        m.push('\n');
        m.push_str(&d);
    }
    m
}

/// Queue new events for every channel, then send what is due.
pub async fn tick(st: &AppState) -> Result<(), ApiError> {
    let channels = st.db.list_notification_channels().await?;
    if channels.is_empty() {
        return Ok(());
    }
    let events = st
        .db
        .notification_events(ambideploy_database::now() - LOOKBACK_SECS)
        .await?;
    for c in &channels {
        for e in &events {
            // Nothing that happened before the channel existed.
            if e.at >= c.created_at && c.events.split(',').any(|k| k == e.event) {
                st.db
                    .queue_delivery(&c.id, &e.key, &e.event, &message(e))
                    .await?;
            }
        }
    }
    for d in st.db.due_deliveries(20).await? {
        let Some(c) = channels.iter().find(|c| c.id == d.channel_id) else {
            continue;
        };
        match deliver(st, c, &d.event, &d.message).await {
            Ok(()) => st.db.finish_delivery(d.id, None, None).await?,
            Err(err) => {
                let retry = (d.attempts + 1 < MAX_ATTEMPTS)
                    .then(|| ambideploy_database::now() + (60 << d.attempts.clamp(0, 6)));
                tracing::warn!(channel = %c.name, error = %err, "notification failed");
                st.db.finish_delivery(d.id, Some(&err), retry).await?;
            }
        }
    }
    st.db
        .purge_deliveries(ambideploy_database::now() - KEEP_SECS)
        .await?;
    Ok(())
}

pub async fn run(state: AppState) {
    let mut t = tokio::time::interval(POLL);
    loop {
        t.tick().await;
        if let Err(e) = tick(&state).await {
            tracing::warn!(error = %e, "notification pass failed");
        }
    }
}
