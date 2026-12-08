//! HTTPS certificates: encrypted storage, publication to the proxy and the
//! ACME manager that issues and renews certificates in the background.
//!
//! * Private keys are stored AES-256-GCM encrypted; the plaintext only
//!   leaves this process over the authenticated route-sync socket.
//! * The proxy long-polls the TLS snapshot; a generation counter tells it
//!   when anything changed, and its next poll acknowledges what it applied
//!   (HTTP-01 challenges are only declared ready after that acknowledgement).
//! * Issuance is serialized (one order at a time), never repeated while a
//!   certificate is fresh, and backs off exponentially after failures,
//!   longer when the CA reports a rate limit.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};

use ambideploy_acme::cloudflare::Cloudflare;
use ambideploy_acme::{AcmeClient, AcmeError, Http01Responder, Solver};
use ambideploy_core::tls::{AcmeChallenge, TlsCertificate, TlsSnapshot};
use ambideploy_database::repo::NewCertificate;
use ambideploy_database::{AcmeOrder, CertificateRow, new_id, now};
use ambideploy_security::certs::{name_covers, parse_bundle, renew_at};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const SETTING_EMAIL: &str = "acme.email";
const SETTING_CHALLENGE: &str = "acme.challenge";
const SETTING_CLOUDFLARE: &str = "acme.cloudflare_token";
/// How long one order may take before it is abandoned.
const ISSUE_TIMEOUT: Duration = Duration::from_secs(600);
/// How long to wait for the proxy to confirm it serves a challenge.
const PROXY_ACK_TIMEOUT: Duration = Duration::from_secs(20);

fn cert_aad(id: &str) -> String {
    format!("certificate:{id}")
}
fn account_aad(directory: &str) -> String {
    format!("acme-account:{directory}")
}
fn setting_aad(key: &str) -> String {
    format!("setting:{key}")
}

/// Shared TLS state between the API, the ACME manager and the sync socket.
pub struct TlsHub {
    /// Changes whenever certificates or challenges change.
    pub generation: watch::Sender<u64>,
    /// Latest generation the proxy confirmed it applied.
    pub seen: watch::Sender<u64>,
    challenges: Mutex<BTreeMap<String, String>>,
    /// Names whose renewal was requested manually (`None` entry = all).
    forced: Mutex<HashSet<String>>,
    pub wake: Notify,
}

impl Default for TlsHub {
    fn default() -> Self {
        // Start from a per-process value so a proxy holding a cached
        // snapshot from an earlier core process always refreshes.
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        Self {
            generation: watch::channel(start).0,
            seen: watch::channel(0).0,
            challenges: Mutex::default(),
            forced: Mutex::default(),
            wake: Notify::new(),
        }
    }
}

impl TlsHub {
    pub fn bump(&self) -> u64 {
        let mut out = 0;
        self.generation.send_modify(|g| {
            *g = g.wrapping_add(1).max(1);
            out = *g;
        });
        out
    }

    pub fn current(&self) -> u64 {
        *self.generation.borrow()
    }

    /// Record that the proxy applied `generation`.
    pub fn acknowledge(&self, generation: u64) {
        self.seen.send_if_modified(|v| {
            if *v != generation {
                *v = generation;
                true
            } else {
                false
            }
        });
    }

    async fn wait_seen(&self, generation: u64, timeout: Duration) -> bool {
        let mut rx = self.seen.subscribe();
        tokio::time::timeout(timeout, rx.wait_for(|v| *v >= generation))
            .await
            .is_ok_and(|r| r.is_ok())
    }

    fn challenges(&self) -> Vec<AcmeChallenge> {
        self.challenges
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(t, k)| AcmeChallenge {
                        token: t.clone(),
                        key_authorization: k.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Build the snapshot the proxy serves: every unexpired certificate with its
/// decrypted key, plus pending HTTP-01 challenges.
pub async fn snapshot(state: &AppState) -> ApiResult<TlsSnapshot> {
    // Read the generation first: a change racing with this load bumps it
    // again, so the proxy refetches.
    let generation = state.tls.current();
    let now = now();
    let mut certificates = Vec::new();
    for row in state.db.list_certificates().await? {
        if row.not_after <= now {
            continue;
        }
        match state
            .secrets
            .decrypt_string(&row.key_enc, &cert_aad(&row.id))
        {
            Ok(key_pem) => certificates.push(TlsCertificate {
                names: row.name_list(),
                id: row.id,
                cert_pem: row.cert_pem,
                key_pem,
                not_after: row.not_after,
            }),
            Err(e) => {
                tracing::error!(certificate = %row.id, error = %e, "cannot decrypt certificate key; not serving it")
            }
        }
    }
    Ok(TlsSnapshot {
        generation,
        certificates,
        challenges: state.tls.challenges(),
    })
}

// ------------------------------------------------------------------ views

#[derive(Debug, Serialize)]
pub struct CertificateView {
    pub id: String,
    pub names: Vec<String>,
    pub source: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub days_left: i64,
    /// `valid`, `renewal_due` or `expired`.
    pub state: &'static str,
}

impl From<CertificateRow> for CertificateView {
    fn from(r: CertificateRow) -> Self {
        let now = now();
        let state = if r.not_after <= now {
            "expired"
        } else if renew_at(r.not_before, r.not_after) <= now {
            "renewal_due"
        } else {
            "valid"
        };
        Self {
            names: r.name_list(),
            days_left: (r.not_after - now).div_euclid(86_400),
            id: r.id,
            source: r.source,
            issuer: r.issuer,
            not_before: r.not_before,
            not_after: r.not_after,
            state,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct NameStatus {
    pub name: String,
    /// Certificate currently served for this name, if any.
    pub certificate_id: Option<String>,
    pub not_after: Option<i64>,
    pub order: Option<AcmeOrder>,
}

pub async fn list_certificates(state: &AppState) -> ApiResult<Vec<CertificateView>> {
    Ok(state
        .db
        .list_certificates()
        .await?
        .into_iter()
        .map(CertificateView::from)
        .collect())
}

/// HTTPS status for every name that needs a certificate.
pub async fn status(state: &AppState) -> ApiResult<Vec<NameStatus>> {
    let certs = state.db.list_certificates().await?;
    let now = now();
    let mut out = Vec::new();
    for name in state.tls_names().await? {
        let best = best_cert(&certs, &name, now);
        out.push(NameStatus {
            certificate_id: best.map(|c| c.id.clone()),
            not_after: best.map(|c| c.not_after),
            order: state.db.get_acme_order(&name).await?,
            name,
        });
    }
    Ok(out)
}

/// The unexpired certificate covering `name` that lasts longest.
fn best_cert<'a>(certs: &'a [CertificateRow], name: &str, now: i64) -> Option<&'a CertificateRow> {
    certs
        .iter()
        .filter(|c| c.not_after > now && covers(&c.name_list(), name))
        .max_by_key(|c| c.not_after)
}

fn covers(names: &[String], wanted: &str) -> bool {
    if wanted.starts_with("*.") {
        names.iter().any(|n| n == wanted)
    } else {
        names.iter().any(|n| name_covers(n, wanted))
    }
}

// ------------------------------------------------------------- management

#[derive(Debug, Deserialize)]
pub struct UploadInput {
    pub certificate_pem: String,
    pub private_key_pem: String,
}

pub async fn upload(
    state: &AppState,
    u: &AuthUser,
    input: UploadInput,
) -> ApiResult<CertificateView> {
    u.require_admin()?;
    let parsed = parse_bundle(&input.certificate_pem, &input.private_key_pem, Some(now()))
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let id = new_id();
    let key_enc = state
        .secrets
        .encrypt(input.private_key_pem.as_bytes(), &cert_aad(&id))
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let row = state
        .db
        .insert_certificate(&NewCertificate {
            id,
            names: parsed.names,
            source: "custom",
            issuer: parsed.issuer,
            cert_pem: input.certificate_pem.trim().to_string() + "\n",
            key_enc,
            not_before: parsed.not_before,
            not_after: parsed.not_after,
        })
        .await?;
    state.tls.bump();
    crate::service::audit(state, u, "certificate.upload", &row.names).await;
    Ok(row.into())
}

pub async fn delete(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    u.require_admin()?;
    state.db.delete_certificate(id).await?;
    state.tls.bump();
    state.tls.wake.notify_one();
    crate::service::audit(state, u, "certificate.delete", id).await;
    Ok(())
}

/// Request renewal now, even for fresh certificates.
pub async fn renew(state: &AppState, u: &AuthUser, name: Option<String>) -> ApiResult<Vec<String>> {
    u.require_admin()?;
    let names = state.tls_names().await?;
    let selected: Vec<String> = match name {
        Some(n) => {
            let n = n.trim().to_ascii_lowercase();
            if !names.contains(&n) {
                return Err(ApiError::BadRequest(format!(
                    "{n} is not a domain with HTTPS enabled"
                )));
            }
            vec![n]
        }
        None => names,
    };
    if let Ok(mut f) = state.tls.forced.lock() {
        f.extend(selected.iter().cloned());
    }
    for n in &selected {
        state.db.reset_acme_backoff(Some(n)).await?;
    }
    state.tls.wake.notify_one();
    crate::service::audit(state, u, "certificate.renew", &selected.join(",")).await;
    Ok(selected)
}

#[derive(Debug, Serialize)]
pub struct AcmeSettingsView {
    pub enabled: bool,
    pub directory: String,
    pub email: Option<String>,
    pub challenge: String,
    pub cloudflare_configured: bool,
    pub proxy_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct AcmeSettingsInput {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub challenge: Option<String>,
    /// `Some("")` removes the stored token.
    #[serde(default)]
    pub cloudflare_api_token: Option<String>,
}

pub async fn get_settings(state: &AppState) -> ApiResult<AcmeSettingsView> {
    Ok(AcmeSettingsView {
        enabled: state.cfg.acme.enabled,
        directory: state.cfg.acme.directory.clone(),
        email: state
            .db
            .get_setting(SETTING_EMAIL)
            .await?
            .filter(|e| !e.is_empty()),
        challenge: state
            .db
            .get_setting(SETTING_CHALLENGE)
            .await?
            .unwrap_or_else(|| "http-01".into()),
        cloudflare_configured: state.db.get_setting(SETTING_CLOUDFLARE).await?.is_some(),
        proxy_enabled: state.cfg.proxy.enabled,
    })
}

fn valid_email(e: &str) -> bool {
    let Some((local, domain)) = e.split_once('@') else {
        return false;
    };
    e.len() <= 254
        && !local.is_empty()
        && domain.contains('.')
        && !e.contains(|c: char| {
            c.is_whitespace() || c.is_control() || c == ',' || c == '<' || c == '>'
        })
}

pub async fn put_settings(
    state: &AppState,
    u: &AuthUser,
    input: AcmeSettingsInput,
) -> ApiResult<AcmeSettingsView> {
    u.require_admin()?;
    if let Some(email) = &input.email {
        let email = email.trim();
        if !email.is_empty() && !valid_email(email) {
            return Err(ApiError::BadRequest("invalid e-mail address".into()));
        }
        let old = state
            .db
            .get_setting(SETTING_EMAIL)
            .await?
            .unwrap_or_default();
        if old != email {
            state.db.set_setting(SETTING_EMAIL, email).await?;
            // The account carries the contact; register a fresh one.
            state.db.delete_acme_accounts().await?;
        }
    }
    if let Some(c) = &input.challenge {
        if c != "http-01" && c != "dns-01" {
            return Err(ApiError::BadRequest(
                "challenge must be http-01 or dns-01".into(),
            ));
        }
        state.db.set_setting(SETTING_CHALLENGE, c).await?;
    }
    if let Some(token) = &input.cloudflare_api_token {
        let token = token.trim();
        if token.is_empty() {
            sqlx_delete_setting(state, SETTING_CLOUDFLARE).await?;
        } else {
            let cf = Cloudflare::new(token.to_string())
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            cf.verify_token()
                .await
                .map_err(|e| ApiError::BadRequest(format!("Cloudflare token check failed: {e}")))?;
            let enc = state
                .secrets
                .encrypt(token.as_bytes(), &setting_aad(SETTING_CLOUDFLARE))
                .map_err(|e| ApiError::Internal(e.to_string()))?;
            state.db.set_setting(SETTING_CLOUDFLARE, &enc).await?;
        }
    }
    crate::service::audit(state, u, "acme.settings", "acme").await;
    state.tls.wake.notify_one();
    get_settings(state).await
}

async fn sqlx_delete_setting(state: &AppState, key: &str) -> ApiResult<()> {
    state.db.delete_setting(key).await?;
    Ok(())
}

// ------------------------------------------------------------ ACME manager

/// HTTP-01 responses are served by the proxy from the TLS snapshot.
struct ProxyResponder {
    state: AppState,
}

#[async_trait]
impl Http01Responder for ProxyResponder {
    async fn present(&self, token: &str, key_authorization: &str) -> ambideploy_acme::Result<()> {
        if !ambideploy_core::tls::valid_challenge_token(token) {
            return Err(AcmeError::Challenge("CA sent a malformed token".into()));
        }
        if let Ok(mut m) = self.state.tls.challenges.lock() {
            m.insert(token.to_string(), key_authorization.to_string());
        }
        let generation = self.state.tls.bump();
        if self
            .state
            .tls
            .wait_seen(generation, PROXY_ACK_TIMEOUT)
            .await
        {
            // A name served by a remote proxy is validated there. If that proxy
            // is not running, the CA's check fails and says so.
            for server in self.state.edges.live() {
                if !self
                    .state
                    .edges
                    .wait_challenge(&server, token, PROXY_ACK_TIMEOUT)
                    .await
                {
                    tracing::warn!(%server, "a remote proxy did not confirm the challenge");
                }
            }
            Ok(())
        } else {
            Err(AcmeError::Challenge(
                "the proxy did not confirm the challenge; is ambideploy-proxy running?".into(),
            ))
        }
    }

    async fn cleanup(&self, token: &str) {
        if let Ok(mut m) = self.state.tls.challenges.lock() {
            m.remove(token);
        }
        self.state.tls.bump();
    }
}

/// Public CAs only issue for names under a public suffix. Reject the
/// obvious non-public ones up front instead of spending rate limit.
fn acme_eligible(name: &str) -> Result<(), &'static str> {
    let host = name.strip_prefix("*.").unwrap_or(name);
    if host.parse::<IpAddr>().is_ok() {
        return Err("certificates for IP addresses are not issued automatically");
    }
    let tld = host.rsplit('.').next().unwrap_or("");
    if !host.contains('.') {
        return Err("single-label names cannot get public certificates");
    }
    if matches!(
        tld,
        "localhost"
            | "local"
            | "test"
            | "example"
            | "invalid"
            | "internal"
            | "lan"
            | "home"
            | "arpa"
            | "localdomain"
    ) {
        return Err("this name is not publicly resolvable; upload a certificate instead");
    }
    Ok(())
}

/// Delay before the next attempt after `failures` consecutive failures.
fn retry_delay(failures: i64, rate_limited: bool) -> i64 {
    let exp = failures.clamp(1, 10) - 1;
    let base = (300i64 << exp).min(86_400);
    if rate_limited {
        base.max(3 * 3600)
    } else {
        base
    }
}

/// Run the manager until the process exits.
pub async fn run(state: AppState) {
    if !state.cfg.acme.enabled {
        tracing::info!("automatic certificates are disabled in the configuration");
        return;
    }
    let interval = Duration::from_secs(state.cfg.acme.check_interval_secs.max(60));
    tokio::time::sleep(Duration::from_secs(3)).await;
    loop {
        if let Err(e) = tick(&state).await {
            tracing::warn!(error = %e, "certificate check failed");
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = state.tls.wake.notified() => {}
        }
    }
}

struct Ctx {
    client: Option<AcmeClient>,
    cloudflare: Option<Arc<Cloudflare>>,
    challenge: String,
}

async fn load_client(state: &AppState) -> Result<AcmeClient, String> {
    let directory =
        ambideploy_acme::directory_url(&state.cfg.acme.directory).map_err(|e| e.to_string())?;
    let stored = match state
        .db
        .get_acme_account(&directory)
        .await
        .map_err(|e| e.to_string())?
    {
        Some(enc) => Some(
            state
                .secrets
                .decrypt_string(&enc, &account_aad(&directory))
                .map_err(|e| format!("stored ACME account: {e}"))?,
        ),
        None => None,
    };
    let email = state
        .db
        .get_setting(SETTING_EMAIL)
        .await
        .map_err(|e| e.to_string())?;
    let email = email.filter(|e| !e.is_empty());
    let (client, created) = AcmeClient::connect(
        &directory,
        state.cfg.acme.root_ca.as_deref(),
        stored.as_deref(),
        email.as_deref(),
    )
    .await
    .map_err(|e| e.to_string())?;
    if let Some(creds) = created {
        let enc = state
            .secrets
            .encrypt(creds.as_bytes(), &account_aad(&directory))
            .map_err(|e| e.to_string())?;
        state
            .db
            .put_acme_account(&directory, &enc, email.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        tracing::info!(directory = %directory, "registered ACME account");
    }
    Ok(client)
}

/// One pass: issue missing certificates and renew those that are due.
pub async fn tick(state: &AppState) -> Result<(), String> {
    let names = state.tls_names().await.map_err(|e| e.to_string())?;
    if state
        .db
        .prune_acme(&names)
        .await
        .map_err(|e| e.to_string())?
        > 0
    {
        state.tls.bump();
    }
    let forced: HashSet<String> = state
        .tls
        .forced
        .lock()
        .map(|mut f| std::mem::take(&mut *f))
        .unwrap_or_default();
    let mut ctx = Ctx {
        client: None,
        cloudflare: None,
        challenge: state
            .db
            .get_setting(SETTING_CHALLENGE)
            .await
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| "http-01".into()),
    };
    if let Some(enc) = state
        .db
        .get_setting(SETTING_CLOUDFLARE)
        .await
        .map_err(|e| e.to_string())?
    {
        match state
            .secrets
            .decrypt_string(&enc, &setting_aad(SETTING_CLOUDFLARE))
        {
            Ok(t) => match Cloudflare::new(t) {
                Ok(cf) => {
                    ctx.cloudflare = Some(Arc::new(cf.with_propagation_delay(Duration::from_secs(
                        state.cfg.acme.dns_propagation_secs,
                    ))))
                }
                Err(e) => tracing::warn!(error = %e, "stored Cloudflare token is unusable"),
            },
            Err(e) => tracing::warn!(error = %e, "cannot decrypt Cloudflare token"),
        }
    }
    for name in names {
        let now = now();
        let certs = state
            .db
            .list_certificates()
            .await
            .map_err(|e| e.to_string())?;
        let fresh = best_cert(&certs, &name, now)
            .is_some_and(|c| renew_at(c.not_before, c.not_after) > now);
        if fresh && !forced.contains(&name) {
            continue;
        }
        let order = state
            .db
            .get_acme_order(&name)
            .await
            .map_err(|e| e.to_string())?;
        if order.as_ref().is_some_and(|o| o.next_attempt_at > now) && !forced.contains(&name) {
            continue;
        }
        let failures = order.as_ref().map(|o| o.failures).unwrap_or(0) + 1;
        if let Err(why) = acme_eligible(&name) {
            let _ = state.db.mark_acme_failed(&name, why, now + 86_400).await;
            continue;
        }
        let solver = match choose_solver(state, &ctx, &name) {
            Ok(s) => s,
            Err(why) => {
                let _ = state.db.mark_acme_failed(&name, &why, now + 3600).await;
                continue;
            }
        };
        if ctx.client.is_none() {
            match load_client(state).await {
                Ok(c) => ctx.client = Some(c),
                Err(e) => {
                    // Account problems affect every name: stop this pass.
                    let _ = state
                        .db
                        .mark_acme_failed(
                            &name,
                            &format!("ACME account: {e}"),
                            now + retry_delay(failures, false),
                        )
                        .await;
                    return Err(format!("ACME account: {e}"));
                }
            }
        }
        let client = ctx.client.as_ref().expect("client loaded above");
        let _ = state.db.mark_acme_issuing(&name, solver.kind()).await;
        tracing::info!(name = %name, challenge = solver.kind(), "requesting certificate");
        let result = tokio::time::timeout(
            ISSUE_TIMEOUT,
            client.issue(std::slice::from_ref(&name), &solver),
        )
        .await;
        let outcome = match result {
            Err(_) => Err(("certificate order timed out".to_string(), false)),
            Ok(Err(e)) => Err((e.to_string(), e.is_rate_limited())),
            Ok(Ok(issued)) => store_issued(state, &name, issued)
                .await
                .map_err(|e| (e, false)),
        };
        match outcome {
            Ok(()) => {
                tracing::info!(name = %name, "certificate issued");
                let _ = state
                    .db
                    .audit(None, "certificate.issued", Some(&name), None, None)
                    .await;
            }
            Err((msg, rate_limited)) => {
                let delay = retry_delay(failures, rate_limited);
                tracing::warn!(name = %name, error = %msg, retry_in_secs = delay, "certificate request failed");
                let _ = state
                    .db
                    .mark_acme_failed(&name, &truncate(&msg, 1000), now + delay)
                    .await;
            }
        }
    }
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

fn choose_solver(state: &AppState, ctx: &Ctx, name: &str) -> Result<Solver, String> {
    let wildcard = name.starts_with("*.");
    if wildcard || ctx.challenge == "dns-01" {
        return match &ctx.cloudflare {
            Some(cf) => Ok(Solver::Dns01(cf.clone())),
            None if wildcard => Err(
                "wildcard certificates need DNS-01: add a Cloudflare API token in SSL settings"
                    .into(),
            ),
            None => Err("DNS-01 is selected but no Cloudflare API token is configured".into()),
        };
    }
    if !state.cfg.proxy.enabled {
        return Err(
            "HTTP-01 needs the built-in proxy on port 80; use DNS-01 or upload a certificate"
                .into(),
        );
    }
    Ok(Solver::Http01(Arc::new(ProxyResponder {
        state: state.clone(),
    })))
}

async fn store_issued(
    state: &AppState,
    name: &str,
    issued: ambideploy_acme::Issued,
) -> Result<(), String> {
    let parsed = parse_bundle(&issued.cert_pem, &issued.key_pem, Some(now()))
        .map_err(|e| format!("CA returned an unusable certificate: {e}"))?;
    if !covers(&parsed.names, name) {
        return Err(format!(
            "CA returned a certificate that does not cover {name}"
        ));
    }
    let id = new_id();
    let key_enc = state
        .secrets
        .encrypt(issued.key_pem.as_bytes(), &cert_aad(&id))
        .map_err(|e| e.to_string())?;
    state
        .db
        .store_acme_certificate(
            name,
            &NewCertificate {
                id,
                names: parsed.names,
                source: "acme",
                issuer: parsed.issuer,
                cert_pem: issued.cert_pem,
                key_enc,
                not_before: parsed.not_before,
                not_after: parsed.not_after,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    state.tls.bump();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eligibility() {
        assert!(acme_eligible("app.example.com").is_ok());
        assert!(acme_eligible("*.example.com").is_ok());
        assert!(acme_eligible("app.localhost").is_err());
        assert!(acme_eligible("printer.local").is_err());
        assert!(acme_eligible("intranet").is_err());
        assert!(acme_eligible("10.0.0.1").is_err());
    }

    #[test]
    fn backoff() {
        assert_eq!(retry_delay(1, false), 300);
        assert_eq!(retry_delay(2, false), 600);
        assert_eq!(retry_delay(30, false), 86_400);
        assert_eq!(retry_delay(1, true), 3 * 3600);
    }

    #[test]
    fn email_validation() {
        assert!(valid_email("ops@example.com"));
        assert!(!valid_email("ops@example"));
        assert!(!valid_email("a b@example.com"));
        assert!(!valid_email("x@y.com,evil@z.com"));
    }

    #[test]
    fn wildcard_coverage_rules() {
        let names = vec!["*.example.com".to_string()];
        assert!(covers(&names, "a.example.com"));
        assert!(covers(&names, "*.example.com"));
        assert!(!covers(&["a.example.com".to_string()], "*.example.com"));
    }
}
