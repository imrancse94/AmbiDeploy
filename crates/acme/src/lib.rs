//! ACME (RFC 8555) certificate issuance on top of `instant-acme`.
//!
//! This crate only speaks the protocol: account management, orders,
//! HTTP-01 and DNS-01 challenge orchestration and the Cloudflare DNS API.
//! Scheduling, storage of keys and publication to the proxy live in the
//! control plane, which owns the database and the master key.

pub mod cloudflare;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};

#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    #[error("ACME server error: {0}")]
    Protocol(#[from] instant_acme::Error),
    #[error("{0}")]
    Config(String),
    #[error("challenge setup failed: {0}")]
    Challenge(String),
    #[error("order failed: {0}")]
    Order(String),
    #[error("DNS provider error: {0}")]
    Dns(String),
}

impl AcmeError {
    /// The CA refused because of a rate limit; retry much later.
    pub fn is_rate_limited(&self) -> bool {
        match self {
            AcmeError::Protocol(instant_acme::Error::Api(p)) => p
                .r#type
                .as_deref()
                .is_some_and(|t| t.ends_with(":rateLimited")),
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, AcmeError>;

/// Resolve a directory setting: `production`, `staging` or an `https://` URL.
pub fn directory_url(setting: &str) -> Result<String> {
    match setting.trim() {
        "" | "production" => Ok(LetsEncrypt::Production.url().to_string()),
        "staging" => Ok(LetsEncrypt::Staging.url().to_string()),
        u if u.starts_with("https://") => Ok(u.to_string()),
        other => Err(AcmeError::Config(format!(
            "ACME directory must be 'production', 'staging' or an https:// URL, not '{other}'"
        ))),
    }
}

/// rustls needs a process-wide crypto provider. Use ring, the provider
/// Pingora 0.9 is built with, so one binary carries one crypto library.
/// rustls 0.23.48 deprecates ring's provider because it has no post-quantum
/// key exchange; moving to aws-lc-rs needs Pingora support first.
#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ =
        rustls::crypto::CryptoProvider::install_default(rustls::crypto::ring::default_provider());
}

/// Serves HTTP-01 key authorizations (the proxy answers
/// `/.well-known/acme-challenge/<token>` on port 80).
#[async_trait]
pub trait Http01Responder: Send + Sync {
    /// Make `key_authorization` available for `token`. Must only return once
    /// the response is actually being served.
    async fn present(&self, token: &str, key_authorization: &str) -> Result<()>;
    async fn cleanup(&self, token: &str);
}

/// Publishes DNS-01 TXT records.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Create a TXT record; returns an opaque handle for [`Self::cleanup`].
    async fn present(&self, fqdn: &str, value: &str) -> Result<String>;
    async fn cleanup(&self, handle: &str);
    /// How long to wait after creating records before asking the CA to check.
    fn propagation_delay(&self) -> Duration;
}

/// How a certificate's names are validated.
pub enum Solver {
    Http01(Arc<dyn Http01Responder>),
    Dns01(Arc<dyn DnsProvider>),
}

impl Solver {
    pub fn kind(&self) -> &'static str {
        match self {
            Solver::Http01(_) => "http-01",
            Solver::Dns01(_) => "dns-01",
        }
    }
}

/// A newly issued certificate. `key_pem` is secret.
pub struct Issued {
    pub cert_pem: String,
    pub key_pem: String,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct AcmeClient {
    account: Account,
}

impl AcmeClient {
    /// Restore the stored account or register a new one. Returns the client
    /// and, when an account was created, its credentials (JSON, secret) for
    /// the caller to persist encrypted.
    ///
    /// `root_ca` trusts a private test CA (Pebble); production uses the
    /// platform's trust store. TLS verification is never disabled.
    pub async fn connect(
        directory: &str,
        root_ca: Option<&Path>,
        stored: Option<&str>,
        email: Option<&str>,
    ) -> Result<(Self, Option<String>)> {
        install_crypto_provider();
        let builder = || match root_ca {
            Some(p) => Account::builder_with_root(p),
            None => Account::builder(),
        };
        if let Some(creds) = stored {
            let creds: AccountCredentials = serde_json::from_str(creds).map_err(|e| {
                AcmeError::Config(format!("stored ACME account is unreadable: {e}"))
            })?;
            let account = builder()?.from_credentials(creds).await?;
            return Ok((Self { account }, None));
        }
        let contact = email.map(|e| format!("mailto:{e}"));
        let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
        let (account, creds) = builder()?
            .create(
                &NewAccount {
                    contact: &contact,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                directory.to_string(),
                None,
            )
            .await?;
        let json = serde_json::to_string(&creds)
            .map_err(|e| AcmeError::Config(format!("cannot serialize ACME account: {e}")))?;
        Ok((Self { account }, Some(json)))
    }

    /// Run one order for `names` to completion. Challenge responses are
    /// always cleaned up, whether the order succeeds or not.
    pub async fn issue(&self, names: &[String], solver: &Solver) -> Result<Issued> {
        let identifiers: Vec<Identifier> =
            names.iter().map(|n| Identifier::Dns(n.clone())).collect();
        let mut order = self.account.new_order(&NewOrder::new(&identifiers)).await?;
        let mut tokens: Vec<String> = Vec::new();
        let mut records: Vec<String> = Vec::new();
        let result = self
            .drive(&mut order, solver, &mut tokens, &mut records)
            .await;
        match solver {
            Solver::Http01(r) => {
                for t in &tokens {
                    r.cleanup(t).await;
                }
            }
            Solver::Dns01(d) => {
                for h in &records {
                    d.cleanup(h).await;
                }
            }
        }
        result
    }

    async fn drive(
        &self,
        order: &mut instant_acme::Order,
        solver: &Solver,
        tokens: &mut Vec<String>,
        records: &mut Vec<String>,
    ) -> Result<Issued> {
        let ctype = match solver {
            Solver::Http01(_) => ChallengeType::Http01,
            Solver::Dns01(_) => ChallengeType::Dns01,
        };
        // Present every challenge first, then (after DNS propagation) tell
        // the CA they are ready.
        let mut pending = 0usize;
        {
            let mut authzs = order.authorizations();
            while let Some(a) = authzs.next().await {
                let mut authz = a?;
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => {
                        return Err(AcmeError::Order(format!(
                            "authorization for {} is {other:?}",
                            authz.identifier()
                        )));
                    }
                }
                let ident = authz.identifier().to_string();
                let ch = authz.challenge(ctype.clone()).ok_or_else(|| {
                    AcmeError::Challenge(format!(
                        "the CA offers no {} challenge for {ident}",
                        solver.kind()
                    ))
                })?;
                let key_auth = ch.key_authorization();
                match solver {
                    Solver::Http01(r) => {
                        r.present(&ch.token, key_auth.as_str()).await?;
                        tokens.push(ch.token.clone());
                    }
                    Solver::Dns01(d) => {
                        let Identifier::Dns(base) = ch.identifier().identifier else {
                            return Err(AcmeError::Challenge("DNS-01 needs a DNS name".into()));
                        };
                        let fqdn = format!("_acme-challenge.{}", dns_base(base));
                        records.push(d.present(&fqdn, &key_auth.dns_value()).await?);
                    }
                }
                pending += 1;
            }
        }
        if pending > 0 {
            if let Solver::Dns01(d) = solver {
                tokio::time::sleep(d.propagation_delay()).await;
            }
            let mut authzs = order.authorizations();
            while let Some(a) = authzs.next().await {
                let mut authz = a?;
                if authz.status != AuthorizationStatus::Pending {
                    continue;
                }
                if let Some(mut ch) = authz.challenge(ctype.clone()) {
                    ch.set_ready().await?;
                }
            }
        }

        let poll = RetryPolicy::new()
            .initial_delay(Duration::from_secs(1))
            .backoff(1.5)
            .timeout(Duration::from_secs(180));
        let status = order.poll_ready(&poll).await?;
        if status != OrderStatus::Ready {
            return Err(AcmeError::Order(order_problem(order, status).await));
        }
        let key_pem = order.finalize().await?;
        let cert_pem = order.poll_certificate(&poll).await?;
        Ok(Issued { cert_pem, key_pem })
    }
}

/// The DNS name a challenge record lives under (`*.a.com` → `a.com`).
fn dns_base(name: &str) -> &str {
    name.strip_prefix("*.").unwrap_or(name)
}

/// Describe why an order did not become ready, using the per-challenge
/// errors the CA reported.
async fn order_problem(order: &mut instant_acme::Order, status: OrderStatus) -> String {
    let mut out = Vec::new();
    let mut authzs = order.authorizations();
    while let Some(Ok(mut a)) = authzs.next().await {
        let _ = a.refresh().await;
        let ident = a.identifier().to_string();
        for c in &a.challenges {
            if let Some(e) = &c.error {
                out.push(format!(
                    "{ident}: {}",
                    e.detail.clone().unwrap_or_else(|| format!("{e}"))
                ));
            }
        }
    }
    if out.is_empty() {
        format!("order ended in state {status:?}")
    } else {
        out.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories() {
        assert!(directory_url("production").unwrap().contains("acme-v02"));
        assert!(directory_url("staging").unwrap().contains("staging"));
        assert_eq!(
            directory_url("https://localhost:14000/dir").unwrap(),
            "https://localhost:14000/dir"
        );
        assert!(directory_url("http://insecure/dir").is_err());
        assert_eq!(dns_base("*.example.com"), "example.com");
        assert_eq!(dns_base("a.example.com"), "a.example.com");
    }
}
