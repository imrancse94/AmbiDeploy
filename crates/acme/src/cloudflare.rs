//! Cloudflare DNS API client for DNS-01 challenges (TXT records only).
//!
//! Needs an API token with `Zone:Read` and `DNS:Edit` on the zones that
//! hold the certificate names. The token is never logged.

use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

use crate::{AcmeError, DnsProvider, Result};

pub const API_BASE: &str = "https://api.cloudflare.com/client/v4";
const MAX_RESPONSE: usize = 1024 * 1024;

type Https = hyper_rustls::HttpsConnector<HttpConnector>;

pub struct Cloudflare {
    token: String,
    base: String,
    client: Client<Https, Full<Bytes>>,
    propagation: Duration,
}

impl std::fmt::Debug for Cloudflare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cloudflare")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl Cloudflare {
    pub fn new(token: String) -> Result<Self> {
        Self::with_base_url(token, API_BASE)
    }

    /// `base` must be HTTPS; plain HTTP is accepted only on loopback (tests).
    pub fn with_base_url(token: String, base: &str) -> Result<Self> {
        let base = base.trim_end_matches('/').to_string();
        let loopback = base.starts_with("http://127.0.0.1:") || base.starts_with("http://[::1]:");
        if !base.starts_with("https://") && !loopback {
            return Err(AcmeError::Config(
                "Cloudflare API URL must use https".into(),
            ));
        }
        if token.trim().is_empty() || token.len() > 512 || token.contains(char::is_whitespace) {
            return Err(AcmeError::Config(
                "Cloudflare API token is malformed".into(),
            ));
        }
        crate::install_crypto_provider();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .map_err(|e| AcmeError::Config(format!("cannot load trusted CA roots: {e}")))?;
        let connector = if loopback {
            connector.https_or_http()
        } else {
            connector.https_only()
        }
        .enable_http1()
        .build();
        Ok(Self {
            token,
            base,
            client: Client::builder(TokioExecutor::new()).build(connector),
            propagation: Duration::from_secs(20),
        })
    }

    pub fn with_propagation_delay(mut self, d: Duration) -> Self {
        self.propagation = d;
        self
    }

    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let req = http::Request::builder()
            .method(method)
            .uri(format!("{}{}", self.base, path))
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                body.map(|b| b.to_string()).unwrap_or_default(),
            )))
            .map_err(|e| AcmeError::Dns(e.to_string()))?;
        let resp = tokio::time::timeout(Duration::from_secs(30), self.client.request(req))
            .await
            .map_err(|_| AcmeError::Dns("Cloudflare API timed out".into()))?
            .map_err(|e| AcmeError::Dns(format!("Cloudflare API unreachable: {e}")))?;
        let status = resp.status();
        let body = http_body_util::Limited::new(resp.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|e| AcmeError::Dns(format!("Cloudflare API response: {e}")))?
            .to_bytes();
        let v: Value = serde_json::from_slice(&body).map_err(|_| {
            AcmeError::Dns(format!(
                "Cloudflare API returned HTTP {status} without JSON"
            ))
        })?;
        if v.get("success").and_then(Value::as_bool) != Some(true) {
            let msg = v
                .get("errors")
                .and_then(Value::as_array)
                .map(|errs| {
                    errs.iter()
                        .filter_map(|e| e.get("message").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(AcmeError::Dns(format!("Cloudflare API: {msg}")));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Check that the token is valid (does not prove zone permissions).
    pub async fn verify_token(&self) -> Result<()> {
        self.call("GET", "/user/tokens/verify", None)
            .await
            .map(|_| ())
    }

    /// The zone holding `fqdn`: the longest suffix Cloudflare knows.
    async fn zone_id(&self, fqdn: &str) -> Result<String> {
        let labels: Vec<&str> = fqdn.split('.').collect();
        for i in 0..labels.len().saturating_sub(1) {
            let candidate = labels[i..].join(".");
            if !valid_name(&candidate) {
                continue;
            }
            let r = self
                .call(
                    "GET",
                    &format!("/zones?name={candidate}&status=active"),
                    None,
                )
                .await?;
            if let Some(id) = r
                .as_array()
                .and_then(|a| a.first())
                .and_then(|z| z.get("id"))
                .and_then(Value::as_str)
                && valid_id(id)
            {
                return Ok(id.to_string());
            }
        }
        Err(AcmeError::Dns(format!(
            "no Cloudflare zone for {fqdn} is visible to this API token"
        )))
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    async fn present(&self, fqdn: &str, value: &str) -> Result<String> {
        if !valid_name(fqdn) {
            return Err(AcmeError::Dns(format!("invalid record name {fqdn}")));
        }
        let zone = self.zone_id(fqdn).await?;
        let r = self
            .call(
                "POST",
                &format!("/zones/{zone}/dns_records"),
                Some(json!({
                    "type": "TXT", "name": fqdn, "content": value, "ttl": 60,
                    "comment": "AmbiDeploy ACME challenge",
                })),
            )
            .await?;
        let id = r
            .get("id")
            .and_then(Value::as_str)
            .filter(|i| valid_id(i))
            .ok_or_else(|| AcmeError::Dns("Cloudflare returned no record id".into()))?;
        tracing::info!(record = fqdn, "created DNS-01 TXT record");
        Ok(format!("{zone}/{id}"))
    }

    async fn cleanup(&self, handle: &str) {
        let Some((zone, id)) = handle.split_once('/') else {
            return;
        };
        if !valid_id(zone) || !valid_id(id) {
            return;
        }
        if let Err(e) = self
            .call("DELETE", &format!("/zones/{zone}/dns_records/{id}"), None)
            .await
        {
            tracing::warn!(error = %e, "could not delete DNS-01 TXT record");
        }
    }

    fn propagation_delay(&self) -> Duration {
        self.propagation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::{Path, Query, State};
    use axum::http::HeaderMap;
    use axum::routing::{delete, get, post};

    type Log = Arc<Mutex<Vec<String>>>;

    fn authed(h: &HeaderMap) -> bool {
        h.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer tok123")
    }

    async fn zones(
        State(log): State<Log>,
        h: HeaderMap,
        Query(q): Query<std::collections::HashMap<String, String>>,
    ) -> axum::Json<Value> {
        assert!(authed(&h));
        let name = q.get("name").cloned().unwrap_or_default();
        log.lock().unwrap().push(format!("zone {name}"));
        let result = if name == "example.com" {
            json!([{ "id": "zone1" }])
        } else {
            json!([])
        };
        axum::Json(json!({ "success": true, "errors": [], "result": result }))
    }

    async fn create(
        State(log): State<Log>,
        h: HeaderMap,
        Path(zone): Path<String>,
        axum::Json(b): axum::Json<Value>,
    ) -> axum::Json<Value> {
        assert!(authed(&h));
        log.lock().unwrap().push(format!(
            "create {zone} {} {} {}",
            b["type"], b["name"], b["content"]
        ));
        axum::Json(json!({ "success": true, "errors": [], "result": { "id": "rec9" } }))
    }

    async fn remove(
        State(log): State<Log>,
        Path((zone, id)): Path<(String, String)>,
    ) -> axum::Json<Value> {
        log.lock().unwrap().push(format!("delete {zone} {id}"));
        axum::Json(json!({ "success": true, "errors": [], "result": { "id": id } }))
    }

    async fn verify(h: HeaderMap) -> axum::Json<Value> {
        if authed(&h) {
            axum::Json(json!({ "success": true, "errors": [], "result": { "status": "active" } }))
        } else {
            axum::Json(
                json!({ "success": false, "errors": [{ "code": 1000, "message": "Invalid API Token" }] }),
            )
        }
    }

    async fn mock() -> (String, Log) {
        let log: Log = Arc::default();
        let app = Router::new()
            .route("/client/v4/zones", get(zones))
            .route("/client/v4/zones/{zone}/dns_records", post(create))
            .route("/client/v4/zones/{zone}/dns_records/{id}", delete(remove))
            .route("/client/v4/user/tokens/verify", get(verify))
            .with_state(log.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}/client/v4"), log)
    }

    #[tokio::test]
    async fn txt_record_lifecycle() {
        let (base, log) = mock().await;
        let cf = Cloudflare::with_base_url("tok123".into(), &base).unwrap();
        cf.verify_token().await.unwrap();
        let h = cf
            .present("_acme-challenge.app.example.com", "abc-123")
            .await
            .unwrap();
        assert_eq!(h, "zone1/rec9");
        cf.cleanup(&h).await;
        let log = log.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                "zone _acme-challenge.app.example.com",
                "zone app.example.com",
                "zone example.com",
                "create zone1 \"TXT\" \"_acme-challenge.app.example.com\" \"abc-123\"",
                "delete zone1 rec9",
            ]
        );
        let bad = Cloudflare::with_base_url("wrong".into(), &base).unwrap();
        let e = bad.verify_token().await.unwrap_err().to_string();
        assert!(e.contains("Invalid API Token"), "{e}");
    }

    #[test]
    fn refuses_plain_http_and_bad_tokens() {
        assert!(Cloudflare::with_base_url("t".into(), "http://api.example.com").is_err());
        assert!(Cloudflare::with_base_url("has space".into(), API_BASE).is_err());
        assert!(Cloudflare::with_base_url(" ".into(), API_BASE).is_err());
    }
}
