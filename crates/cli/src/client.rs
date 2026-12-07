//! CLI commands that talk to the local REST API with an API token
//! (`AMBIDEPLOY_TOKEN`, created via `POST /api/v1/tokens`).

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::Value;

use ambideploy_core::config::Config;
use ambideploy_core::routing::{RouteSnapshot, RoutingTable, UpstreamPolicy};

use crate::{AppCmd, ProxyCmd, SslCmd};

struct Api {
    addr: std::net::SocketAddr,
    token: String,
}

impl Api {
    fn from_env() -> Result<Self, String> {
        let cfg = Config::load(None)?;
        let token = std::env::var("AMBIDEPLOY_TOKEN").map_err(|_| {
            "set AMBIDEPLOY_TOKEN to an API token (create one with POST /api/v1/tokens)".to_string()
        })?;
        let addr = std::env::var("AMBIDEPLOY_API")
            .ok()
            .and_then(|a| a.parse().ok())
            .unwrap_or(cfg.core.listen);
        Ok(Self { addr, token })
    }

    fn call(&self, method: &str, path: &str) -> Result<Value, String> {
        self.call_with(method, path, Value::Object(Default::default()))
    }

    fn call_with(&self, method: &str, path: &str, body: Value) -> Result<Value, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async {
            let stream = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect(self.addr),
            )
            .await
            .map_err(|_| "connection timed out".to_string())?
            .map_err(|e| format!("cannot reach {}: {e}", self.addr))?;
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| e.to_string())?;
            tokio::spawn(conn);
            let req = hyper::Request::builder()
                .method(method)
                .uri(format!("/api/v1{path}"))
                .header("host", self.addr.to_string())
                .header("authorization", format!("Bearer {}", self.token))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body.to_string())))
                .map_err(|e| e.to_string())?;
            let resp = tx.send_request(req).await.map_err(|e| e.to_string())?;
            let status = resp.status();
            let body = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            if status.as_u16() == 204 {
                return Ok(Value::Null);
            }
            let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            if !status.is_success() {
                return Err(v["error"]["message"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| status.to_string()));
            }
            Ok(v["data"].clone())
        })
    }
}

pub fn app(cmd: AppCmd) -> Result<(), String> {
    let api = Api::from_env()?;
    match cmd {
        AppCmd::List => {
            let apps = api.call("GET", "/applications")?;
            println!("{:38} {:20} {:6} IMAGE", "ID", "NAME", "PORT");
            for a in apps.as_array().cloned().unwrap_or_default() {
                println!(
                    "{:38} {:20} {:6} {}",
                    a["id"].as_str().unwrap_or(""),
                    a["name"].as_str().unwrap_or(""),
                    a["internal_port"],
                    a["image"].as_str().unwrap_or("")
                );
            }
        }
        AppCmd::Deploy { id } => {
            let d = api.call("POST", &format!("/applications/{}/deploy", seg(&id)))?;
            println!("deployment {} queued", d["id"].as_str().unwrap_or(""));
        }
        AppCmd::Rollback { deployment_id } => {
            let d = api.call(
                "POST",
                &format!("/deployments/{}/rollback", seg(&deployment_id)),
            )?;
            println!(
                "rollback deployment {} queued",
                d["id"].as_str().unwrap_or("")
            );
        }
        AppCmd::Deployments { id } => {
            let list = api.call("GET", &format!("/deployments?app_id={}&limit=20", seg(&id)))?;
            for d in list.as_array().cloned().unwrap_or_default() {
                println!(
                    "{} {:22} {}",
                    d["id"].as_str().unwrap_or(""),
                    d["status"].as_str().unwrap_or(""),
                    d["image"].as_str().unwrap_or("")
                );
            }
        }
        AppCmd::Logs { deployment_id } => {
            let logs = api.call(
                "GET",
                &format!("/deployments/{}/logs?limit=5000", seg(&deployment_id)),
            )?;
            for l in logs.as_array().cloned().unwrap_or_default() {
                println!("{}", l["line"].as_str().unwrap_or(""));
            }
        }
    }
    Ok(())
}

pub fn proxy(cmd: ProxyCmd) -> Result<(), String> {
    let api = Api::from_env()?;
    match cmd {
        ProxyCmd::Status => println!(
            "{}",
            serde_json::to_string_pretty(&api.call("GET", "/proxy/status")?).unwrap_or_default()
        ),
        ProxyCmd::Routes => println!(
            "{}",
            serde_json::to_string_pretty(&api.call("GET", "/proxy/routes")?).unwrap_or_default()
        ),
        ProxyCmd::Reload => {
            let v = api.call("POST", "/proxy/reload")?;
            println!("routes published (version {})", v["version"]);
        }
        ProxyCmd::Validate => {
            let v = api.call("GET", "/proxy/routes")?;
            if v.is_null() {
                println!("no routes stored");
                return Ok(());
            }
            let snap: RouteSnapshot = serde_json::from_value(v).map_err(|e| e.to_string())?;
            let cfg = Config::load(None)?;
            RoutingTable::build(
                &snap,
                UpstreamPolicy {
                    allow_loopback: cfg.proxy.allow_loopback_upstreams,
                },
            )
            .map_err(|e| e.to_string())?;
            println!(
                "routing table v{} is valid ({} routes)",
                snap.version,
                snap.routes.len()
            );
        }
    }
    Ok(())
}

fn date(ts: i64) -> String {
    ambideploy_dashboard::fmt_time(ts)
}

pub fn ssl(cmd: SslCmd) -> Result<(), String> {
    let api = Api::from_env()?;
    match cmd {
        SslCmd::List => {
            let v = api.call("GET", "/certificates")?;
            let rows = v.as_array().cloned().unwrap_or_default();
            if rows.is_empty() {
                println!("no certificates");
            }
            for c in rows {
                println!(
                    "{:<36} {:<7} {:<12} expires {} ({} days)  {}",
                    c["id"].as_str().unwrap_or(""),
                    c["source"].as_str().unwrap_or(""),
                    c["state"].as_str().unwrap_or(""),
                    date(c["not_after"].as_i64().unwrap_or(0)),
                    c["days_left"],
                    c["names"]
                        .as_array()
                        .map(|n| n
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(","))
                        .unwrap_or_default(),
                );
            }
        }
        SslCmd::Status => {
            let v = api.call("GET", "/certificates/status")?;
            let rows = v.as_array().cloned().unwrap_or_default();
            if rows.is_empty() {
                println!("no domain has HTTPS enabled");
            }
            for n in rows {
                let served = match n["not_after"].as_i64() {
                    Some(t) => format!("served, expires {}", date(t)),
                    None => "no certificate".into(),
                };
                let order = &n["order"];
                let acme = match order["status"].as_str() {
                    Some("failed") => format!(
                        "acme failed: {} (next attempt {})",
                        order["last_error"].as_str().unwrap_or(""),
                        date(order["next_attempt_at"].as_i64().unwrap_or(0))
                    ),
                    Some(s) => {
                        format!("acme {s} via {}", order["challenge"].as_str().unwrap_or(""))
                    }
                    None => String::new(),
                };
                println!("{:<40} {served}  {acme}", n["name"].as_str().unwrap_or(""));
            }
        }
        SslCmd::Renew { domain } => {
            let body = match &domain {
                Some(d) => serde_json::json!({ "domain": d }),
                None => serde_json::json!({}),
            };
            let v = api.call_with("POST", "/certificates/renew", body)?;
            println!("renewal queued for: {}", v["queued"]);
        }
        SslCmd::Inspect { domain } => {
            let want = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let v = api.call("GET", "/certificates")?;
            let mut found = false;
            for c in v.as_array().cloned().unwrap_or_default() {
                let names: Vec<String> = c["names"]
                    .as_array()
                    .map(|n| {
                        n.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if names
                    .iter()
                    .any(|n| ambideploy_security::certs::name_covers(n, &want))
                {
                    found = true;
                    println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
                }
            }
            if !found {
                return Err(format!("no stored certificate covers {want}"));
            }
        }
    }
    Ok(())
}

/// Path segment: ids are UUIDs; reject anything else outright.
fn seg(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect()
}
