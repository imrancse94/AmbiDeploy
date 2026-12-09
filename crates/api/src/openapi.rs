//! The OpenAPI 3.1 description of `/api/v1`.
//!
//! One table lists every operation; a test fails if it and the router in
//! `api_v1.rs` disagree.

use serde_json::{Map, Value, json};

/// `(method, path, summary, request body fields)`. Fields are
/// `name:type`, where type is `s`tring, `i`nteger, `b`oolean or `o`ther and
/// a trailing `!` marks a required field.
#[rustfmt::skip]
const OPERATIONS: &[(&str, &str, &str, &str)] = &[
    ("get", "/notifications", "List notification channels (administrators)", ""),
    ("post", "/notifications", "Add a channel", "name:s! kind:s! url:s secret:s telegram_token:s telegram_chat_id:s events:o!"),
    ("delete", "/notifications/{id}", "Delete a channel", ""),
    ("post", "/notifications/{id}/test", "Send a test message", ""),
    ("get", "/servers", "List remote servers (administrators)", ""),
    ("post", "/servers", "Register a server and get a join code (session only)", "name:s!"),
    ("delete", "/servers/{id}", "Remove a server and revoke its agent", ""),
    ("get", "/health", "Service health (no authentication)", ""),
    ("get", "/openapi.json", "This document", ""),
    ("post", "/auth/login", "Sign in and get a session cookie and CSRF token", "username:s! password:s! totp:s"),
    ("post", "/auth/logout", "End the session", ""),
    ("get", "/auth/me", "The current user", ""),
    ("get", "/tokens", "List API tokens", ""),
    ("post", "/tokens", "Create an API token (session only)", "name:s! expires_in_days:i"),
    ("delete", "/tokens/{id}", "Revoke an API token", ""),
    ("get", "/users", "List users (administrators)", ""),
    ("post", "/users", "Create a user", "username:s! password:s! role:s!"),
    ("patch", "/users/{id}", "Change a user", "role:s disabled:b password:s reset_two_factor:b"),
    ("get", "/projects", "List projects", ""),
    ("post", "/projects", "Create a project", "name:s! description:s"),
    ("delete", "/projects/{id}", "Delete an empty project", ""),
    ("get", "/projects/{id}/members", "List project members", ""),
    ("post", "/projects/{id}/members", "Add or change a member", "user_id:s! role:s!"),
    ("delete", "/projects/{id}/members/{user_id}", "Remove a member", ""),
    ("get", "/applications", "List applications", ""),
    ("post", "/applications", "Create an application", APP),
    ("get", "/applications/{id}", "Get an application", ""),
    ("put", "/applications/{id}", "Replace an application's configuration", APP),
    ("delete", "/applications/{id}", "Delete an application and its containers", ""),
    ("get", "/applications/{id}/env", "List environment variables (secret values hidden)", ""),
    ("post", "/applications/{id}/env", "Set an environment variable", "key:s! value:s! secret:b"),
    ("delete", "/applications/{id}/env/{key}", "Delete an environment variable", ""),
    ("get", "/applications/{id}/domains", "List an application's domains", ""),
    ("post", "/applications/{id}/domains", "Add a domain", "domain:s! path_prefix:s ssl_enabled:b redirect_https:b websocket_enabled:b"),
    ("post", "/applications/{id}/deploy", "Queue a deployment", ""),
    ("get", "/applications/{id}/volumes", "List volumes", ""),
    ("post", "/applications/{id}/volumes", "Attach a volume", "name:s! mount_path:s!"),
    ("delete", "/applications/{id}/volumes/{name}", "Detach a volume (data is kept)", ""),
    ("get", "/applications/{id}/webhook", "Webhook URLs and secret", ""),
    ("post", "/applications/{id}/webhook", "Rotate the webhook secret", ""),
    ("get", "/databases", "List databases", ""),
    ("post", "/databases", "Create a database", "project_id:s! name:s! engine:s! version:s database:s username:s public_port:i cpu_limit_millis:i memory_limit_mb:i"),
    ("get", "/databases/{id}", "Get a database", ""),
    ("put", "/databases/{id}", "Change database settings", "version:s! public_port:i cpu_limit_millis:i memory_limit_mb:i backup_interval_hours:i backup_retention:i backup_destination_id:s"),
    ("delete", "/databases/{id}", "Delete a database", ""),
    ("post", "/databases/{id}/actions/{action}", "Start, stop or restart a database", ""),
    ("get", "/databases/{id}/backups", "List a database's backups", ""),
    ("post", "/databases/{id}/backups", "Back up a database now", ""),
    ("get", "/backups", "List backups", ""),
    ("post", "/backups/control-plane", "Back up the control plane now", ""),
    ("get", "/backups/settings", "Control-plane backup schedule", ""),
    ("put", "/backups/settings", "Change the schedule", "interval_hours:i retention:i! destination_id:s"),
    ("get", "/backups/destinations", "List offsite storage", ""),
    ("post", "/backups/destinations", "Add S3-compatible storage", "name:s! endpoint:s! region:s! bucket:s! prefix:s access_key:s! secret_key:s! path_style:b"),
    ("delete", "/backups/destinations/{id}", "Remove offsite storage", ""),
    ("get", "/backups/{id}", "Get a backup", ""),
    ("delete", "/backups/{id}", "Delete a backup", ""),
    ("post", "/backups/{id}/verify", "Verify checksum and decryption", ""),
    ("post", "/backups/{id}/restore", "Restore a database backup", ""),
    ("get", "/backups/{id}/download", "Download the encrypted backup file", ""),
    ("get", "/registries", "List registry logins", ""),
    ("post", "/registries", "Add a registry login", "name:s! server:s! username:s! password:s!"),
    ("delete", "/registries/{id}", "Remove a registry login", ""),
    ("get", "/git-credentials", "List Git credentials", ""),
    ("post", "/git-credentials", "Add a Git credential", "name:s! kind:s! username:s secret:s! known_hosts:s"),
    ("delete", "/git-credentials/{id}", "Remove a Git credential", ""),
    ("post", "/webhooks/github/{id}", "GitHub push webhook (HMAC signature)", ""),
    ("post", "/webhooks/gitlab/{id}", "GitLab push webhook (secret token)", ""),
    ("post", "/webhooks/deploy/{id}", "Signed deploy hook for CI", ""),
    ("get", "/domains", "List domains", ""),
    ("patch", "/domains/{id}", "Change a domain's settings", "ssl_enabled:b redirect_https:b websocket_enabled:b maintenance:b priority:i max_body_bytes:i policy:o"),
    ("delete", "/domains/{id}", "Remove a domain", ""),
    ("get", "/certificates", "List certificates", ""),
    ("post", "/certificates", "Upload a certificate", "certificate_pem:s! private_key_pem:s!"),
    ("get", "/certificates/status", "HTTPS status per name", ""),
    ("post", "/certificates/renew", "Request renewal", "domain:s"),
    ("get", "/certificates/settings", "ACME settings", ""),
    ("put", "/certificates/settings", "Change ACME settings", "email:s challenge:s cloudflare_api_token:s"),
    ("delete", "/certificates/{id}", "Delete a certificate", ""),
    ("get", "/deployments", "List deployments", ""),
    ("get", "/deployments/{id}", "Get a deployment", ""),
    ("get", "/deployments/{id}/logs", "Deployment log lines", ""),
    ("post", "/deployments/{id}/cancel", "Cancel a deployment", ""),
    ("post", "/deployments/{id}/rollback", "Redeploy this deployment's image", ""),
    ("get", "/containers", "List managed containers", ""),
    ("get", "/containers/{id}/logs", "Last lines of a container's log", ""),
    ("get", "/proxy/routes", "Active route snapshot", ""),
    ("get", "/proxy/status", "Proxy status", ""),
    ("post", "/proxy/reload", "Republish routes", ""),
    ("get", "/system", "Server and Docker information", ""),
    ("get", "/system/update", "AmbiDeploy version, latest release and update state (administrators)", ""),
    ("post", "/system/update", "Install the latest release (administrators; native installations with the update service)", ""),
    ("post", "/system/update/check", "Check GitHub for a newer release now", ""),
    ("put", "/system/update/auto", "Turn automatic updates on or off", "enabled:b!"),
    ("get", "/metrics", "Prometheus metrics (administrators)", ""),
    ("get", "/audit", "Audit log (administrators)", ""),
    ("get", "/ws/deployments/{id}", "WebSocket: deployment log lines and status", ""),
    ("get", "/ws/monitoring", "WebSocket: server figures every 5 seconds", ""),
    ("get", "/ws/containers/{id}/logs", "WebSocket: follow a container's log", ""),
    ("get", "/ws/containers/{id}/terminal", "WebSocket: shell in a container (administrators)", ""),
];

const APP: &str = "project_id:s server_id:s name:s source_type:s image:s registry_id:s git_url:s git_branch:s git_credential_id:s build_context:s dockerfile_path:s dockerfile:s build_args:o compose:s compose_file:s compose_service:s auto_deploy:b internal_port:i! replicas:i cpu_limit_millis:i memory_limit_mb:i health_check_path:s restart_policy:s";

fn schema(fields: &str) -> Value {
    let mut props = Map::new();
    let mut required = Vec::new();
    for f in fields.split_whitespace() {
        let (name, kind) = f.split_once(':').unwrap_or((f, "o"));
        let (kind, needed) = match kind.strip_suffix('!') {
            Some(k) => (k, true),
            None => (kind, false),
        };
        let ty = match kind {
            "s" => json!({ "type": "string" }),
            "i" => json!({ "type": "integer" }),
            "b" => json!({ "type": "boolean" }),
            _ => json!({}),
        };
        props.insert(name.to_string(), ty);
        if needed {
            required.push(name);
        }
    }
    json!({ "type": "object", "properties": props, "required": required })
}

/// Path parameters of `/a/{x}/b/{y}`.
fn parameters(path: &str) -> Vec<Value> {
    path.split('/')
        .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
        .map(|n| json!({ "name": n, "in": "path", "required": true, "schema": { "type": "string" } }))
        .collect()
}

pub fn document() -> Value {
    let mut paths = Map::new();
    for (method, path, summary, body) in OPERATIONS {
        let mut op = json!({
            "summary": summary,
            "parameters": parameters(path),
            "responses": {
                "2XX": { "description": "Success; JSON results are in `data`" },
                "4XX": { "description": "Refused", "content": { "application/json": {
                    "schema": { "$ref": "#/components/schemas/Error" } } } },
            },
        });
        if !body.is_empty() {
            op["requestBody"] = json!({ "required": true, "content": {
                "application/json": { "schema": schema(body) } } });
        }
        if matches!(*path, "/health" | "/auth/login") || path.starts_with("/webhooks/") {
            op["security"] = json!([]);
        }
        let entry = paths
            .entry(format!("/api/v1{path}"))
            .or_insert_with(|| json!({}));
        entry[*method] = op;
    }
    json!({
        "openapi": "3.1.0",
        "info": { "title": "AmbiDeploy API", "version": ambideploy_core::VERSION },
        "paths": paths,
        "components": {
            "securitySchemes": {
                "token": { "type": "http", "scheme": "bearer" },
                "session": { "type": "apiKey", "in": "cookie", "name": "ambi_session",
                    "description": "Changing requests also need the X-CSRF-Token header." },
            },
            "schemas": { "Error": { "type": "object", "properties": { "error": {
                "type": "object", "properties": {
                    "code": { "type": "string" }, "message": { "type": "string" } } } } } },
        },
        "security": [ { "token": [] }, { "session": [] } ],
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// `(method, path)` of every `.route(...)` call in the router source.
    fn routed() -> BTreeSet<(String, String)> {
        let src = include_str!("api_v1.rs");
        let router = &src[src.find("pub fn router()").unwrap()..];
        let mut out = BTreeSet::new();
        for call in router.split(".route(").skip(1) {
            let path = call.split('"').nth(1).unwrap().to_string();
            for m in ["get", "post", "put", "patch", "delete"] {
                let needle = format!("{m}(");
                let used = call
                    .match_indices(&needle)
                    .any(|(i, _)| !call[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_'));
                if used {
                    out.insert((m.to_string(), path.clone()));
                }
            }
        }
        out
    }

    #[test]
    fn document_matches_router() {
        let documented: BTreeSet<(String, String)> = OPERATIONS
            .iter()
            .map(|(m, p, ..)| (m.to_string(), p.to_string()))
            .collect();
        assert_eq!(documented, routed());
        assert_eq!(documented.len(), OPERATIONS.len(), "duplicate operation");
    }
}
