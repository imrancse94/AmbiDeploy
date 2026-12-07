use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct User {
    pub id: String,
    pub username: String,
    #[serde(skip)]
    pub password_hash: String,
    pub role: String,
    #[serde(skip)]
    pub totp_secret_enc: Option<String>,
    pub disabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct Session {
    pub id_hash: String,
    pub user_id: String,
    pub csrf_token: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_seen_at: i64,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub description: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct Application {
    pub id: String,
    pub project_id: String,
    pub server_id: Option<String>,
    pub name: String,
    pub source_type: String,
    pub image: Option<String>,
    pub registry_id: Option<String>,
    pub internal_port: i64,
    pub replicas: i64,
    pub cpu_limit_millis: Option<i64>,
    pub memory_limit_mb: Option<i64>,
    pub health_check_path: Option<String>,
    pub restart_policy: String,
    pub drain_timeout_secs: i64,
    pub current_deployment_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct EnvVarRow {
    pub app_id: String,
    pub key: String,
    #[serde(skip)]
    pub value_enc: String,
    pub is_secret: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Deployment {
    pub id: String,
    pub app_id: String,
    pub status: String,
    pub image: String,
    pub image_digest: Option<String>,
    pub trigger: String,
    pub rollback_of: Option<String>,
    pub error: Option<String>,
    pub created_by: Option<String>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, FromRow)]
pub struct DeploymentJob {
    pub id: String,
    pub deployment_id: String,
    pub app_id: String,
    pub state: String,
    pub attempts: i64,
    pub run_after: i64,
    pub locked_at: Option<i64>,
    pub cancel_requested: bool,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct DeploymentLog {
    pub id: i64,
    pub deployment_id: String,
    pub at: i64,
    pub line: String,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct DeploymentContainer {
    pub deployment_id: String,
    pub container_id: String,
    pub container_name: String,
    pub replica: i64,
    pub upstream_host: Option<String>,
    pub upstream_port: Option<i64>,
    pub state: String,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct Domain {
    pub id: String,
    pub app_id: String,
    pub domain: String,
    pub path_prefix: String,
    pub ssl_enabled: bool,
    pub redirect_https: bool,
    pub websocket_enabled: bool,
    pub priority: i64,
    pub enabled: bool,
    pub maintenance: bool,
    pub max_body_bytes: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct AuditLog {
    pub id: i64,
    pub at: i64,
    pub user_id: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub ip: Option<String>,
    pub detail: Option<String>,
}

/// A stored certificate. The private key stays encrypted and is never
/// serialized.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct CertificateRow {
    pub id: String,
    /// JSON array of DNS names.
    pub names: String,
    pub source: String,
    pub issuer: String,
    pub cert_pem: String,
    #[serde(skip)]
    pub key_enc: String,
    pub not_before: i64,
    pub not_after: i64,
    pub created_at: i64,
}

impl CertificateRow {
    pub fn name_list(&self) -> Vec<String> {
        serde_json::from_str(&self.names).unwrap_or_default()
    }
}

/// ACME issuance state for one certificate name.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct AcmeOrder {
    pub name: String,
    pub status: String,
    pub challenge: String,
    pub certificate_id: Option<String>,
    pub failures: i64,
    pub last_error: Option<String>,
    pub next_attempt_at: i64,
    pub updated_at: i64,
}
