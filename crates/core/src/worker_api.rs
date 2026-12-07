//! Request/response types for the core -> privileged worker IPC.
//!
//! The API is deliberately narrow: it exposes no bind mounts, privileged
//! mode, host networking, devices or arbitrary Docker options. Every field is
//! re-validated by the worker.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::{
    validate_env_key, validate_env_value, validate_image_ref, validate_resource_name,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryAuth {
    pub server: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullRequest {
    pub image: String,
    #[serde(default)]
    pub auth: Option<RegistryAuth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullResponse {
    /// Local image id (`sha256:...` of the image config).
    pub image_id: String,
    /// Registry digest reference (`repo@sha256:...`) when known.
    pub repo_digest: Option<String>,
    pub log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRequest {
    pub project_id: String,
    pub app_id: String,
    pub app_name: String,
    pub deployment_id: String,
    pub replica: u32,
    /// Image to run; should be an immutable reference (id or digest).
    pub image: String,
    pub env: Vec<(String, String)>,
    pub internal_port: u16,
    pub cpu_millis: Option<u32>,
    pub memory_mb: Option<u32>,
    pub restart_policy: String,
}

impl RunRequest {
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_resource_name(&self.app_name)?;
        validate_image_ref(&self.image)?;
        for id in [&self.project_id, &self.app_id, &self.deployment_id] {
            if id.is_empty()
                || id.len() > 64
                || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(CoreError::InvalidName(
                    "identifier contains invalid characters".into(),
                ));
            }
        }
        if self.replica > 31 {
            return Err(CoreError::InvalidName("replica index out of range".into()));
        }
        if self.internal_port == 0 {
            return Err(CoreError::InvalidUpstream(
                "internal port must be 1-65535".into(),
            ));
        }
        if self.env.len() > 512 {
            return Err(CoreError::InvalidEnv(
                "too many environment variables".into(),
            ));
        }
        for (k, v) in &self.env {
            validate_env_key(k)?;
            validate_env_value(v)?;
        }
        if let Some(c) = self.cpu_millis
            && !(10..=256_000).contains(&c)
        {
            return Err(CoreError::InvalidName("cpu limit out of range".into()));
        }
        if let Some(m) = self.memory_mb
            && !(16..=1_048_576).contains(&m)
        {
            return Err(CoreError::InvalidName("memory limit out of range".into()));
        }
        if !matches!(
            self.restart_policy.as_str(),
            "no" | "always" | "unless-stopped" | "on-failure"
        ) {
            return Err(CoreError::InvalidName("invalid restart policy".into()));
        }
        Ok(())
    }

    /// Deterministic container name: idempotent retries reuse it.
    pub fn container_name(&self) -> String {
        let short: String = self
            .deployment_id
            .chars()
            .filter(|c| *c != '-')
            .take(8)
            .collect();
        format!("ambi-{}-{}-{}", self.app_name, short, self.replica)
    }

    /// Per-project private network.
    pub fn network_name(&self) -> String {
        project_network(&self.project_id)
    }
}

pub fn project_network(project_id: &str) -> String {
    let short: String = project_id.chars().filter(|c| *c != '-').take(12).collect();
    format!("ambideploy-p-{short}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResponse {
    pub container_id: String,
    pub container_name: String,
    pub upstream_host: String,
    pub upstream_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerStatus {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub running: bool,
    pub exit_code: Option<i64>,
    pub health: Option<String>,
    pub app_id: Option<String>,
    pub deployment_id: Option<String>,
    pub created: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopRequest {
    pub timeout_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsResponse {
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub docker_version: String,
    pub api_version: String,
    pub os: String,
    pub arch: String,
    pub containers_running: i64,
    pub managed_containers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerError {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> RunRequest {
        RunRequest {
            project_id: "11111111-2222-3333-4444-555555555555".into(),
            app_id: "a1".into(),
            app_name: "web".into(),
            deployment_id: "abcdef12-0000-0000-0000-000000000000".into(),
            replica: 0,
            image: "nginx:1.27".into(),
            env: vec![("A".into(), "b".into())],
            internal_port: 80,
            cpu_millis: Some(500),
            memory_mb: Some(128),
            restart_policy: "unless-stopped".into(),
        }
    }

    #[test]
    fn validation() {
        assert!(req().validate().is_ok());
        let mut r = req();
        r.env.push(("BAD KEY".into(), "x".into()));
        assert!(r.validate().is_err());
        let mut r = req();
        r.image = "--privileged".into();
        assert!(r.validate().is_err());
        let mut r = req();
        r.deployment_id = "../../etc".into();
        assert!(r.validate().is_err());
        let mut r = req();
        r.restart_policy = "sometimes".into();
        assert!(r.validate().is_err());
    }

    #[test]
    fn names() {
        assert_eq!(req().container_name(), "ambi-web-abcdef12-0");
        assert_eq!(req().network_name(), "ambideploy-p-111111112222");
    }
}
