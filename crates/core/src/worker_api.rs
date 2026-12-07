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
    /// Named volumes (created and labelled by the worker) and mount points.
    #[serde(default)]
    pub volumes: Vec<VolumeMount>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeMount {
    /// Full Docker volume name, see `source::app_volume_name`.
    pub volume: String,
    pub mount_path: String,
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
        if self.volumes.len() > 32 {
            return Err(CoreError::InvalidSource("too many volumes".into()));
        }
        for v in &self.volumes {
            validate_volume_ref(&v.volume)?;
            crate::source::validate_mount_path(&v.mount_path)?;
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

/// Volumes the worker may create or mount: AmbiDeploy-named only, so a
/// request can never mount another tenant's or the host's volume.
pub fn validate_volume_ref(v: &str) -> Result<(), CoreError> {
    let ok = v.starts_with("ambi-v-")
        && v.len() <= 96
        && v.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(CoreError::InvalidSource(format!(
            "volume '{v}' is not an AmbiDeploy volume"
        )))
    }
}

pub fn project_network(project_id: &str) -> String {
    let short: String = project_id.chars().filter(|c| *c != '-').take(12).collect();
    format!("ambideploy-p-{short}")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

/// Credentials for cloning a private repository.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitAuth {
    /// HTTPS with a personal access token (GitHub, GitLab, Gitea).
    Token { username: String, token: String },
    /// SSH deploy key. `known_hosts` adds trusted host keys to the
    /// built-in GitHub and GitLab keys; unknown hosts are refused.
    Ssh {
        private_key: String,
        #[serde(default)]
        known_hosts: String,
    },
}

impl std::fmt::Debug for GitAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token { username, .. } => write!(f, "Token({username}, <redacted>)"),
            Self::Ssh { .. } => f.write_str("Ssh(<redacted>)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitSource {
    pub url: String,
    /// Branch or tag; the remote default branch when `None`.
    #[serde(default)]
    pub branch: Option<String>,
    /// Exact commit to build (webhook deployments, rebuilds).
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub auth: Option<GitAuth>,
}

impl GitSource {
    pub fn validate(&self) -> Result<(), CoreError> {
        let kind = crate::source::validate_git_url(&self.url)?;
        if let Some(b) = &self.branch {
            crate::source::validate_git_ref(b)?;
        }
        if let Some(c) = &self.commit {
            crate::source::validate_commit_sha(c)?;
        }
        match (&self.auth, kind) {
            (Some(GitAuth::Token { .. }), crate::source::GitUrlKind::Ssh) => Err(
                CoreError::InvalidSource("token credentials need an https:// URL".into()),
            ),
            (Some(GitAuth::Ssh { .. }), crate::source::GitUrlKind::Https) => Err(
                CoreError::InvalidSource("SSH keys need an ssh:// or git@ URL".into()),
            ),
            _ => Ok(()),
        }
    }
}

/// What to build.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BuildSource {
    Git(GitSource),
    /// A Dockerfile stored in AmbiDeploy, built with an empty context.
    Inline {
        dockerfile: String,
    },
}

/// Build an image with BuildKit (`docker build`). The response is a stream
/// of newline-delimited [`BuildEvent`] JSON objects.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildRequest {
    pub project_id: String,
    pub app_id: String,
    pub app_name: String,
    pub deployment_id: String,
    pub source: BuildSource,
    /// Build context, relative to the repository root.
    pub context: String,
    /// Dockerfile, relative to the repository root.
    pub dockerfile: String,
    #[serde(default)]
    pub build_args: Vec<(String, String)>,
    /// Credentials for pulling private base images.
    #[serde(default)]
    pub registries: Vec<RegistryAuth>,
}

pub const MAX_INLINE_DOCKERFILE: usize = 64 * 1024;

impl BuildRequest {
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_resource_name(&self.app_name)?;
        validate_ids(&[&self.project_id, &self.app_id, &self.deployment_id])?;
        match &self.source {
            BuildSource::Git(g) => g.validate()?,
            BuildSource::Inline { dockerfile } => {
                if dockerfile.trim().is_empty() || dockerfile.len() > MAX_INLINE_DOCKERFILE {
                    return Err(CoreError::InvalidSource(
                        "Dockerfile must be 1 byte to 64 KiB".into(),
                    ));
                }
            }
        }
        crate::source::validate_repo_path(&self.context)?;
        crate::source::validate_repo_path(&self.dockerfile)?;
        if self.build_args.len() > 128 {
            return Err(CoreError::InvalidSource("too many build arguments".into()));
        }
        for (k, v) in &self.build_args {
            crate::source::validate_build_arg(k, v)?;
        }
        Ok(())
    }

    /// Local tag of the built image, unique per deployment.
    pub fn image_tag(&self) -> String {
        let short: String = self
            .deployment_id
            .chars()
            .filter(|c| *c != '-')
            .take(12)
            .collect();
        format!("ambideploy/{}:{}", self.app_name, short)
    }
}

fn validate_ids(ids: &[&String]) -> Result<(), CoreError> {
    for id in ids {
        if id.is_empty()
            || id.len() > 64
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CoreError::InvalidName(
                "identifier contains invalid characters".into(),
            ));
        }
    }
    Ok(())
}

/// One line of a streamed worker operation (build, compose).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuildEvent {
    Log(String),
    /// Final event on success.
    Built {
        /// Local image id (`sha256:...`).
        image_id: String,
        /// Local tag.
        image: String,
        /// Commit that was built, when the source is Git.
        commit: Option<String>,
    },
    /// Final event of a Compose deployment: the routed service is running.
    Started {
        upstream: RunResponse,
        commit: Option<String>,
    },
    /// Final event on failure.
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ComposeSource {
    /// Compose file at `path` inside a Git repository.
    Git { git: GitSource, path: String },
    /// Compose file stored in AmbiDeploy (images only, no builds).
    Inline { content: String },
}

/// Deploy a Compose application with `docker compose up`. Streams
/// [`BuildEvent`]s; the final event is `Started` or `Error`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeRequest {
    pub project_id: String,
    pub app_id: String,
    pub app_name: String,
    pub deployment_id: String,
    pub source: ComposeSource,
    /// Service that receives the application's domains.
    pub service: String,
    pub internal_port: u16,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub registries: Vec<RegistryAuth>,
}

impl ComposeRequest {
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_resource_name(&self.app_name)?;
        validate_ids(&[&self.project_id, &self.app_id, &self.deployment_id])?;
        crate::compose::validate_service_name(&self.service)?;
        if self.internal_port == 0 {
            return Err(CoreError::InvalidUpstream(
                "internal port must be 1-65535".into(),
            ));
        }
        match &self.source {
            ComposeSource::Git { git, path } => {
                git.validate()?;
                crate::source::validate_repo_path(path)?;
            }
            ComposeSource::Inline { content } => {
                crate::compose::validate_compose(content, false)?;
            }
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
        Ok(())
    }
}

/// Remove an application's built images, except those listed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneImagesRequest {
    pub app_id: String,
    pub keep: Vec<String>,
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
            volumes: vec![VolumeMount {
                volume: "ambi-v-111111112222-data".into(),
                mount_path: "/data".into(),
            }],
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
    fn volumes_and_builds() {
        let mut r = req();
        r.volumes[0].volume = "/var/run/docker.sock".into();
        assert!(r.validate().is_err());
        let mut r = req();
        r.volumes[0].volume = "postgres-data".into();
        assert!(r.validate().is_err());
        let mut r = req();
        r.volumes[0].mount_path = "/etc".into();
        assert!(r.validate().is_err());

        let b = BuildRequest {
            project_id: "p1".into(),
            app_id: "a1".into(),
            app_name: "web".into(),
            deployment_id: "abcdef12-3456-0000-0000-000000000000".into(),
            source: BuildSource::Git(GitSource {
                url: "https://github.com/org/repo.git".into(),
                branch: Some("main".into()),
                commit: None,
                auth: None,
            }),
            context: ".".into(),
            dockerfile: "Dockerfile".into(),
            build_args: vec![("NODE_ENV".into(), "production".into())],
            registries: vec![],
        };
        assert!(b.validate().is_ok());
        assert_eq!(b.image_tag(), "ambideploy/web:abcdef123456");
        let mut x = b.clone();
        x.dockerfile = "../../etc/passwd".into();
        assert!(x.validate().is_err());
        let mut x = b.clone();
        x.source = BuildSource::Git(GitSource {
            url: "git@github.com:o/r.git".into(),
            branch: None,
            commit: None,
            auth: Some(GitAuth::Token {
                username: "x".into(),
                token: "y".into(),
            }),
        });
        assert!(x.validate().is_err());
        assert!(
            !format!(
                "{:?}",
                GitAuth::Token {
                    username: "u".into(),
                    token: "secret".into()
                }
            )
            .contains("secret")
        );
    }

    #[test]
    fn names() {
        assert_eq!(req().container_name(), "ambi-web-abcdef12-0");
        assert_eq!(req().network_name(), "ambideploy-p-111111112222");
    }
}
