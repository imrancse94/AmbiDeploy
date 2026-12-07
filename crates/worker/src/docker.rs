//! Docker Engine operations via Bollard. Only AmbiDeploy-labelled resources
//! are ever inspected, stopped or removed.

use std::collections::HashMap;

use bollard::Docker;
use bollard::auth::DockerCredentials;
use bollard::models::{
    ContainerCreateBody, EndpointSettings, HostConfig, HostConfigLogConfig, Mount, MountType,
    NetworkConnectRequest, NetworkCreateRequest, NetworkingConfig, PortBinding, RestartPolicy,
    RestartPolicyNameEnum, VolumeCreateRequest,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, CreateImageOptionsBuilder, EventsOptions,
    InspectContainerOptions, ListContainersOptionsBuilder, ListNetworksOptions, LogsOptionsBuilder,
    RemoveContainerOptionsBuilder, StopContainerOptionsBuilder,
};
use futures_util::StreamExt;

use ambideploy_core::config::UpstreamMode;
use ambideploy_core::model::{APP_LABEL, DEPLOYMENT_LABEL, OWNER_LABEL};
use ambideploy_core::worker_api::{
    ContainerStatus, PruneImagesRequest, PullRequest, PullResponse, RunRequest, RunResponse,
    SystemInfo, validate_volume_ref,
};

pub const PROJECT_LABEL: &str = "io.ambideploy.project";
const MAX_PULL_LOG_LINES: usize = 500;

#[derive(Debug)]
pub enum WorkerOpError {
    Docker(String),
    Invalid(String),
    NotFound,
}

impl std::fmt::Display for WorkerOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Docker(e) => write!(f, "docker error: {e}"),
            Self::Invalid(e) => write!(f, "invalid request: {e}"),
            Self::NotFound => f.write_str("not found"),
        }
    }
}

impl std::error::Error for WorkerOpError {}

impl From<bollard::errors::Error> for WorkerOpError {
    fn from(e: bollard::errors::Error) -> Self {
        match e {
            bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            } => Self::NotFound,
            other => Self::Docker(other.to_string()),
        }
    }
}

pub type OpResult<T> = Result<T, WorkerOpError>;

#[derive(Clone)]
pub struct DockerOps {
    pub(crate) docker: Docker,
    upstream_mode: UpstreamMode,
    ingress: std::sync::Arc<Vec<String>>,
}

fn split_image(image: &str) -> (String, Option<String>) {
    // digest refs are pulled whole; otherwise split off the tag (but not a
    // registry port like localhost:5000/app).
    if image.contains('@') {
        return (image.to_string(), None);
    }
    match image.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => (repo.to_string(), Some(tag.to_string())),
        _ => (image.to_string(), Some("latest".to_string())),
    }
}

impl DockerOps {
    pub fn connect(socket: &std::path::Path, upstream_mode: UpstreamMode) -> OpResult<Self> {
        let docker = Docker::connect_with_unix(
            &socket.to_string_lossy(),
            120,
            bollard::API_DEFAULT_VERSION,
        )?;
        Ok(Self {
            docker,
            upstream_mode,
            ingress: std::sync::Arc::new(Vec::new()),
        })
    }

    /// Containers to attach to every project network (see
    /// `WorkerConfig::ingress_containers`).
    pub fn with_ingress(mut self, containers: Vec<String>) -> Self {
        self.ingress = std::sync::Arc::new(containers);
        self
    }

    /// Connect every ingress container to `network`. Already-connected is
    /// success; a missing ingress container is an error because routes to
    /// this network would be unreachable.
    async fn attach_ingress(&self, network: &str) -> OpResult<()> {
        for c in self.ingress.iter() {
            let r = self
                .docker
                .connect_network(
                    network,
                    NetworkConnectRequest {
                        container: c.clone(),
                        endpoint_config: None,
                    },
                )
                .await;
            match r {
                Ok(()) => tracing::info!(container = %c, network, "ingress attached"),
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code,
                    message,
                }) if status_code == 403
                    || status_code == 409
                    || message.contains("already exists") => {}
                Err(e) => {
                    return Err(WorkerOpError::Docker(format!(
                        "cannot attach ingress container {c} to {network}: {e}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Attach the ingress containers to all AmbiDeploy project networks.
    pub async fn reconcile_ingress(&self) -> OpResult<usize> {
        if self.ingress.is_empty() {
            return Ok(0);
        }
        let opts = ListNetworksOptions {
            filters: Some(HashMap::from([(
                "label".to_string(),
                vec![format!("{OWNER_LABEL}=true")],
            )])),
        };
        let nets = self.docker.list_networks(Some(opts)).await?;
        let mut n = 0;
        for net in nets {
            if let Some(name) = net.name {
                self.attach_ingress(&name).await?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Re-attach ingress containers whenever one of them (re)starts, e.g.
    /// after `docker compose up -d` recreated the proxy. Event-driven: no
    /// polling. Reconnects to the event stream with backoff.
    pub async fn watch_ingress(self) {
        if self.ingress.is_empty() {
            return;
        }
        let mut backoff = std::time::Duration::from_secs(1);
        loop {
            if let Err(e) = self.reconcile_ingress().await {
                tracing::warn!(error = %e, "ingress reconciliation failed");
            }
            let opts = EventsOptions {
                filters: Some(HashMap::from([
                    ("type".to_string(), vec!["container".to_string()]),
                    ("event".to_string(), vec!["start".to_string()]),
                    ("container".to_string(), self.ingress.to_vec()),
                ])),
                ..Default::default()
            };
            let mut events = self.docker.events(Some(opts));
            while let Some(ev) = events.next().await {
                match ev {
                    Ok(_) => {
                        backoff = std::time::Duration::from_secs(1);
                        if let Err(e) = self.reconcile_ingress().await {
                            tracing::warn!(error = %e, "ingress reconciliation failed");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "docker event stream error");
                        break;
                    }
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(std::time::Duration::from_secs(30));
        }
    }

    /// Negotiate the API version with the daemon.
    pub async fn negotiate(self) -> OpResult<Self> {
        let docker = self.docker.negotiate_version().await?;
        Ok(Self { docker, ..self })
    }

    pub async fn system_info(&self) -> OpResult<SystemInfo> {
        let v = self.docker.version().await?;
        let info = self.docker.info().await?;
        let managed = self.list_managed(None).await?.len();
        Ok(SystemInfo {
            docker_version: v.version.unwrap_or_default(),
            api_version: v.api_version.unwrap_or_default(),
            os: v.os.unwrap_or_default(),
            arch: v.arch.unwrap_or_default(),
            containers_running: info.containers_running.unwrap_or(0),
            managed_containers: managed,
        })
    }

    pub async fn pull(&self, req: &PullRequest) -> OpResult<PullResponse> {
        ambideploy_core::model::validate_image_ref(&req.image)
            .map_err(|e| WorkerOpError::Invalid(e.to_string()))?;
        // Local image ids (used for rollbacks of never-pushed images) are not
        // pullable; just verify the image is present.
        if req.image.starts_with("sha256:") {
            let inspect = self
                .docker
                .inspect_image(
                    &req.image,
                    None::<bollard::query_parameters::InspectImageOptions>,
                )
                .await?;
            return Ok(PullResponse {
                image_id: inspect.id.unwrap_or_default(),
                repo_digest: None,
                log: vec!["using local image (no pull)".into()],
            });
        }
        let (from_image, tag) = split_image(&req.image);
        let mut b = CreateImageOptionsBuilder::default().from_image(&from_image);
        if let Some(t) = &tag {
            b = b.tag(t);
        }
        let creds = req.auth.as_ref().map(|a| DockerCredentials {
            username: Some(a.username.clone()),
            password: Some(a.password.clone()),
            serveraddress: Some(a.server.clone()),
            ..Default::default()
        });
        let mut stream = self.docker.create_image(Some(b.build()), None, creds);
        let mut log = Vec::new();
        let mut last_status: HashMap<String, String> = HashMap::new();
        while let Some(item) = stream.next().await {
            let info = item.map_err(|e| match WorkerOpError::from(e) {
                WorkerOpError::NotFound => WorkerOpError::Invalid(format!(
                    "image {} was not found in the registry, or access was denied",
                    req.image
                )),
                other => other,
            })?;
            if let Some(err) = info.error_detail.and_then(|d| d.message) {
                return Err(WorkerOpError::Docker(err));
            }
            if let Some(status) = info.status {
                // Collapse per-layer progress spam: log only status changes.
                let key = info.id.clone().unwrap_or_default();
                if last_status.get(&key) != Some(&status) && log.len() < MAX_PULL_LOG_LINES {
                    log.push(match &info.id {
                        Some(id) => format!("{id}: {status}"),
                        None => status.clone(),
                    });
                    last_status.insert(key, status);
                }
            }
        }
        let inspect = self
            .docker
            .inspect_image(
                &req.image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await?;
        let image_id = inspect.id.unwrap_or_default();
        let repo_digest = inspect
            .repo_digests
            .unwrap_or_default()
            .into_iter()
            .find(|d| d.starts_with(&format!("{}@", from_image.split('@').next().unwrap_or(""))))
            .or_else(|| req.image.contains('@').then(|| req.image.clone()));
        Ok(PullResponse {
            image_id,
            repo_digest,
            log,
        })
    }

    pub(crate) async fn ensure_network(&self, name: &str, project_id: &str) -> OpResult<()> {
        match self
            .docker
            .inspect_network(
                name,
                None::<bollard::query_parameters::InspectNetworkOptions>,
            )
            .await
        {
            Ok(n) => {
                let owned = n
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(OWNER_LABEL))
                    .is_some_and(|v| v == "true");
                if !owned {
                    return Err(WorkerOpError::Invalid(format!(
                        "network {name} exists but is not managed by AmbiDeploy"
                    )));
                }
                Ok(())
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {
                let labels = HashMap::from([
                    (OWNER_LABEL.to_string(), "true".to_string()),
                    (PROJECT_LABEL.to_string(), project_id.to_string()),
                ]);
                self.docker
                    .create_network(NetworkCreateRequest {
                        name: name.to_string(),
                        driver: Some("bridge".into()),
                        labels: Some(labels),
                        ..Default::default()
                    })
                    .await?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Create the named volume if needed. An existing volume with that name
    /// must carry the AmbiDeploy owner label.
    pub async fn ensure_volume(&self, name: &str, app_id: &str) -> OpResult<()> {
        self.ensure_volume_with(name, APP_LABEL, app_id).await
    }

    /// `ensure_volume` with an explicit ownership label (`key` = `id`).
    pub(crate) async fn ensure_volume_with(&self, name: &str, key: &str, id: &str) -> OpResult<()> {
        validate_volume_ref(name).map_err(|e| WorkerOpError::Invalid(e.to_string()))?;
        match self.docker.inspect_volume(name).await {
            Ok(v) => {
                if v.labels.get(OWNER_LABEL).map(String::as_str) != Some("true") {
                    return Err(WorkerOpError::Invalid(format!(
                        "volume {name} exists but is not managed by AmbiDeploy"
                    )));
                }
                Ok(())
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {
                self.docker
                    .create_volume(VolumeCreateRequest {
                        name: Some(name.to_string()),
                        labels: Some(HashMap::from([
                            (OWNER_LABEL.to_string(), "true".to_string()),
                            (key.to_string(), id.to_string()),
                        ])),
                        ..Default::default()
                    })
                    .await?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Remove an application's locally built images except `keep` (image
    /// ids, tags or digests). Images still used by a container are kept by
    /// Docker. Returns how many were removed.
    pub async fn prune_images(&self, req: &PruneImagesRequest) -> OpResult<usize> {
        let opts = bollard::query_parameters::ListImagesOptionsBuilder::default()
            .filters(&HashMap::from([(
                "label".to_string(),
                vec![
                    format!("{OWNER_LABEL}=true"),
                    format!("{APP_LABEL}={}", req.app_id),
                ],
            )]))
            .build();
        let images = self.docker.list_images(Some(opts)).await?;
        let mut removed = 0;
        for img in images {
            let mut names = vec![img.id.clone()];
            names.extend(img.repo_tags.iter().cloned());
            names.extend(img.repo_digests.iter().cloned());
            if names.iter().any(|n| req.keep.contains(n)) {
                continue;
            }
            let r = self
                .docker
                .remove_image(
                    &img.id,
                    Some(
                        bollard::query_parameters::RemoveImageOptionsBuilder::default()
                            .force(false)
                            .noprune(false)
                            .build(),
                    ),
                    None,
                )
                .await;
            match r {
                Ok(_) => removed += 1,
                Err(e) => tracing::debug!(image = %img.id, error = %e, "image kept"),
            }
        }
        Ok(removed)
    }

    /// Create and start a container. Idempotent: if a managed container with
    /// the deterministic name already exists it is replaced.
    pub async fn run(&self, req: &RunRequest) -> OpResult<RunResponse> {
        req.validate()
            .map_err(|e| WorkerOpError::Invalid(e.to_string()))?;
        let name = req.container_name();
        let network = req.network_name();
        self.ensure_network(&network, &req.project_id).await?;
        self.attach_ingress(&network).await?;

        for v in &req.volumes {
            self.ensure_volume(&v.volume, &req.app_id).await?;
        }

        if let Ok(existing) = self.inspect_managed(&name).await {
            tracing::info!(container = %name, "replacing existing container from earlier attempt");
            self.remove(&existing.id).await?;
        }

        let port_key = format!("{}/tcp", req.internal_port);
        let labels = HashMap::from([
            (OWNER_LABEL.to_string(), "true".to_string()),
            (APP_LABEL.to_string(), req.app_id.clone()),
            (DEPLOYMENT_LABEL.to_string(), req.deployment_id.clone()),
            (PROJECT_LABEL.to_string(), req.project_id.clone()),
        ]);
        let restart = match req.restart_policy.as_str() {
            "always" => RestartPolicyNameEnum::ALWAYS,
            "on-failure" => RestartPolicyNameEnum::ON_FAILURE,
            "no" => RestartPolicyNameEnum::NO,
            _ => RestartPolicyNameEnum::UNLESS_STOPPED,
        };
        let port_bindings = match self.upstream_mode {
            UpstreamMode::HostLoopback => Some(HashMap::from([(
                port_key.clone(),
                Some(vec![PortBinding {
                    host_ip: Some("127.0.0.1".into()),
                    host_port: Some(String::new()),
                }]),
            )])),
            UpstreamMode::ContainerIp => None,
        };
        let host_config = HostConfig {
            memory: req.memory_mb.map(|m| i64::from(m) * 1024 * 1024),
            nano_cpus: req.cpu_millis.map(|c| i64::from(c) * 1_000_000),
            pids_limit: Some(4096),
            init: Some(true),
            privileged: Some(false),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            restart_policy: Some(RestartPolicy {
                name: Some(restart),
                maximum_retry_count: None,
            }),
            network_mode: Some(network.clone()),
            port_bindings,
            mounts: Some(
                req.volumes
                    .iter()
                    .map(|v| Mount {
                        typ: Some(MountType::VOLUME),
                        source: Some(v.volume.clone()),
                        target: Some(v.mount_path.clone()),
                        read_only: Some(false),
                        ..Default::default()
                    })
                    .collect(),
            ),
            log_config: Some(HostConfigLogConfig {
                typ: Some("json-file".into()),
                config: Some(HashMap::from([
                    ("max-size".to_string(), "10m".to_string()),
                    ("max-file".to_string(), "3".to_string()),
                ])),
            }),
            ..Default::default()
        };
        let body = ContainerCreateBody {
            image: Some(req.image.clone()),
            env: Some(req.env.iter().map(|(k, v)| format!("{k}={v}")).collect()),
            labels: Some(labels),
            exposed_ports: Some(vec![port_key.clone()]),
            host_config: Some(host_config),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(
                    network.clone(),
                    EndpointSettings {
                        aliases: Some(vec![req.app_name.clone()]),
                        ..Default::default()
                    },
                )])),
            }),
            ..Default::default()
        };
        let created = self
            .docker
            .create_container(
                Some(CreateContainerOptionsBuilder::default().name(&name).build()),
                body,
            )
            .await?;
        if let Err(e) = self
            .docker
            .start_container(
                &created.id,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
        {
            let _ = self.remove(&created.id).await;
            return Err(e.into());
        }
        let (host, port) = self
            .upstream_of(&created.id, &network, req.internal_port)
            .await?;
        Ok(RunResponse {
            container_id: created.id,
            container_name: name,
            upstream_host: host,
            upstream_port: port,
        })
    }

    pub fn upstream_mode(&self) -> UpstreamMode {
        self.upstream_mode
    }

    /// The address the proxy uses to reach `port` of a container.
    pub async fn upstream_of(
        &self,
        container_id: &str,
        network: &str,
        port: u16,
    ) -> OpResult<(String, u16)> {
        let inspect = self
            .docker
            .inspect_container(container_id, None::<InspectContainerOptions>)
            .await?;
        let settings = inspect.network_settings.unwrap_or_default();
        Ok(match self.upstream_mode {
            UpstreamMode::ContainerIp => {
                let ip = settings
                    .networks
                    .as_ref()
                    .and_then(|n| n.get(network))
                    .and_then(|e| e.ip_address.clone())
                    .filter(|ip| !ip.is_empty())
                    .ok_or_else(|| {
                        WorkerOpError::Docker("container has no IP on its project network".into())
                    })?;
                (ip, port)
            }
            UpstreamMode::HostLoopback => {
                let key = format!("{port}/tcp");
                let host_port = settings
                    .ports
                    .as_ref()
                    .and_then(|p| p.get(&key))
                    .and_then(|b| b.as_ref())
                    .and_then(|b| {
                        b.iter()
                            .find_map(|pb| pb.host_port.as_ref()?.parse::<u16>().ok())
                    })
                    .ok_or_else(|| WorkerOpError::Docker("no host port was published".into()))?;
                ("127.0.0.1".to_string(), host_port)
            }
        })
    }

    /// The running, AmbiDeploy-labelled container of a Compose service.
    pub async fn compose_container(
        &self,
        project: &str,
        service: &str,
    ) -> OpResult<ContainerStatus> {
        let opts = ListContainersOptionsBuilder::default()
            .all(false)
            .filters(&HashMap::from([(
                "label".to_string(),
                vec![
                    format!("{OWNER_LABEL}=true"),
                    format!("com.docker.compose.project={project}"),
                    format!("com.docker.compose.service={service}"),
                ],
            )]))
            .build();
        let list = self.docker.list_containers(Some(opts)).await?;
        let id = list
            .into_iter()
            .find_map(|c| c.id)
            .ok_or(WorkerOpError::NotFound)?;
        self.inspect_managed(&id).await
    }

    /// Ensure the project network exists and the ingress is attached.
    pub async fn prepare_network(&self, network: &str, project_id: &str) -> OpResult<()> {
        self.ensure_network(network, project_id).await?;
        self.attach_ingress(network).await
    }

    /// Inspect by id or name, failing with NotFound unless AmbiDeploy owns it.
    pub async fn inspect_managed(&self, id: &str) -> OpResult<ContainerStatus> {
        let c = self
            .docker
            .inspect_container(id, None::<InspectContainerOptions>)
            .await?;
        let labels = c
            .config
            .as_ref()
            .and_then(|c| c.labels.clone())
            .unwrap_or_default();
        if labels.get(OWNER_LABEL).map(String::as_str) != Some("true") {
            return Err(WorkerOpError::NotFound);
        }
        let state = c.state.unwrap_or_default();
        Ok(ContainerStatus {
            id: c.id.unwrap_or_default(),
            name: c
                .name
                .unwrap_or_default()
                .trim_start_matches('/')
                .to_string(),
            image: c.config.and_then(|c| c.image).unwrap_or_default(),
            state: state.status.map(|s| s.to_string()).unwrap_or_default(),
            running: state.running.unwrap_or(false),
            exit_code: state.exit_code,
            health: state.health.and_then(|h| h.status).map(|s| s.to_string()),
            app_id: labels.get(APP_LABEL).cloned(),
            deployment_id: labels.get(DEPLOYMENT_LABEL).cloned(),
            created: c.created.map(|d| d.to_string()),
        })
    }

    pub async fn list_managed(&self, app_id: Option<&str>) -> OpResult<Vec<ContainerStatus>> {
        let mut filters = vec![format!("{OWNER_LABEL}=true")];
        if let Some(a) = app_id {
            filters.push(format!("{APP_LABEL}={a}"));
        }
        let opts = ListContainersOptionsBuilder::default()
            .all(true)
            .filters(&HashMap::from([("label".to_string(), filters)]))
            .build();
        let list = self.docker.list_containers(Some(opts)).await?;
        Ok(list
            .into_iter()
            .map(|c| {
                let labels = c.labels.unwrap_or_default();
                ContainerStatus {
                    id: c.id.unwrap_or_default(),
                    name: c
                        .names
                        .and_then(|n| n.into_iter().next())
                        .unwrap_or_default()
                        .trim_start_matches('/')
                        .to_string(),
                    image: c.image.unwrap_or_default(),
                    running: c.state.as_ref().is_some_and(|s| s.to_string() == "running"),
                    state: c.state.map(|s| s.to_string()).unwrap_or_default(),
                    exit_code: None,
                    health: None,
                    app_id: labels.get(APP_LABEL).cloned(),
                    deployment_id: labels.get(DEPLOYMENT_LABEL).cloned(),
                    created: c.created.map(|t| t.to_string()),
                }
            })
            .collect())
    }

    pub async fn stop(&self, id: &str, timeout_secs: u32) -> OpResult<()> {
        let c = self.inspect_managed(id).await?;
        let opts = StopContainerOptionsBuilder::default()
            .t(timeout_secs.min(600) as i32)
            .build();
        match self.docker.stop_container(&c.id, Some(opts)).await {
            Ok(_) => Ok(()),
            // 304: already stopped
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304, ..
            }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn remove(&self, id: &str) -> OpResult<()> {
        let c = self.inspect_managed(id).await?;
        let opts = RemoveContainerOptionsBuilder::default()
            .force(true)
            .v(false)
            .build();
        self.docker.remove_container(&c.id, Some(opts)).await?;
        Ok(())
    }

    pub async fn logs(&self, id: &str, tail: u32) -> OpResult<Vec<String>> {
        let c = self.inspect_managed(id).await?;
        let opts = LogsOptionsBuilder::default()
            .stdout(true)
            .stderr(true)
            .timestamps(true)
            .tail(&tail.clamp(1, 5000).to_string())
            .build();
        let mut stream = self.docker.logs(&c.id, Some(opts));
        let mut out = Vec::new();
        while let Some(item) = stream.next().await {
            let chunk = item?;
            let text = chunk.to_string();
            out.extend(text.lines().map(str::to_string));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_split() {
        assert_eq!(
            split_image("nginx"),
            ("nginx".into(), Some("latest".into()))
        );
        assert_eq!(
            split_image("nginx:1.27"),
            ("nginx".into(), Some("1.27".into()))
        );
        assert_eq!(
            split_image("localhost:5000/app"),
            ("localhost:5000/app".into(), Some("latest".into()))
        );
        assert_eq!(
            split_image("localhost:5000/app:v1"),
            ("localhost:5000/app".into(), Some("v1".into()))
        );
        assert_eq!(split_image("a/b@sha256:00"), ("a/b@sha256:00".into(), None));
    }
}
