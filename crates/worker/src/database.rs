//! Managed database containers (PostgreSQL, MySQL, MariaDB, Redis, Valkey,
//! MongoDB): creation, lifecycle, dumps and restores.
//!
//! Containers are built from the fixed per-engine specs in
//! `ambideploy_core::dbengine`; requests carry only an engine, a version
//! tag, credentials and limits. Data lives in a labelled named volume that
//! survives container re-creation and is removed only on an explicit purge.

use std::collections::HashMap;

use axum::body::Bytes;
use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
use bollard::models::{
    ContainerCreateBody, EndpointSettings, HealthConfig, HostConfig, HostConfigLogConfig, Mount,
    MountType, NetworkingConfig, PortBinding, RestartPolicy, RestartPolicyNameEnum,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectContainerOptions, RemoveContainerOptionsBuilder,
    StopContainerOptionsBuilder,
};
use futures_util::{Stream, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use ambideploy_core::dbengine::{self, DATABASE_LABEL, DbEngine, KV_RESTORE_FILE};
use ambideploy_core::model::OWNER_LABEL;
use ambideploy_core::worker_api::{
    DatabaseRequest, DatabaseStatus, PullRequest, RestoreResult, frame, project_network,
};

use crate::docker::{DockerOps, OpResult, PROJECT_LABEL, WorkerOpError};

/// Engine of a database container (value: `DbEngine::as_str`).
pub const ENGINE_LABEL: &str = "io.ambideploy.db-engine";
/// Seconds a database gets to shut down cleanly before it is killed.
const STOP_TIMEOUT: i64 = 60;
/// Tool output kept for error messages and restore results.
const MAX_TAIL_BYTES: usize = 8 * 1024;
const NANOS: i64 = 1_000_000_000;

fn validate_db_id(id: &str) -> OpResult<()> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(WorkerOpError::Invalid("invalid database id".into()));
    }
    Ok(())
}

/// Bounded tail of tool output, for messages.
#[derive(Default)]
struct Tail(Vec<u8>);

impl Tail {
    fn push(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
        if self.0.len() > MAX_TAIL_BYTES {
            let cut = self.0.len() - MAX_TAIL_BYTES;
            self.0.drain(..cut);
        }
    }
    fn lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.0)
            .lines()
            .map(str::trim_end)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }
    fn text(&self) -> String {
        self.lines().join("\n")
    }
}

impl DockerOps {
    /// Create the database container, replacing an existing one (the data
    /// volume is kept). Pulls the image if it is missing or `pull` is set.
    pub async fn ensure_database(&self, req: &DatabaseRequest) -> OpResult<DatabaseStatus> {
        req.validate()
            .map_err(|e| WorkerOpError::Invalid(e.to_string()))?;
        let spec = dbengine::container_spec(req.engine, &req.version, &req.credentials);
        let have_image = self
            .docker
            .inspect_image(
                &spec.image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
            .is_ok();
        if req.pull || !have_image {
            self.pull(&PullRequest {
                image: spec.image.clone(),
                auth: None,
            })
            .await?;
        }
        let network = project_network(&req.project_id);
        self.ensure_network(&network, &req.project_id).await?;
        let volume = dbengine::volume_name(&req.database_id);
        self.ensure_volume_with(&volume, DATABASE_LABEL, &req.database_id)
            .await?;

        let name = dbengine::container_name(&req.database_id);
        if self.database_container_id(&req.database_id).await.is_ok() {
            self.remove_database_container(&req.database_id).await?;
        }

        let port_key = format!("{}/tcp", req.engine.port());
        let labels = HashMap::from([
            (OWNER_LABEL.to_string(), "true".to_string()),
            (PROJECT_LABEL.to_string(), req.project_id.clone()),
            (DATABASE_LABEL.to_string(), req.database_id.clone()),
            (ENGINE_LABEL.to_string(), req.engine.as_str().to_string()),
        ]);
        let port_bindings = req.public_port.map(|p| {
            HashMap::from([(
                port_key.clone(),
                Some(vec![PortBinding {
                    host_ip: Some("0.0.0.0".into()),
                    host_port: Some(p.to_string()),
                }]),
            )])
        });
        let host_config = HostConfig {
            memory: req.memory_mb.map(|m| i64::from(m) * 1024 * 1024),
            nano_cpus: req.cpu_millis.map(|c| i64::from(c) * 1_000_000),
            pids_limit: Some(4096),
            privileged: Some(false),
            security_opt: Some(vec!["no-new-privileges:true".into()]),
            restart_policy: Some(RestartPolicy {
                name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
                maximum_retry_count: None,
            }),
            network_mode: Some(network.clone()),
            port_bindings,
            mounts: Some(vec![Mount {
                typ: Some(MountType::VOLUME),
                source: Some(volume),
                target: Some(spec.data_dir.to_string()),
                read_only: Some(false),
                ..Default::default()
            }]),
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
            image: Some(spec.image.clone()),
            env: Some(spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect()),
            entrypoint: spec.entrypoint.clone(),
            cmd: spec.cmd.clone(),
            labels: Some(labels),
            exposed_ports: Some(vec![port_key]),
            stop_timeout: Some(STOP_TIMEOUT),
            healthcheck: Some(HealthConfig {
                test: Some(vec!["CMD-SHELL".into(), spec.health.clone()]),
                interval: Some(10 * NANOS),
                timeout: Some(5 * NANOS),
                retries: Some(5),
                start_period: Some(180 * NANOS),
                start_interval: Some(2 * NANOS),
            }),
            host_config: Some(host_config),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(
                    network,
                    EndpointSettings {
                        aliases: Some(vec![req.name.clone()]),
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
        self.docker
            .start_container(
                &created.id,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await?;
        self.database_status(&req.database_id).await
    }

    /// The container id of a managed database, or NotFound.
    async fn database_container_id(&self, database_id: &str) -> OpResult<String> {
        Ok(self.database_container(database_id).await?.0)
    }

    async fn database_container(&self, database_id: &str) -> OpResult<(String, DbEngine)> {
        validate_db_id(database_id)?;
        let c = self
            .docker
            .inspect_container(
                &dbengine::container_name(database_id),
                None::<InspectContainerOptions>,
            )
            .await?;
        let labels = c
            .config
            .as_ref()
            .and_then(|c| c.labels.clone())
            .unwrap_or_default();
        if labels.get(OWNER_LABEL).map(String::as_str) != Some("true")
            || labels.get(DATABASE_LABEL).map(String::as_str) != Some(database_id)
        {
            return Err(WorkerOpError::NotFound);
        }
        let engine = labels
            .get(ENGINE_LABEL)
            .and_then(|e| DbEngine::parse(e).ok())
            .ok_or(WorkerOpError::NotFound)?;
        Ok((c.id.unwrap_or_default(), engine))
    }

    pub async fn database_status(&self, database_id: &str) -> OpResult<DatabaseStatus> {
        let id = self.database_container_id(database_id).await?;
        let c = self
            .docker
            .inspect_container(&id, None::<InspectContainerOptions>)
            .await?;
        let state = c.state.unwrap_or_default();
        Ok(DatabaseStatus {
            container_id: id,
            image_id: c.image.unwrap_or_default(),
            running: state.running.unwrap_or(false),
            state: state.status.map(|s| s.to_string()).unwrap_or_default(),
            health: state.health.and_then(|h| h.status).map(|s| s.to_string()),
        })
    }

    pub async fn start_database(&self, database_id: &str) -> OpResult<DatabaseStatus> {
        let id = self.database_container_id(database_id).await?;
        match self
            .docker
            .start_container(
                &id,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
        {
            Ok(_)
            | Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304, ..
            }) => {}
            Err(e) => return Err(e.into()),
        }
        self.database_status(database_id).await
    }

    pub async fn stop_database(&self, database_id: &str) -> OpResult<DatabaseStatus> {
        let id = self.database_container_id(database_id).await?;
        let opts = StopContainerOptionsBuilder::default()
            .t(STOP_TIMEOUT as i32)
            .build();
        match self.docker.stop_container(&id, Some(opts)).await {
            Ok(_)
            | Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304, ..
            }) => {}
            Err(e) => return Err(e.into()),
        }
        self.database_status(database_id).await
    }

    /// Stop cleanly, then remove the container. The volume is kept.
    async fn remove_database_container(&self, database_id: &str) -> OpResult<()> {
        let _ = self.stop_database(database_id).await;
        let id = self.database_container_id(database_id).await?;
        let opts = RemoveContainerOptionsBuilder::default()
            .force(true)
            .v(false)
            .build();
        self.docker.remove_container(&id, Some(opts)).await?;
        Ok(())
    }

    /// Remove the database container; with `purge`, also its data volume.
    /// Missing resources are not an error (idempotent deletion).
    pub async fn remove_database(&self, database_id: &str, purge: bool) -> OpResult<()> {
        validate_db_id(database_id)?;
        match self.remove_database_container(database_id).await {
            Ok(()) | Err(WorkerOpError::NotFound) => {}
            Err(e) => return Err(e),
        }
        if purge {
            let volume = dbengine::volume_name(database_id);
            match self.docker.inspect_volume(&volume).await {
                Ok(v) => {
                    if v.labels.get(OWNER_LABEL).map(String::as_str) != Some("true")
                        || v.labels.get(DATABASE_LABEL).map(String::as_str) != Some(database_id)
                    {
                        return Err(WorkerOpError::Invalid(format!(
                            "volume {volume} is not this database's volume"
                        )));
                    }
                    self.docker
                        .remove_volume(
                            &volume,
                            None::<bollard::query_parameters::RemoveVolumeOptions>,
                        )
                        .await?;
                }
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Run the engine's dump tool and send its stdout as framed data,
    /// ending with `END_OK` only if the tool exited 0.
    pub async fn dump_database(&self, database_id: &str, tx: mpsc::Sender<Bytes>) {
        let end = match self.dump_inner(database_id, &tx).await {
            Ok(summary) => frame::encode(frame::END_OK, summary.as_bytes()),
            Err(e) => frame::encode(frame::END_ERR, e.to_string().as_bytes()),
        };
        let _ = tx.send(Bytes::from(end)).await;
    }

    async fn dump_inner(&self, database_id: &str, tx: &mpsc::Sender<Bytes>) -> OpResult<String> {
        let (id, engine) = self.database_container(database_id).await?;
        let status = self.database_status(database_id).await?;
        if !status.running {
            return Err(WorkerOpError::Invalid("the database is not running".into()));
        }
        let exec = self
            .docker
            .create_exec(
                &id,
                CreateExecOptions::<String> {
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    cmd: Some(dbengine::dump_command(engine)),
                    ..Default::default()
                },
            )
            .await?;
        let StartExecResults::Attached { mut output, .. } = self
            .docker
            .start_exec(&exec.id, None::<StartExecOptions>)
            .await?
        else {
            return Err(WorkerOpError::Docker("exec did not attach".into()));
        };
        let mut stderr = Tail::default();
        let mut bytes: u64 = 0;
        while let Some(item) = output.next().await {
            match item? {
                bollard::container::LogOutput::StdOut { message } => {
                    for chunk in message.chunks(frame::MAX_FRAME) {
                        bytes += chunk.len() as u64;
                        if tx
                            .send(Bytes::from(frame::encode(frame::DATA, chunk)))
                            .await
                            .is_err()
                        {
                            // Client went away; dropping the attach stream
                            // closes the tool's stdout.
                            return Err(WorkerOpError::Invalid("cancelled".into()));
                        }
                    }
                }
                bollard::container::LogOutput::StdErr { message } => stderr.push(&message),
                _ => {}
            }
        }
        let code = self.exec_exit_code(&exec.id).await?;
        if code != Some(0) {
            return Err(WorkerOpError::Docker(format!(
                "{} dump failed (exit {}): {}",
                engine.label(),
                code.map_or("unknown".into(), |c| c.to_string()),
                stderr.text()
            )));
        }
        if bytes == 0 {
            return Err(WorkerOpError::Docker(format!(
                "{} dump produced no data",
                engine.label()
            )));
        }
        Ok(stderr.text())
    }

    /// Restore a plaintext dump (streamed request body) into a running
    /// database. Redis and Valkey restore by replacing the data file and
    /// restarting the container.
    pub async fn restore_database<S>(&self, database_id: &str, body: S) -> OpResult<RestoreResult>
    where
        S: Stream<Item = Result<Bytes, axum::Error>> + Send + Unpin,
    {
        let (id, engine) = self.database_container(database_id).await?;
        if !self.database_status(database_id).await?.running {
            return Err(WorkerOpError::Invalid(
                "start the database before restoring".into(),
            ));
        }
        let cmd = match dbengine::restore_command(engine) {
            Some(c) => c,
            None => vec![
                "sh".into(),
                "-c".into(),
                format!(
                    "cat > /data/{KV_RESTORE_FILE}.part && mv /data/{KV_RESTORE_FILE}.part /data/{KV_RESTORE_FILE}"
                ),
            ],
        };
        let out = self.exec_with_stdin(&id, cmd, body).await?;
        if dbengine::restore_command(engine).is_none() {
            // The container entrypoint swaps the file in before the server
            // starts (see `dbengine::container_spec`).
            self.docker
                .restart_container(
                    &id,
                    Some(
                        bollard::query_parameters::RestartContainerOptionsBuilder::default()
                            .t(STOP_TIMEOUT as i32)
                            .build(),
                    ),
                )
                .await?;
        }
        Ok(out)
    }

    /// Exit code of a finished exec; waits briefly because Docker may still
    /// report it running just after its output closed.
    async fn exec_exit_code(&self, exec_id: &str) -> OpResult<Option<i64>> {
        for _ in 0..50 {
            let i = self.docker.inspect_exec(exec_id).await?;
            if i.running != Some(true) {
                return Ok(i.exit_code);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Ok(None)
    }

    async fn exec_with_stdin<S>(
        &self,
        container: &str,
        cmd: Vec<String>,
        mut body: S,
    ) -> OpResult<RestoreResult>
    where
        S: Stream<Item = Result<Bytes, axum::Error>> + Send + Unpin,
    {
        let exec = self
            .docker
            .create_exec(
                container,
                CreateExecOptions::<String> {
                    attach_stdin: Some(true),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    cmd: Some(cmd),
                    ..Default::default()
                },
            )
            .await?;
        let StartExecResults::Attached {
            mut output,
            mut input,
        } = self
            .docker
            .start_exec(&exec.id, None::<StartExecOptions>)
            .await?
        else {
            return Err(WorkerOpError::Docker("exec did not attach".into()));
        };
        // Read output concurrently so the tool never blocks on a full pipe.
        let reader = tokio::spawn(async move {
            let mut tail = Tail::default();
            while let Some(Ok(item)) = output.next().await {
                tail.push(&item.into_bytes());
            }
            tail
        });
        let mut write_err = None;
        while let Some(chunk) = body.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => {
                    write_err = Some(format!("upload interrupted: {e}"));
                    break;
                }
            };
            if let Err(e) = input.write_all(&chunk).await {
                write_err = Some(format!("the restore tool stopped reading: {e}"));
                break;
            }
        }
        let _ = input.shutdown().await;
        drop(input);
        let tail = reader
            .await
            .map_err(|e| WorkerOpError::Docker(e.to_string()))?;
        let code = self.exec_exit_code(&exec.id).await?;
        if let Some(e) = write_err {
            return Err(WorkerOpError::Docker(format!("{e}\n{}", tail.text())));
        }
        if code != Some(0) {
            return Err(WorkerOpError::Docker(format!(
                "restore failed (exit {}): {}",
                code.map_or("unknown".into(), |c| c.to_string()),
                tail.text()
            )));
        }
        Ok(RestoreResult {
            output: tail.lines(),
        })
    }
}
