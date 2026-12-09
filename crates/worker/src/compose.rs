//! Docker Compose deployments (`docker compose up`).
//!
//! The Compose file is validated (see `ambideploy_core::compose`), rewritten
//! onto the project's private network with ownership labels, written next
//! to the original file (so relative build contexts keep working) and
//! deployed with `docker compose up --wait`. Compose recreates only the
//! services whose configuration changed.

use std::time::Duration;

use serde_json::json;

use ambideploy_core::compose::{
    ComposeTarget, Vars, compose_project_name, parse, parse_dotenv, rewrite, validate_with_vars,
};
use ambideploy_core::config::UpstreamMode;
use ambideploy_core::worker_api::{
    BuildEvent, ComposeRequest, ComposeSource, RunResponse, project_network,
};

use crate::build::{
    BuildEnv, Events, Scratch, checkout, docker_command, docker_config, log, resolve_inside,
    run_logged,
};
use crate::docker::DockerOps;

const UP_TIMEOUT: Duration = Duration::from_secs(3600);

pub async fn deploy(
    env: &BuildEnv,
    docker: &DockerOps,
    req: ComposeRequest,
    tx: Events,
) -> BuildEvent {
    match deploy_inner(env, docker, &req, &tx).await {
        Ok(ev) => ev,
        Err(e) => BuildEvent::Error(e),
    }
}

async fn deploy_inner(
    env: &BuildEnv,
    docker: &DockerOps,
    req: &ComposeRequest,
    tx: &Events,
) -> Result<BuildEvent, String> {
    req.validate().map_err(|e| e.to_string())?;
    let scratch = Scratch::create(env, &format!("compose-{}", req.deployment_id))
        .map_err(|e| format!("cannot create work directory: {e}"))?;
    let (commit, dir, text, from_repo) = match &req.source {
        ComposeSource::Git { git, path } => {
            let sha = checkout(env, &scratch, git, tx).await?;
            let file = resolve_inside(&scratch.src(), path)?;
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("cannot read {path}: {e}"))?;
            let dir = file
                .parent()
                .map(|p| p.to_path_buf())
                .ok_or("compose file has no directory")?;
            (Some(sha), dir, text, true)
        }
        ComposeSource::Inline { content } => {
            let dir = scratch.src();
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            (None, dir, content.clone(), false)
        }
    };
    // `${NAME}` values: the `.env` file next to the Compose file (inside the
    // repository), overridden by the application's environment variables.
    let mut vars = Vars::new();
    if from_repo {
        let rel = dir
            .strip_prefix(scratch.src().canonicalize().map_err(|e| e.to_string())?)
            .map(|p| p.join(".env"))
            .unwrap_or_else(|_| std::path::PathBuf::from(".env"));
        if let Ok(f) = resolve_inside(&scratch.src(), &rel.to_string_lossy())
            && let Ok(meta) = std::fs::metadata(&f)
            && meta.is_file()
            && meta.len() <= 256 * 1024
            && let Ok(t) = std::fs::read_to_string(&f)
        {
            vars = parse_dotenv(&t);
        }
    }
    vars.extend(req.env.iter().cloned());
    let spec = validate_with_vars(parse(&text).map_err(|e| e.to_string())?, from_repo, &vars)
        .map_err(|e| e.to_string())?;
    if !spec.services.contains(&req.service) {
        return Err(format!(
            "service '{}' is not in the Compose file (services: {})",
            req.service,
            spec.services.join(", ")
        ));
    }
    // Build contexts and env files must resolve (after symlinks) inside
    // the repository, not just look like they do.
    if from_repo {
        let root = scratch.src();
        let rel_dir = dir
            .strip_prefix(root.canonicalize().map_err(|e| e.to_string())?)
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        for svc in spec.doc["services"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
        {
            let ctx = match &svc["build"] {
                serde_json::Value::String(c) => Some(c.clone()),
                serde_json::Value::Object(b) => Some(
                    b.get("context")
                        .and_then(|c| c.as_str())
                        .unwrap_or(".")
                        .to_string(),
                ),
                _ => None,
            };
            let mut paths: Vec<String> = ctx.into_iter().collect();
            match &svc["env_file"] {
                serde_json::Value::String(f) => paths.push(f.clone()),
                serde_json::Value::Array(a) => paths.extend(a.iter().filter_map(|f| {
                    f.as_str()
                        .or_else(|| f.get("path").and_then(|p| p.as_str()))
                        .map(str::to_string)
                })),
                _ => {}
            }
            for p in paths {
                let p = p.trim_start_matches("./").trim_end_matches('/');
                let p = if p.is_empty() { "." } else { p };
                let rel = rel_dir.join(p);
                resolve_inside(&root, &rel.to_string_lossy())?;
            }
        }
    }

    let project = compose_project_name(&req.app_id);
    let network = project_network(&req.project_id);
    docker
        .prepare_network(&network, &req.project_id)
        .await
        .map_err(|e| e.to_string())?;
    let mut doc = rewrite(
        &spec,
        &ComposeTarget {
            project_name: &project,
            network: &network,
            app_id: &req.app_id,
            project_id: &req.project_id,
            env: &req.env,
        },
    );
    if docker.upstream_mode() == UpstreamMode::HostLoopback {
        // Development hosts reach containers through a loopback port.
        doc["services"][&req.service]["ports"] =
            json!([format!("127.0.0.1::{}", req.internal_port)]);
    }
    let file = dir.join(".ambideploy-compose.json");
    std::fs::write(
        &file,
        serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("cannot write compose file: {e}"))?;

    let cfg_dir = docker_config(env, &scratch, &req.registries)?;
    let secrets: Vec<String> = req
        .env
        .iter()
        .map(|(_, v)| v.clone())
        .chain(req.registries.iter().map(|r| r.password.clone()))
        .filter(|v| v.len() >= 6)
        .collect();
    let filter = move |l: &str| {
        let mut out = l.to_string();
        for s in &secrets {
            out = out.replace(s.as_str(), "********");
        }
        out
    };
    let mut c = docker_command(env, &scratch, &cfg_dir);
    c.current_dir(&dir)
        .args(["compose", "--progress", "plain", "--project-name"])
        .arg(&project)
        .arg("--file")
        .arg(&file)
        .args([
            "up",
            "--detach",
            "--build",
            "--remove-orphans",
            "--wait",
            "--wait-timeout",
            "600",
        ]);
    log(
        tx,
        format!(
            "$ docker compose up ({} services: {})",
            spec.services.len(),
            spec.services.join(", ")
        ),
    )
    .await;
    run_logged(tx, c, UP_TIMEOUT, &filter)
        .await
        .map_err(|e| format!("docker compose up failed: {e}"))?;

    let c = docker
        .compose_container(&project, &req.service)
        .await
        .map_err(|e| format!("service '{}' has no running container: {e}", req.service))?;
    let (host, port) = docker
        .upstream_of(&c.id, &network, req.internal_port)
        .await
        .map_err(|e| e.to_string())?;
    log(
        tx,
        format!("service {} is running at {host}:{port}", req.service),
    )
    .await;
    Ok(BuildEvent::Started {
        upstream: RunResponse {
            container_id: c.id,
            container_name: c.name,
            upstream_host: host,
            upstream_port: port,
        },
        commit,
    })
}
