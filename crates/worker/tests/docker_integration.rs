//! Real Docker Engine test. Opt-in: `AMBIDEPLOY_DOCKER_TESTS=1`.
//! Creates only AmbiDeploy-labelled resources with unique names and removes
//! them afterwards. Never touches unrelated containers.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ambideploy_core::config::UpstreamMode;
use ambideploy_core::ipc;
use ambideploy_core::worker_api::*;
use ambideploy_worker::docker::DockerOps;
use ambideploy_worker::{WorkerState, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const IMAGE: &str = "traefik/whoami:v1.10.3";

fn enabled() -> bool {
    std::env::var("AMBIDEPLOY_DOCKER_TESTS").is_ok_and(|v| v == "1")
}

fn docker_socket() -> PathBuf {
    std::env::var("DOCKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/run/docker.sock"))
}

async fn call(
    sock: &std::path::Path,
    token: &str,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> ipc::IpcResponse {
    ipc::request(
        sock,
        method,
        path,
        token,
        body.map(|b| serde_json::to_vec(&b).unwrap()),
        Duration::from_secs(300),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn worker_runs_managed_container_end_to_end() {
    if !enabled() {
        eprintln!("skipped: set AMBIDEPLOY_DOCKER_TESTS=1");
        return;
    }
    let mode = if std::env::var("AMBIDEPLOY_UPSTREAM_MODE").is_ok_and(|v| v == "host_loopback") {
        UpstreamMode::HostLoopback
    } else {
        UpstreamMode::ContainerIp
    };
    // A stand-in for the proxy container of a Docker Compose installation:
    // the worker must attach it to each project network it creates.
    let ingress = format!("ambi-itest-ingress-{}", std::process::id());
    let docker = DockerOps::connect(&docker_socket(), mode)
        .unwrap()
        .negotiate()
        .await
        .unwrap()
        .with_ingress(vec![ingress.clone()]);
    let dir = std::env::temp_dir().join(format!("ambi-w-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("worker.sock");
    let token = "test-token-0123456789".to_string();
    let state = WorkerState {
        docker,
        token: Arc::new(token.clone()),
    };
    let s2 = sock.clone();
    tokio::spawn(async move { serve(&s2, state).await.unwrap() });
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // auth enforced
    let r = call(&sock, "wrong", "GET", "/v1/system", None).await;
    assert_eq!(r.status, 401);
    let r = call(&sock, &token, "GET", "/v1/system", None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));

    // invalid requests rejected before reaching Docker
    let r = call(
        &sock,
        &token,
        "POST",
        "/v1/images/pull",
        Some(serde_json::json!({"image": "--help"})),
    )
    .await;
    assert_eq!(r.status, 400);

    let r = call(
        &sock,
        &token,
        "POST",
        "/v1/images/pull",
        Some(serde_json::json!({"image": IMAGE})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let pulled: PullResponse = serde_json::from_slice(&r.body).unwrap();
    assert!(pulled.image_id.starts_with("sha256:"));

    let out = std::process::Command::new("docker")
        .args(["run", "-d", "--name", &ingress, IMAGE])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let project_id = uuid_like();
    let deployment_id = uuid_like();
    let run = RunRequest {
        project_id: project_id.clone(),
        app_id: "test-app".into(),
        app_name: "itest".into(),
        deployment_id: deployment_id.clone(),
        replica: 0,
        image: pulled.image_id.clone(),
        env: vec![("WHOAMI_NAME".into(), "ambideploy-itest".into())],
        internal_port: 80,
        cpu_millis: Some(250),
        memory_mb: Some(64),
        restart_policy: "no".into(),
    };
    let r = call(
        &sock,
        &token,
        "POST",
        "/v1/containers",
        Some(serde_json::to_value(&run).unwrap()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let started: RunResponse = serde_json::from_slice(&r.body).unwrap();
    let nets = std::process::Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}",
            &ingress,
        ])
        .output()
        .unwrap();
    let nets = String::from_utf8_lossy(&nets.stdout).to_string();
    assert!(
        nets.contains(&project_network(&project_id)),
        "ingress container not attached: {nets}"
    );

    // Running again with the same deterministic name replaces (idempotent retry).
    let r = call(
        &sock,
        &token,
        "POST",
        "/v1/containers",
        Some(serde_json::to_value(&run).unwrap()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let started2: RunResponse = serde_json::from_slice(&r.body).unwrap();
    assert_ne!(started.container_id, started2.container_id);
    let r = call(
        &sock,
        &token,
        "GET",
        &format!("/v1/containers/{}", started.container_id),
        None,
    )
    .await;
    assert_eq!(r.status, 404, "replaced container must be gone");

    // Reach the app via the upstream address the worker reported.
    let addr = format!("{}:{}", started2.upstream_host, started2.upstream_port);
    let mut body = String::new();
    for _ in 0..40 {
        if let Ok(mut s) = tokio::net::TcpStream::connect(&addr).await {
            s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            body.clear();
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            body = String::from_utf8_lossy(&buf).to_string();
            if body.contains("200 OK") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(body.contains("Name: ambideploy-itest"), "{addr}: {body}");

    let r = call(&sock, &token, "GET", "/v1/containers?app_id=test-app", None).await;
    let list: Vec<ContainerStatus> = serde_json::from_slice(&r.body).unwrap();
    assert!(
        list.iter()
            .any(|c| c.id == started2.container_id && c.running)
    );

    let r = call(
        &sock,
        &token,
        "GET",
        &format!("/v1/containers/{}/logs?tail=20", started2.container_id),
        None,
    )
    .await;
    assert_eq!(r.status, 200);

    // Unmanaged containers are invisible: create one via the CLI and try.
    let out = std::process::Command::new("docker")
        .args([
            "create",
            "--name",
            &format!("ambi-unmanaged-{}", std::process::id()),
            IMAGE,
        ])
        .output()
        .unwrap();
    let foreign = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !foreign.is_empty() {
        let r = call(
            &sock,
            &token,
            "DELETE",
            &format!("/v1/containers/{foreign}"),
            None,
        )
        .await;
        assert_eq!(r.status, 404, "worker must not touch unmanaged containers");
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &foreign])
            .output();
    }

    let r = call(
        &sock,
        &token,
        "POST",
        &format!("/v1/containers/{}/stop", started2.container_id),
        Some(serde_json::json!({"timeout_secs": 2})),
    )
    .await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let r = call(
        &sock,
        &token,
        "DELETE",
        &format!("/v1/containers/{}", started2.container_id),
        None,
    )
    .await;
    assert_eq!(r.status, 204);

    // cleanup the ingress stand-in and the test project's network
    let _ = std::process::Command::new("docker")
        .args(["rm", "-f", &ingress])
        .output();
    let _ = std::process::Command::new("docker")
        .args(["network", "rm", &project_network(&project_id)])
        .output();
    let _ = std::fs::remove_dir_all(dir);
}

fn uuid_like() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{:08x}-0000-4000-8000-{:012x}",
        (n >> 32) as u32,
        n as u64 & 0xffff_ffff_ffff
    )
}
