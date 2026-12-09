//! Real Docker Engine test. Opt-in: `AMBIDEPLOY_DOCKER_TESTS=1`.
//! Creates only AmbiDeploy-labelled resources with unique names and removes
//! them afterwards. Never touches unrelated containers.

use std::path::PathBuf;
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
    let state = WorkerState::new(
        docker,
        token.clone(),
        ambideploy_worker::build::BuildEnv::new(
            std::env::temp_dir().join(format!("ambi-worker-test-{}", std::process::id())),
            docker_socket(),
        ),
        1,
    );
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
    let volume = format!("ambi-v-itest{}-data", std::process::id());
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
        volumes: vec![VolumeMount {
            volume: volume.clone(),
            mount_path: "/data".into(),
        }],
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

    // The volume was created with the owner label.
    let out = std::process::Command::new("docker")
        .args([
            "volume",
            "inspect",
            "-f",
            "{{index .Labels \"io.ambideploy.managed\"}}",
            &volume,
        ])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "true");
    let _ = std::process::Command::new("docker")
        .args(["volume", "rm", &volume])
        .output();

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

/// Read an NDJSON build stream to the end.
async fn stream_build(
    sock: &std::path::Path,
    token: &str,
    req: &BuildRequest,
) -> (Vec<String>, BuildEvent) {
    let mut logs = Vec::new();
    let mut last = None;
    ipc::request_lines(
        sock,
        "POST",
        "/v1/builds",
        token,
        serde_json::to_vec(req).unwrap(),
        Duration::from_secs(600),
        |line| {
            let ev: BuildEvent = serde_json::from_str(line).unwrap();
            match ev {
                BuildEvent::Log(l) => logs.push(l),
                other => last = Some(other),
            }
        },
    )
    .await
    .unwrap();
    (logs, last.expect("final event"))
}

async fn start_worker(tag: &str) -> (PathBuf, String, PathBuf) {
    let docker = DockerOps::connect(&docker_socket(), UpstreamMode::ContainerIp)
        .unwrap()
        .negotiate()
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("ambi-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("worker.sock");
    let token = "test-token-0123456789".to_string();
    let state = WorkerState::new(
        docker,
        token.clone(),
        ambideploy_worker::build::BuildEnv::new(dir.join("work"), docker_socket()),
        1,
    );
    let s2 = sock.clone();
    tokio::spawn(async move { serve(&s2, state).await.unwrap() });
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    (sock, token, dir)
}

#[tokio::test]
async fn worker_builds_inline_dockerfile_and_prunes() {
    if !enabled() {
        eprintln!("skipped: set AMBIDEPLOY_DOCKER_TESTS=1");
        return;
    }
    let (sock, token, dir) = start_worker("build").await;
    let app_id = format!("itest-build-{}", std::process::id());
    let mk = |dep: String, dockerfile: &str| BuildRequest {
        project_id: "p1".into(),
        app_id: app_id.clone(),
        app_name: "itest-build".into(),
        deployment_id: dep,
        source: BuildSource::Inline {
            dockerfile: dockerfile.into(),
        },
        context: ".".into(),
        dockerfile: "Dockerfile".into(),
        build_args: vec![("GREETING".into(), "supersecretvalue".into())],
        registries: vec![],
    };
    let df = format!("FROM {IMAGE}\nARG GREETING\nRUN [\"/whoami\", \"--help\"]\n");
    let req = mk(uuid_like(), &df);
    let (logs, fin) = stream_build(&sock, &token, &req).await;
    let BuildEvent::Built {
        image_id,
        image,
        commit,
    } = fin
    else {
        panic!("build failed: {fin:?}\n{}", logs.join("\n"));
    };
    assert!(image_id.starts_with("sha256:"));
    assert_eq!(image, req.image_tag());
    assert!(commit.is_none());
    assert!(
        !logs.iter().any(|l| l.contains("supersecretvalue")),
        "build arg leaked"
    );

    // A failing build reports an error, not a panic or a hang.
    let bad = mk(uuid_like(), "FROM scratch\nRUN /does-not-exist\n");
    let (_, fin) = stream_build(&sock, &token, &bad).await;
    assert!(matches!(fin, BuildEvent::Error(_)), "{fin:?}");

    // Invalid requests are refused before anything runs.
    let mut evil = mk(uuid_like(), &df);
    evil.dockerfile = "../../../etc/passwd".into();
    let r = ipc::request(
        &sock,
        "POST",
        "/v1/builds",
        &token,
        Some(serde_json::to_vec(&evil).unwrap()),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 400);

    // Prune keeps the listed image and removes the rest of this app's images.
    let second = mk(uuid_like(), &format!("{df}LABEL x=2\n"));
    let (_, fin2) = stream_build(&sock, &token, &second).await;
    let BuildEvent::Built { image_id: id2, .. } = fin2 else {
        panic!("{fin2:?}")
    };
    let r = call(
        &sock,
        &token,
        "POST",
        "/v1/images/prune",
        Some(serde_json::json!({"app_id": app_id, "keep": [id2]})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let gone = std::process::Command::new("docker")
        .args(["image", "inspect", &image_id])
        .output()
        .unwrap();
    assert!(!gone.status.success(), "old image should be pruned");
    let kept = std::process::Command::new("docker")
        .args(["image", "inspect", &id2])
        .output()
        .unwrap();
    assert!(kept.status.success(), "kept image must remain");
    let _ = std::process::Command::new("docker")
        .args(["image", "rm", "-f", &id2])
        .output();
    let _ = std::fs::remove_dir_all(dir);
}

/// Clones a small public repository. Needs network: AMBIDEPLOY_NETWORK_TESTS=1.
#[tokio::test]
async fn worker_clones_public_git_repository() {
    if !std::env::var("AMBIDEPLOY_NETWORK_TESTS").is_ok_and(|v| v == "1") {
        eprintln!("skipped: set AMBIDEPLOY_NETWORK_TESTS=1");
        return;
    }
    let dir = std::env::temp_dir().join(format!("ambi-git-{}", std::process::id()));
    let env = ambideploy_worker::build::BuildEnv::new(dir.clone(), docker_socket());
    let scratch = ambideploy_worker::build::Scratch::create(&env, "clone").unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let src = GitSource {
        url: "https://github.com/octocat/Hello-World.git".into(),
        branch: Some("master".into()),
        commit: None,
        auth: None,
    };
    let sha = ambideploy_worker::build::checkout(&env, &scratch, &src, &tx)
        .await
        .unwrap();
    assert_eq!(sha.len(), 40);
    assert!(scratch.src().join("README").exists());
    // Pinning a commit checks out exactly that commit.
    let scratch2 = ambideploy_worker::build::Scratch::create(&env, "clone2").unwrap();
    let pinned = GitSource {
        commit: Some(sha.clone()),
        ..src
    };
    let sha2 = ambideploy_worker::build::checkout(&env, &scratch2, &pinned, &tx)
        .await
        .unwrap();
    assert_eq!(sha, sha2);
    // A private or missing repository without a credential: GitHub asks for
    // a login, and the error says what to do.
    let scratch3 = ambideploy_worker::build::Scratch::create(&env, "clone3").unwrap();
    let missing = GitSource {
        url: "https://github.com/octocat/this-repository-does-not-exist-ambi.git".into(),
        branch: None,
        commit: None,
        auth: None,
    };
    let e = ambideploy_worker::build::checkout(&env, &scratch3, &missing, &tx)
        .await
        .unwrap_err();
    assert!(e.contains("No Git credential is selected"), "{e}");
    drop(scratch3);
    drop(tx);
    drain.await.unwrap();
    drop(scratch);
    drop(scratch2);
    let _ = std::fs::remove_dir_all(dir);
}

async fn stream_compose(
    sock: &std::path::Path,
    token: &str,
    req: &ComposeRequest,
) -> (Vec<String>, BuildEvent) {
    let mut logs = Vec::new();
    let mut last = None;
    let r = ipc::request_lines(
        sock,
        "POST",
        "/v1/compose",
        token,
        serde_json::to_vec(req).unwrap(),
        Duration::from_secs(600),
        |line| match serde_json::from_str::<BuildEvent>(line).unwrap() {
            BuildEvent::Log(l) => logs.push(l),
            other => last = Some(other),
        },
    )
    .await
    .unwrap();
    assert!(r.is_success(), "{}", String::from_utf8_lossy(&r.body));
    (logs, last.expect("final event"))
}

#[tokio::test]
async fn worker_deploys_compose_application() {
    if !enabled() {
        eprintln!("skipped: set AMBIDEPLOY_DOCKER_TESTS=1");
        return;
    }
    let mode = if std::env::var("AMBIDEPLOY_UPSTREAM_MODE").is_ok_and(|v| v == "host_loopback") {
        UpstreamMode::HostLoopback
    } else {
        UpstreamMode::ContainerIp
    };
    let docker = DockerOps::connect(&docker_socket(), mode)
        .unwrap()
        .negotiate()
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("ambi-compose-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("worker.sock");
    let token = "test-token-0123456789".to_string();
    let state = WorkerState::new(
        docker,
        token.clone(),
        ambideploy_worker::build::BuildEnv::new(dir.join("work"), docker_socket()),
        1,
    );
    let s2 = sock.clone();
    tokio::spawn(async move { serve(&s2, state).await.unwrap() });
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let project_id = uuid_like();
    let app_id = format!("itest-compose-{}", std::process::id());
    let content = format!(
        "services:\n  web:\n    image: ${{WEB_IMAGE}}\n    environment:\n      WHOAMI_NAME: ${{UNSET_NAME:-compose-web}}\n      DOLLAR: price$$5\n    depends_on: [api]\n    networks: [front, back]\n  api:\n    image: {IMAGE}\n    volumes:\n      - cache:/cache\n    networks:\n      back:\n        aliases: [api.internal]\nvolumes:\n  cache:\nnetworks:\n  front:\n  back:\n    driver: bridge\n"
    );
    let mk = |content: String| ComposeRequest {
        project_id: project_id.clone(),
        app_id: app_id.clone(),
        app_name: "itest-compose".into(),
        deployment_id: uuid_like(),
        source: ComposeSource::Inline { content },
        service: "web".into(),
        internal_port: 80,
        env: vec![
            ("SHARED".into(), "from-app".into()),
            ("WEB_IMAGE".into(), IMAGE.into()),
        ],
        registries: vec![],
    };
    let (logs, fin) = stream_compose(&sock, &token, &mk(content.clone())).await;
    let BuildEvent::Started { upstream, commit } = fin else {
        panic!("compose failed: {fin:?}\n{}", logs.join("\n"));
    };
    assert!(commit.is_none());

    // Reachable at the reported upstream, with the service's own env.
    let addr = format!("{}:{}", upstream.upstream_host, upstream.upstream_port);
    let mut body = String::new();
    for _ in 0..40 {
        if let Ok(mut s) = tokio::net::TcpStream::connect(&addr).await {
            s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            body = String::from_utf8_lossy(&buf).to_string();
            if body.contains("200 OK") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(body.contains("Name: compose-web"), "{addr}: {body}");

    // Every service carries the ownership labels and app env.
    let project = ambideploy_core::compose::compose_project_name(&app_id);
    let out = std::process::Command::new("docker")
        .args([
            "ps",
            "-q",
            "--filter",
            &format!("label=com.docker.compose.project={project}"),
            "--filter",
            "label=io.ambideploy.managed=true",
        ])
        .output()
        .unwrap();
    let ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(ids.len(), 2, "both services run with labels");
    let api_before = String::from_utf8_lossy(
        &std::process::Command::new("docker")
            .args([
                "ps",
                "-q",
                "--filter",
                &format!("label=com.docker.compose.project={project}"),
                "--filter",
                "label=com.docker.compose.service=api",
            ])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    // Declared networks collapse into the project network; aliases stay.
    let nets = std::process::Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{json .NetworkSettings.Networks}}",
            &api_before,
        ])
        .output()
        .unwrap();
    let nets: serde_json::Value = serde_json::from_slice(&nets.stdout).unwrap();
    let nets = nets.as_object().unwrap();
    assert_eq!(nets.len(), 1, "only the project network: {nets:?}");
    let aliases = nets[&project_network(&project_id)]["Aliases"].to_string();
    assert!(aliases.contains("api.internal"), "{aliases}");
    let env = std::process::Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{json .Config.Env}}",
            &upstream.container_id,
        ])
        .output()
        .unwrap();
    let env = String::from_utf8_lossy(&env.stdout).to_string();
    assert!(env.contains("SHARED=from-app"), "{env}");
    // `${VAR}` came from the application's variables, `$$` stays a literal `$`.
    assert!(env.contains("DOLLAR=price$5"), "{env}");

    // Redeploy with a change to `web` only: `api` keeps its container.
    let changed = content.replace("compose-web", "compose-web-2");
    let (logs, fin) = stream_compose(&sock, &token, &mk(changed)).await;
    assert!(
        matches!(fin, BuildEvent::Started { .. }),
        "{fin:?}\n{}",
        logs.join("\n")
    );
    let api_after = String::from_utf8_lossy(
        &std::process::Command::new("docker")
            .args([
                "ps",
                "-q",
                "--filter",
                &format!("label=com.docker.compose.project={project}"),
                "--filter",
                "label=com.docker.compose.service=api",
            ])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    assert_eq!(
        api_before, api_after,
        "unchanged service must not be recreated"
    );

    // Dangerous files are refused before anything runs.
    let evil = mk(format!(
        "services:\n  web:\n    image: {IMAGE}\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n"
    ));
    let r = ipc::request(
        &sock,
        "POST",
        "/v1/compose",
        &token,
        Some(serde_json::to_vec(&evil).unwrap()),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));

    let _ = std::process::Command::new("docker")
        .args(["compose", "--project-name", &project, "down", "--volumes"])
        .output();
    let _ = std::process::Command::new("docker")
        .args(["network", "rm", &project_network(&project_id)])
        .output();
    let _ = std::fs::remove_dir_all(dir);
}
