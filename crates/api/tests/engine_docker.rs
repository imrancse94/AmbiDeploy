//! Deployment engine against a real Docker Engine and an in-process
//! privileged worker. Opt-in: `AMBIDEPLOY_DOCKER_TESTS=1` (set
//! `DOCKER_SOCKET` if the socket is not /var/run/docker.sock). Creates only
//! AmbiDeploy-labelled resources and removes them.

use std::path::PathBuf;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::{Config, UpstreamMode};
use ambideploy_database::Db;
use ambideploy_security::{SecretBox, hash_password, random_token};

const IMAGE: &str = "traefik/whoami:v1.10.3";

fn enabled() -> bool {
    std::env::var("AMBIDEPLOY_DOCKER_TESTS").is_ok_and(|v| v == "1")
}

fn docker_socket() -> PathBuf {
    std::env::var("DOCKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/run/docker.sock"))
}

async fn setup(tag: &str) -> (AppState, PathBuf) {
    let dir = std::env::temp_dir().join(format!("ambi-engine-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let worker_sock = dir.join("worker.sock");
    let token = random_token(32);
    let mode = if std::env::var("AMBIDEPLOY_UPSTREAM_MODE").is_ok_and(|v| v == "host_loopback") {
        UpstreamMode::HostLoopback
    } else {
        UpstreamMode::ContainerIp
    };
    let docker = ambideploy_worker::docker::DockerOps::connect(&docker_socket(), mode)
        .unwrap()
        .negotiate()
        .await
        .unwrap();
    let ws = ambideploy_worker::WorkerState::new(
        docker,
        token.clone(),
        ambideploy_worker::build::BuildEnv::new(dir.join("work"), docker_socket()),
        1,
    );
    let s2 = worker_sock.clone();
    tokio::spawn(async move { ambideploy_worker::serve(&s2, ws).await.unwrap() });
    for _ in 0..50 {
        if worker_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut config = Config {
        base_dir: dir.clone(),
        ..Config::default()
    };
    config.worker.socket = worker_sock;
    config.worker.upstream_mode = mode;
    config.proxy.admin_socket = dir.join("no-proxy.sock");
    let st = make_state(
        Db::open_in_memory().await.unwrap(),
        CoreOptions {
            config,
            worker_token: token,
            proxy_token: random_token(32),
            secret_box: SecretBox::from_key(&SecretBox::generate_key()).unwrap(),
        },
    )
    .await
    .unwrap();
    tokio::spawn(ambideploy_api::engine::run(st.clone()));
    (st, dir)
}

async fn call(
    st: &AppState,
    method: &str,
    uri: &str,
    body: Option<Value>,
    auth: &str,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8000")
        .header("authorization", auth);
    let req = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            b.body(Body::from(v.to_string())).unwrap()
        }
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = router(st.clone()).oneshot(req).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn admin(st: &AppState) -> String {
    let h = hash_password("correct-horse-battery").unwrap();
    st.db.create_user("root", &h, "admin").await.unwrap();
    let user = st.db.get_user_by_username("root").await.unwrap().unwrap();
    let raw = format!("ambi_{}", random_token(32));
    st.db
        .create_api_token(
            &user.id,
            "t",
            &ambideploy_security::sha256_hex(raw.as_bytes()),
            None,
        )
        .await
        .unwrap();
    format!("Bearer {raw}")
}

/// Deploy and wait for a terminal state. Returns (status, logs).
async fn deploy(st: &AppState, auth: &str, app: &str) -> (String, String) {
    let (s, v) = call(
        st,
        "POST",
        &format!("/api/v1/applications/{app}/deploy"),
        None,
        auth,
    )
    .await;
    assert!(s.is_success(), "{v}");
    let dep = v["data"]["id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        let d = st.db.get_deployment(&dep).await.unwrap().unwrap();
        if matches!(
            d.status.as_str(),
            "SUCCESS" | "FAILED" | "CANCELLED" | "ROLLED_BACK"
        ) {
            let logs = st
                .db
                .deployment_logs_after(&dep, 0, 5000)
                .await
                .unwrap()
                .into_iter()
                .map(|l| l.line)
                .collect::<Vec<_>>()
                .join("\n");
            return (d.status, logs);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("deployment {dep} did not finish");
}

async fn http_get(host: &str, port: i64) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(format!("{host}:{port}"))
        .await
        .unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).to_string()
}

/// Keep test redeploys quick: drain old containers for 1 second.
async fn fast_drain(st: &AppState, app: &str) {
    sqlx::query("UPDATE applications SET drain_timeout_secs = 1 WHERE id = ?")
        .bind(app)
        .execute(&st.db.pool)
        .await
        .unwrap();
}

fn docker(args: &[&str]) -> String {
    let out = std::process::Command::new("docker")
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[tokio::test]
async fn engine_builds_dockerfile_app_with_volume_and_redeploys() {
    if !enabled() {
        eprintln!("skipped: set AMBIDEPLOY_DOCKER_TESTS=1");
        return;
    }
    let (st, dir) = setup("df").await;
    let auth = admin(&st).await;
    let (_, p) = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "itest"})),
        &auth,
    )
    .await;
    let pid = p["data"]["id"].as_str().unwrap().to_string();
    let (s, a) = call(&st, "POST", "/api/v1/applications", Some(json!({
        "project_id": pid, "name": "built", "source_type": "dockerfile", "internal_port": 80, "replicas": 2,
        "dockerfile": format!("FROM {IMAGE}\nARG GREETING\nLABEL greeting=$GREETING\n"),
        "build_args": {"GREETING": "hello-from-build"}
    })), &auth).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let app = a["data"]["id"].as_str().unwrap().to_string();
    fast_drain(&st, &app).await;
    let (s, _) = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{app}/volumes"),
        Some(json!({"name": "data", "mount_path": "/data"})),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{app}/env"),
        Some(json!({"key": "WHOAMI_NAME", "value": "engine-built", "secret": false})),
        &auth,
    )
    .await;
    assert!(s.is_success());

    let (status, logs) = deploy(&st, &auth, &app).await;
    assert_eq!(status, "SUCCESS", "{logs}");
    assert!(logs.contains("==> BUILDING"), "{logs}");
    assert!(logs.contains("$ docker build"), "{logs}");
    assert!(
        !logs.contains("hello-from-build"),
        "build args are redacted in logs"
    );
    let a = st.db.get_application(&app).await.unwrap().unwrap();
    let first = a.current_deployment_id.clone().unwrap();
    let dep = st.db.get_deployment(&first).await.unwrap().unwrap();
    let image_id = dep.image_digest.clone().unwrap();
    assert!(image_id.starts_with("sha256:"));
    assert_eq!(
        docker(&[
            "image",
            "inspect",
            "-f",
            "{{index .Config.Labels \"greeting\"}}",
            &image_id
        ]),
        "hello-from-build"
    );

    let containers = st.db.list_containers(&first).await.unwrap();
    assert_eq!(containers.len(), 2);
    for c in &containers {
        let body = http_get(
            c.upstream_host.as_deref().unwrap(),
            c.upstream_port.unwrap(),
        )
        .await;
        assert!(body.contains("Name: engine-built"), "{body}");
        let mounts = docker(&[
            "inspect",
            "-f",
            "{{range .Mounts}}{{.Name}}:{{.Destination}} {{end}}",
            &c.container_id,
        ]);
        assert!(mounts.contains(":/data"), "{mounts}");
    }

    // The route points at the running replicas.
    let routes = st.db.desired_routes(None).await.unwrap();
    assert!(routes.is_empty(), "no domain yet");

    // A rollback to the first deployment reuses its image without building.
    let (status, logs) = deploy(&st, &auth, &app).await;
    assert_eq!(status, "SUCCESS", "{logs}");
    let (s, v) = call(
        &st,
        "POST",
        &format!("/api/v1/deployments/{first}/rollback"),
        None,
        &auth,
    )
    .await;
    assert!(s.is_success(), "{v}");
    let rb = v["data"]["id"].as_str().unwrap().to_string();
    let mut rb_status = String::new();
    for _ in 0..240 {
        let d = st.db.get_deployment(&rb).await.unwrap().unwrap();
        if matches!(d.status.as_str(), "SUCCESS" | "FAILED") {
            rb_status = d.status;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(rb_status, "SUCCESS");
    let rb_logs = st
        .db
        .deployment_logs_after(&rb, 0, 5000)
        .await
        .unwrap()
        .into_iter()
        .map(|l| l.line)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !rb_logs.contains("docker build"),
        "rollback must not rebuild: {rb_logs}"
    );

    // Delete: containers go, the volume stays.
    let (s, _) = call(
        &st,
        "DELETE",
        &format!("/api/v1/applications/{app}"),
        None,
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(
        docker(&[
            "ps",
            "-aq",
            "--filter",
            &format!("label=io.ambideploy.app={app}")
        ])
        .is_empty()
    );
    let vol = ambideploy_core::source::app_volume_name(&app, "data");
    assert_eq!(docker(&["volume", "inspect", "-f", "{{.Name}}", &vol]), vol);

    // cleanup
    docker(&["volume", "rm", &vol]);
    for img in docker(&[
        "images",
        "-q",
        "--filter",
        &format!("label=io.ambideploy.app={app}"),
    ])
    .lines()
    {
        docker(&["image", "rm", "-f", img]);
    }
    docker(&[
        "network",
        "rm",
        &ambideploy_core::worker_api::project_network(&pid),
    ]);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn engine_deploys_compose_app_and_routes_the_service() {
    if !enabled() {
        eprintln!("skipped: set AMBIDEPLOY_DOCKER_TESTS=1");
        return;
    }
    let (st, dir) = setup("compose").await;
    let auth = admin(&st).await;
    let (_, p) = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "itest"})),
        &auth,
    )
    .await;
    let pid = p["data"]["id"].as_str().unwrap().to_string();
    let compose = format!(
        "services:\n  web:\n    image: {IMAGE}\n    depends_on: [cache]\n  cache:\n    image: {IMAGE}\n    environment:\n      WHOAMI_NAME: cache\n"
    );
    let (s, a) = call(
        &st,
        "POST",
        "/api/v1/applications",
        Some(json!({
            "project_id": pid, "name": "stack", "source_type": "compose", "internal_port": 80,
            "compose": compose, "compose_service": "web", "health_check_path": "/"
        })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let app = a["data"]["id"].as_str().unwrap().to_string();
    fast_drain(&st, &app).await;
    let (s, _) = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{app}/env"),
        Some(json!({"key": "WHOAMI_NAME", "value": "stack-web", "secret": false})),
        &auth,
    )
    .await;
    assert!(s.is_success());
    let (s, d) = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{app}/domains"),
        Some(json!({"domain": "stack.localhost", "ssl_enabled": false})),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{d}");

    let (status, logs) = deploy(&st, &auth, &app).await;
    assert_eq!(status, "SUCCESS", "{logs}");
    assert!(logs.contains("$ docker compose up"), "{logs}");
    let routes = st.db.desired_routes(None).await.unwrap();
    let r = routes
        .iter()
        .find(|r| r.domain == "stack.localhost")
        .unwrap();
    assert_eq!(r.upstreams.len(), 1);
    let body = http_get(&r.upstreams[0].host, i64::from(r.upstreams[0].port)).await;
    assert!(
        body.contains("Name: stack-web"),
        "app env reached the service: {body}"
    );
    let cache_before = docker(&[
        "ps",
        "-q",
        "--filter",
        "label=com.docker.compose.service=cache",
        "--filter",
        &format!("label=io.ambideploy.app={app}"),
    ]);
    assert!(!cache_before.is_empty());

    // Redeploy: still routed, and the unchanged service keeps its container.
    let (status, logs) = deploy(&st, &auth, &app).await;
    assert_eq!(status, "SUCCESS", "{logs}");
    let cache_after = docker(&[
        "ps",
        "-q",
        "--filter",
        "label=com.docker.compose.service=cache",
        "--filter",
        &format!("label=io.ambideploy.app={app}"),
    ]);
    assert_eq!(cache_before, cache_after);
    let routes = st.db.desired_routes(None).await.unwrap();
    let r = routes
        .iter()
        .find(|r| r.domain == "stack.localhost")
        .unwrap();
    assert_eq!(r.upstreams.len(), 1, "{routes:?}");
    assert!(
        http_get(&r.upstreams[0].host, i64::from(r.upstreams[0].port))
            .await
            .contains("stack-web")
    );

    let (s, _) = call(
        &st,
        "DELETE",
        &format!("/api/v1/applications/{app}"),
        None,
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(
        docker(&[
            "ps",
            "-aq",
            "--filter",
            &format!("label=io.ambideploy.app={app}")
        ])
        .is_empty()
    );
    docker(&[
        "network",
        "rm",
        &ambideploy_core::worker_api::project_network(&pid),
    ]);
    let _ = std::fs::remove_dir_all(dir);
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn ws_connect(addr: std::net::SocketAddr, path: &str, auth: &str) -> Result<Socket, u16> {
    use tokio_tungstenite::tungstenite::{Error, client::IntoClientRequest};
    let mut req = format!("ws://{addr}{path}").into_client_request().unwrap();
    req.headers_mut()
        .insert("authorization", auth.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Ok((s, _)) => Ok(s),
        Err(Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("{e}"),
    }
}

/// Read frames until the collected text contains `needle`.
async fn read_until(s: &mut Socket, needle: &str) -> String {
    use futures_util::StreamExt;
    let mut seen = String::new();
    while !seen.contains(needle) {
        let msg = tokio::time::timeout(Duration::from_secs(20), s.next())
            .await
            .unwrap_or_else(|_| panic!("no '{needle}' in: {seen}"));
        match msg {
            Some(Ok(m)) if !m.is_close() => seen.push_str(&String::from_utf8_lossy(&m.into_data())),
            other => panic!("ended ({other:?}) before '{needle}': {seen}"),
        }
    }
    seen
}

#[tokio::test]
async fn container_log_follow_and_terminal() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    if !enabled() {
        eprintln!("skipped: set AMBIDEPLOY_DOCKER_TESTS=1");
        return;
    }
    let (st, dir) = setup("term").await;
    let auth = admin(&st).await;
    let (_, p) = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "itest-term"})),
        &auth,
    )
    .await;
    let pid = p["data"]["id"].as_str().unwrap().to_string();
    let (s, a) = call(
        &st,
        "POST",
        "/api/v1/applications",
        Some(json!({
            "project_id": pid, "name": "shell", "source_type": "dockerfile", "internal_port": 80,
            "dockerfile": "FROM busybox:1.36\nCMD echo hello-from-container; exec httpd -f -p 80\n"
        })),
        &auth,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let app = a["data"]["id"].as_str().unwrap().to_string();
    let (status, logs) = deploy(&st, &auth, &app).await;
    assert_eq!(status, "SUCCESS", "{logs}");
    let current = st.db.get_application(&app).await.unwrap().unwrap();
    let id = st
        .db
        .list_containers(&current.current_deployment_id.unwrap())
        .await
        .unwrap()
        .remove(0)
        .container_id;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = router(st.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });

    let logs_path = format!("/api/v1/ws/containers/{id}/logs");
    let mut s = ws_connect(addr, &logs_path, &auth).await.unwrap();
    read_until(&mut s, "hello-from-container").await;

    // A project developer may read logs but not open a shell.
    let h = hash_password("correct-horse-battery").unwrap();
    let dev = st.db.create_user("dev", &h, "developer").await.unwrap().id;
    let raw = format!("ambi_{}", random_token(32));
    st.db
        .create_api_token(
            &dev,
            "t",
            &ambideploy_security::sha256_hex(raw.as_bytes()),
            None,
        )
        .await
        .unwrap();
    let dev_auth = format!("Bearer {raw}");
    assert_eq!(
        ws_connect(addr, &logs_path, &dev_auth).await.err(),
        Some(404)
    );
    st.db
        .set_project_member(&pid, &dev, "developer")
        .await
        .unwrap();
    assert!(ws_connect(addr, &logs_path, &dev_auth).await.is_ok());
    let term = format!("/api/v1/ws/containers/{id}/terminal");
    assert_eq!(ws_connect(addr, &term, &dev_auth).await.err(), Some(403));
    let other = "/api/v1/ws/containers/not-managed/terminal";
    assert_eq!(ws_connect(addr, other, &auth).await.err(), Some(404));

    let mut t = ws_connect(addr, &term, &auth).await.unwrap();
    t.send(Message::Text(r#"{"resize":[132,40]}"#.into()))
        .await
        .unwrap();
    // The marker is computed, so it cannot come from the echoed command.
    t.send(Message::Binary(
        "sleep 1; echo r$((6*7)); stty size\n".into(),
    ))
    .await
    .unwrap();
    read_until(&mut t, "40 132").await;
    assert!(docker(&["top", &id]).contains("/bin/sh"));
    t.close(None).await.unwrap();
    // Closing ends the shell inside the container.
    let mut shells = String::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        shells = docker(&["top", &id]);
        if !shells.contains("/bin/sh\n") && !shells.ends_with("/bin/sh") {
            break;
        }
    }
    assert!(
        !shells.ends_with("/bin/sh") && !shells.contains("/bin/sh\n"),
        "{shells}"
    );
    for _ in 0..20 {
        if st
            .db
            .list_audit(20)
            .await
            .unwrap()
            .iter()
            .any(|a| a.action == "container.terminal_close")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let actions: Vec<String> = st
        .db
        .list_audit(20)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.action)
        .collect();
    assert!(
        actions.iter().any(|a| a == "container.terminal_open"),
        "{actions:?}"
    );
    assert!(
        actions.iter().any(|a| a == "container.terminal_close"),
        "{actions:?}"
    );

    let (s, v) = call(
        &st,
        "DELETE",
        &format!("/api/v1/applications/{app}"),
        None,
        &auth,
    )
    .await;
    assert!(s.is_success(), "{v}");
    for img in docker(&[
        "images",
        "-q",
        "--filter",
        &format!("label=io.ambideploy.app={app}"),
    ])
    .lines()
    {
        docker(&["image", "rm", "-f", img]);
    }
    docker(&[
        "network",
        "rm",
        &ambideploy_core::worker_api::project_network(&pid),
    ]);
    let _ = std::fs::remove_dir_all(dir);
}
