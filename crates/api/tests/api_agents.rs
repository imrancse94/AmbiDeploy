//! Agent enrollment and heartbeats over real mutual TLS.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, agent_client, agents, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_database::Db;
use ambideploy_security::{SecretBox, random_token, sha256_hex};

async fn setup() -> (AppState, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.agents.listen = Some(listener.local_addr().unwrap());
    config.agents.host = Some("127.0.0.1".into());
    config.worker.socket = std::env::temp_dir().join("ambi-nonexistent-worker.sock");
    let st = make_state(
        Db::open_in_memory().await.unwrap(),
        CoreOptions {
            config,
            worker_token: random_token(32),
            proxy_token: random_token(32),
            secret_box: SecretBox::from_key(&SecretBox::generate_key()).unwrap(),
        },
    )
    .await
    .unwrap();
    tokio::spawn(agents::serve(st.clone(), listener));
    let id = st.db.create_user("root", "x", "owner").await.unwrap().id;
    st.db
        .create_session(&sha256_hex(b"sid"), &id, "tok", 600, None, None)
        .await
        .unwrap();
    (st, "ambi_session=sid".into())
}

/// Create a server through the dashboard and return its join code.
async fn join_code(st: &AppState, cookie: &str, name: &str) -> String {
    let req = Request::post("/servers")
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("_csrf=tok&name={name}")))
        .unwrap();
    let r = router(st.clone()).oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = r.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&html);
    let start = html.find(agents::JOIN_PREFIX).unwrap();
    html[start..].split(['\n', '<']).next().unwrap().to_string()
}

fn temp_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("ambi-agent-{}", random_token(8)))
}

#[tokio::test]
async fn join_heartbeat_renew_and_revoke() {
    let (st, cookie) = setup().await;
    let code = join_code(&st, &cookie, "edge-1").await;
    let dir = temp_dir();
    agent_client::join(&code, &dir).await.unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("identity.pem"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
    }
    // The code is spent.
    let again = temp_dir();
    let e = agent_client::join(&code, &again).await.unwrap_err();
    assert!(e.contains("401"), "{e}");

    agent_client::heartbeat(&dir).await.unwrap();
    let s = st.db.list_remote_servers().await.unwrap().remove(0);
    assert!(s.last_seen_at.is_some());
    assert!(s.info.unwrap().contains(ambideploy_core::VERSION));

    // Renewal: the new certificate works and retires the old one.
    let old = std::fs::read(dir.join("identity.pem")).unwrap();
    agent_client::renew(&dir).await.unwrap();
    agent_client::heartbeat(&dir).await.unwrap();
    let stale = temp_dir();
    std::fs::create_dir_all(&stale).unwrap();
    for f in ["ca.crt", "server.url"] {
        std::fs::copy(dir.join(f), stale.join(f)).unwrap();
    }
    std::fs::write(stale.join("identity.pem"), old).unwrap();
    let e = agent_client::heartbeat(&stale).await.unwrap_err();
    assert!(e.contains("401"), "{e}");

    // Removing the server revokes the certificate.
    let root = st.db.list_remote_servers().await.unwrap().remove(0);
    assert!(st.db.delete_remote_server(&root.id).await.unwrap());
    let e = agent_client::heartbeat(&dir).await.unwrap_err();
    assert!(e.contains("401"), "{e}");
    for d in [dir, again, stale] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn certificates_from_another_authority_are_refused() {
    let (st, cookie) = setup().await;
    let dir = temp_dir();
    agent_client::join(&join_code(&st, &cookie, "edge-1").await, &dir)
        .await
        .unwrap();

    // A self-made identity does not pass the TLS handshake.
    let other = ambideploy_security::pki::generate_ca().unwrap();
    let (key, csr) = ambideploy_security::pki::agent_request().unwrap();
    let forged = ambideploy_security::pki::sign_agent(&other.key_pem, &csr, "x").unwrap();
    std::fs::write(dir.join("identity.pem"), format!("{key}{forged}")).unwrap();
    let e = agent_client::heartbeat(&dir).await.unwrap_err();
    assert!(!e.contains("200"), "{e}");
    assert!(
        st.db.list_remote_servers().await.unwrap()[0]
            .last_seen_at
            .is_none()
    );

    // And an agent does not talk to a server its CA did not sign.
    std::fs::write(dir.join("ca.crt"), &other.cert_pem).unwrap();
    let e = agent_client::heartbeat(&dir).await.unwrap_err();
    assert!(e.to_lowercase().contains("certificate"), "{e}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Deploy an image application to an agent whose "worker" is a stand-in, so
/// the whole path (queue, mTLS, allow list, health probe) runs without Docker.
#[tokio::test]
async fn deploy_through_an_agent() {
    use axum::extract::State;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    let (st, cookie) = setup().await;
    let dir = temp_dir();
    agent_client::join(&join_code(&st, &cookie, "edge-1").await, &dir)
        .await
        .unwrap();
    let server = st.db.list_remote_servers().await.unwrap().remove(0).id;

    // The application's "container" is a local listener.
    let app_port = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(
            async move { axum::serve(l, Router::new().route("/", get(|| async {}))).await },
        );
        port
    };
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let worker = Router::new()
        .route("/v1/system", get(|| async {
            Json(json!({"docker_version": "t", "api_version": "t", "os": "linux", "arch": "t",
                        "containers_running": 0, "managed_containers": 0}))
        }))
        .route("/v1/images/pull", post(|| async {
            Json(json!({"image_id": "sha256:abc", "repo_digest": null, "log": []}))
        }))
        .route("/v1/containers", post(move |State(seen): State<Arc<Mutex<Vec<String>>>>, Json(r): Json<Value>| async move {
            seen.lock().unwrap().push(format!("run {}", r["env"][0][1].as_str().unwrap()));
            Json(json!({"container_id": "c1", "container_name": "ambi-web",
                        "upstream_host": "127.0.0.1", "upstream_port": app_port}))
        }).get(|| async { Json(json!([])) }))
        .route("/v1/containers/{id}", get(|| async {
            Json(json!({"id": "c1", "name": "ambi-web", "image": "i", "state": "running", "running": true,
                        "exit_code": null, "health": null, "app_id": null, "deployment_id": null, "created": null}))
        }).delete(|| async { axum::http::StatusCode::NO_CONTENT }))
        .with_state(seen.clone());
    let executor = ambideploy_api::agent_exec::Executor::new(worker, "t".into());
    tokio::spawn({
        let dir = dir.clone();
        async move { agent_client::run(&dir, Some(executor)).await }
    });

    let project = st.db.create_project("p", "").await.unwrap();
    let u = root(&st).await;
    let input = serde_json::from_value(json!({
        "project_id": project.id, "server_id": server, "name": "web",
        "image": "nginx:1", "internal_port": 80
    }))
    .unwrap();
    // Wait until the agent has asked for work once.
    for _ in 0..100 {
        let probe = st
            .agents
            .call(
                &server,
                "GET",
                "/v1/system",
                None,
                std::time::Duration::from_secs(5),
            )
            .await;
        if probe.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    // The agent refuses what a deployment does not need.
    let refused = st
        .agents
        .call(
            &server,
            "POST",
            "/v1/builds",
            None,
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(refused.status, 403);

    let app = ambideploy_api::service::create_app(&st, &u, input)
        .await
        .unwrap();
    ambideploy_api::service::set_env(
        &st,
        &u,
        &app.id,
        serde_json::from_value(json!({"key": "A", "value": "hello"})).unwrap(),
    )
    .await
    .unwrap();
    let (http, relay) = start_remote_proxy(dir.clone()).await;
    let domain = |d: &str| serde_json::from_value(json!({"domain": d})).unwrap();
    ambideploy_api::service::add_domain(&st, &u, &app.id, domain("web.example.com"))
        .await
        .unwrap();
    // One hostname cannot be split between servers.
    let local = st
        .db
        .create_application(&ambideploy_database::repo::NewApplication::image(
            &project.id,
            "here",
            "nginx:1",
            80,
        ))
        .await
        .unwrap();
    let mut split: serde_json::Value = json!({"domain": "web.example.com"});
    split["path_prefix"] = json!("/api");
    let split = serde_json::from_value(split).unwrap();
    assert!(
        ambideploy_api::service::add_domain(&st, &u, &local.id, split)
            .await
            .is_err()
    );
    ambideploy_api::service::add_domain(&st, &u, &local.id, domain("here.example.com"))
        .await
        .unwrap();

    tokio::spawn(ambideploy_api::engine::run(st.clone()));
    let d = ambideploy_api::service::enqueue_for_app(&st, &app, "manual", None, None, None)
        .await
        .unwrap();
    let mut status = String::new();
    for _ in 0..200 {
        status = st.db.get_deployment(&d.id).await.unwrap().unwrap().status;
        if ["SUCCESS", "FAILED"].contains(&status.as_str()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(status, "SUCCESS");
    assert_eq!(*seen.lock().unwrap(), ["run hello"]);
    let log = st.db.deployment_logs_after(&d.id, 0, 200).await.unwrap();
    assert!(
        log.iter()
            .any(|l| l.line.contains("proxy switched to the new containers")),
        "{log:?}"
    );

    // The server's proxy serves its own application and nothing else.
    assert_eq!(status_of(http, "web.example.com").await, 200);
    assert_eq!(status_of(http, "here.example.com").await, 404);
    let local_routes = st.db.desired_routes(None).await.unwrap();
    assert!(local_routes.iter().all(|r| r.domain != "web.example.com"));

    // It receives only the certificates its own domains need.
    for name in ["web.example.com", "here.example.com"] {
        let c = ambideploy_security::pki::self_signed(vec![name.into()]).unwrap();
        let input = ambideploy_api::tls::UploadInput {
            certificate_pem: c.cert_pem,
            private_key_pem: c.key_pem,
        };
        ambideploy_api::tls::upload(&st, &u, input).await.unwrap();
    }
    let tls = ambideploy_api::edge::poll_tls(&st, &server, 0, std::time::Duration::ZERO)
        .await
        .unwrap()
        .unwrap();
    let names: Vec<_> = tls.certificates.iter().flat_map(|c| &c.names).collect();
    assert_eq!(names, ["web.example.com"]);
    relay.abort();

    // A server with applications cannot be removed.
    assert!(agents::delete(&st, &u, &server).await.is_err());
    ambideploy_api::service::delete_app(&st, &u, &app.id)
        .await
        .unwrap();
    agents::delete(&st, &u, &server).await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// The relay and a real Pingora proxy, as `agent run` and `agent proxy` do.
async fn start_remote_proxy(agent_dir: std::path::PathBuf) -> (u16, tokio::task::JoinHandle<()>) {
    use ambideploy_api::agent_proxy::{SOCKET, TOKEN};
    // Short, so that the socket path fits.
    let dir = std::env::temp_dir().join(format!("ap-{}", random_token(6)));
    let relay = tokio::spawn({
        let dir = dir.clone();
        async move {
            let _ = ambideploy_api::agent_proxy::serve(agent_dir, dir).await;
        }
    });
    for _ in 0..100 {
        if dir.join(SOCKET).exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let free = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let (http, https) = (free(), free());
    let state = ambideploy_proxy::ProxyState::new(ambideploy_core::config::ProxyConfig {
        http_listen: format!("127.0.0.1:{http}").parse().unwrap(),
        https_listen: format!("127.0.0.1:{https}").parse().unwrap(),
        threads: 1,
        connection_rate: None,
        ..Default::default()
    });
    let sync = ambideploy_proxy::sync::SyncConfig {
        socket: dir.join(SOCKET),
        token: std::fs::read_to_string(dir.join(TOKEN)).unwrap(),
        cache_file: dir.join("routes.json"),
        tls_cache_file: dir.join("tls.json"),
    };
    let proxy = ambideploy_proxy::build_server(state, Some(sync), None);
    std::thread::spawn(move || proxy.run_forever());
    (http, relay)
}

/// The proxy's status for `host`, waiting for it to listen and sync.
async fn status_of(port: u16, host: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for _ in 0..100 {
        if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            let req = format!("GET / HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n");
            let mut out = Vec::new();
            if s.write_all(req.as_bytes()).await.is_ok() {
                let _ = s.read_to_end(&mut out).await;
            }
            let code = String::from_utf8_lossy(&out)
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse().ok());
            match code {
                Some(503) | None => {}
                Some(c) => return c,
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    0
}

async fn root(st: &AppState) -> ambideploy_api::auth::AuthUser {
    let user = st.db.list_users().await.unwrap().remove(0);
    ambideploy_api::auth::AuthUser {
        user,
        csrf: String::new(),
        via_token: false,
        token_hash: None,
        session_hash: None,
        ip: None,
        projects: Default::default(),
    }
}
