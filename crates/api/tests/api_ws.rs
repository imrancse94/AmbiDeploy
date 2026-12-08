//! WebSocket streams against a real listening server.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error, Message};

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_core::model::DeploymentStatus;
use ambideploy_database::Db;
use ambideploy_database::repo::NewApplication;
use ambideploy_security::{SecretBox, random_token, sha256_hex};

async fn serve() -> (AppState, SocketAddr) {
    let db = Db::open_in_memory().await.unwrap();
    let mut config = Config::default();
    config.worker.socket = std::env::temp_dir().join("ambi-nonexistent-worker.sock");
    config.proxy.admin_socket = std::env::temp_dir().join("ambi-nonexistent-proxy.sock");
    let st = make_state(
        db,
        CoreOptions {
            config,
            worker_token: random_token(32),
            proxy_token: random_token(32),
            secret_box: SecretBox::from_key(&SecretBox::generate_key()).unwrap(),
        },
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(st.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (st, addr)
}

/// A user with an API token: `(user id, token)`.
async fn user(st: &AppState, name: &str, role: &str) -> (String, String) {
    let id = st.db.create_user(name, "x", role).await.unwrap().id;
    let token = random_token(32);
    st.db
        .create_api_token(&id, "t", &sha256_hex(token.as_bytes()), None)
        .await
        .unwrap();
    (id, token)
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(
    addr: SocketAddr,
    path: &str,
    token: Option<&str>,
    origin: Option<&str>,
) -> Result<Socket, u16> {
    let mut req = format!("ws://{addr}{path}").into_client_request().unwrap();
    if let Some(t) = token {
        req.headers_mut()
            .insert("authorization", format!("Bearer {t}").parse().unwrap());
    }
    if let Some(o) = origin {
        req.headers_mut().insert("origin", o.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((s, _)) => Ok(s),
        Err(Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("{e}"),
    }
}

/// The next JSON message, or the close code.
async fn next(s: &mut Socket) -> Result<Value, u16> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(15), s.next())
            .await
            .expect("stream stalled");
        match msg {
            Some(Ok(Message::Text(t))) => return Ok(serde_json::from_str(&t).unwrap()),
            Some(Ok(Message::Close(f))) => return Err(f.map(|f| f.code.into()).unwrap_or(1005)),
            Some(Ok(_)) => {}
            other => panic!("{other:?}"),
        }
    }
}

async fn deployment(st: &AppState) -> (String, String) {
    let project = st.db.create_project("p", "").await.unwrap().id;
    let app = st
        .db
        .create_application(&NewApplication::image(&project, "web", "nginx:1.27", 80))
        .await
        .unwrap();
    let d = st
        .db
        .enqueue_deployment(&app.id, "nginx:1.27", "manual", None, None)
        .await
        .unwrap();
    (project, d.id)
}

#[tokio::test]
async fn deployment_stream_follows_to_the_end() {
    let (st, addr) = serve().await;
    let (_, admin) = user(&st, "root", "owner").await;
    let (dev_id, dev) = user(&st, "dev", "developer").await;
    let (project, id) = deployment(&st).await;
    let path = format!("/api/v1/ws/deployments/{id}");

    assert_eq!(connect(addr, &path, None, None).await.err(), Some(401));
    assert_eq!(
        connect(addr, &path, Some(&dev), None).await.err(),
        Some(404)
    );
    let evil = Some("https://evil.example.com");
    assert_eq!(
        connect(addr, &path, Some(&admin), evil).await.err(),
        Some(403)
    );

    st.db.append_deployment_log(&id, "first").await.unwrap();
    let mut s = connect(addr, &path, Some(&admin), None).await.unwrap();
    assert_eq!(next(&mut s).await.unwrap()["line"], "first");
    assert_eq!(next(&mut s).await.unwrap()["status"], "QUEUED");
    st.db.append_deployment_log(&id, "second").await.unwrap();
    st.db
        .transition_deployment(&id, DeploymentStatus::Cancelled, Some("stopped"))
        .await
        .unwrap();
    assert_eq!(next(&mut s).await.unwrap()["line"], "second");
    assert_eq!(next(&mut s).await.unwrap()["status"], "CANCELLED");
    assert_eq!(next(&mut s).await, Err(1000));

    // Removing a member ends their open stream.
    let d = st.db.get_deployment(&id).await.unwrap().unwrap();
    let open = st
        .db
        .enqueue_deployment(&d.app_id, "nginx:1.27", "manual", None, None)
        .await
        .unwrap()
        .id;
    st.db
        .set_project_member(&project, &dev_id, "viewer")
        .await
        .unwrap();
    let path = format!("/api/v1/ws/deployments/{open}");
    let mut s = connect(addr, &path, Some(&dev), None).await.unwrap();
    assert_eq!(next(&mut s).await.unwrap()["status"], json!("QUEUED"));
    st.db
        .remove_project_member(&project, &dev_id)
        .await
        .unwrap();
    assert_eq!(next(&mut s).await, Err(1008));
}

#[tokio::test]
async fn monitoring_stream_is_limited_per_user() {
    let (st, addr) = serve().await;
    let (_, viewer) = user(&st, "view", "viewer").await;
    let path = "/api/v1/ws/monitoring";
    let mut open = Vec::new();
    for _ in 0..8 {
        open.push(connect(addr, path, Some(&viewer), None).await.unwrap());
    }
    assert_eq!(
        connect(addr, path, Some(&viewer), None).await.err(),
        Some(429)
    );
    let v = next(&mut open[0]).await.unwrap();
    assert_eq!(v["type"], "system");
    assert!(v["memory_total"].as_u64().unwrap() > 0);
    assert!(v.get("proxy").is_none());
}
