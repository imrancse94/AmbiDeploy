//! Notification channels and delivery to a local receiver.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, notifications, router};
use ambideploy_core::config::Config;
use ambideploy_core::model::DeploymentStatus;
use ambideploy_database::Db;
use ambideploy_database::repo::NewApplication;
use ambideploy_security::{SecretBox, random_token, sha256_hex, verify_hmac_sha256};

type Received = Arc<Mutex<Vec<(HeaderMap, String)>>>;

/// A receiver that answers with `status` and records what it gets.
async fn receiver(status: StatusCode) -> (String, Received) {
    let got = Received::default();
    let log = got.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |h: HeaderMap, body: String| {
            let log = log.clone();
            async move {
                log.lock().unwrap().push((h, body));
                status
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, got)
}

async fn setup() -> AppState {
    let db = Db::open_in_memory().await.unwrap();
    let mut config = Config::default();
    config.worker.socket = std::env::temp_dir().join("ambi-nonexistent-worker.sock");
    config.proxy.admin_socket = std::env::temp_dir().join("ambi-nonexistent-proxy.sock");
    make_state(
        db,
        CoreOptions {
            config,
            worker_token: random_token(32),
            proxy_token: random_token(32),
            secret_box: SecretBox::from_key(&SecretBox::generate_key()).unwrap(),
        },
    )
    .await
    .unwrap()
}

async fn token(st: &AppState, name: &str, role: &str) -> String {
    let id = st.db.create_user(name, "x", role).await.unwrap().id;
    let t = random_token(32);
    st.db
        .create_api_token(&id, "t", &sha256_hex(t.as_bytes()), None)
        .await
        .unwrap();
    format!("Bearer {t}")
}

async fn call(
    st: &AppState,
    method: &str,
    uri: &str,
    auth: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let r = router(st.clone()).oneshot(req).await.unwrap();
    let s = r.status();
    let b = r.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn failed_deployment(st: &AppState, app: &str, error: &str) {
    let d = st
        .db
        .enqueue_deployment(app, "nginx:1.27", "manual", None, None)
        .await
        .unwrap()
        .id;
    st.db
        .transition_deployment(&d, DeploymentStatus::Failed, Some(error))
        .await
        .unwrap();
}

#[tokio::test]
async fn events_are_delivered_once_and_signed() {
    let st = setup().await;
    let admin = token(&st, "root", "owner").await;
    let dev = token(&st, "dev", "developer").await;
    let (url, got) = receiver(StatusCode::OK).await;
    let project = st.db.create_project("p", "").await.unwrap().id;
    let app = st
        .db
        .create_application(&NewApplication::image(&project, "web", "nginx:1.27", 80))
        .await
        .unwrap()
        .id;

    let body = json!({ "name": "hook", "kind": "webhook", "url": url,
        "secret": "s3cret", "events": ["deployment_failed"] });
    let (s, _) = call(&st, "POST", "/api/v1/notifications", &dev, body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    for bad in [
        "http://169.254.169.254/x",
        "ftp://a/b",
        "https://u:p@example.com/",
    ] {
        let mut b = body.clone();
        b["url"] = bad.into();
        let (s, _) = call(&st, "POST", "/api/v1/notifications", &admin, b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, v) = call(&st, "POST", "/api/v1/notifications", &admin, body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["data"]["id"].as_str().unwrap().to_string();
    let (_, v) = call(&st, "GET", "/api/v1/notifications", &admin, json!(null)).await;
    assert!(!v.to_string().contains("/hook") && !v.to_string().contains("s3cret"));

    failed_deployment(&st, &app, "pull https://bob:hunter2@reg.example.com failed").await;
    notifications::tick(&st).await.unwrap();
    notifications::tick(&st).await.unwrap();
    {
        let got = got.lock().unwrap();
        assert_eq!(got.len(), 1, "delivered exactly once");
        let (headers, text) = &got[0];
        let sig = headers["x-ambideploy-signature"].to_str().unwrap();
        assert!(verify_hmac_sha256(b"s3cret", text.as_bytes(), sig));
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["event"], "deployment_failed");
        assert!(v["message"].as_str().unwrap().contains("web"));
        assert!(!text.contains("hunter2"), "{text}");
    }

    let uri = format!("/api/v1/notifications/{id}/test");
    let (s, v) = call(&st, "POST", &uri, &admin, json!(null)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert_eq!(got.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn failures_are_recorded_and_retried_later() {
    let st = setup().await;
    let admin = token(&st, "root", "owner").await;
    let (url, got) = receiver(StatusCode::INTERNAL_SERVER_ERROR).await;
    let project = st.db.create_project("p", "").await.unwrap().id;
    let app = st
        .db
        .create_application(&NewApplication::image(&project, "web", "nginx:1.27", 80))
        .await
        .unwrap()
        .id;
    let body = json!({ "name": "chat", "kind": "slack", "url": url,
        "events": ["deployment_failed"] });
    let (s, _) = call(&st, "POST", "/api/v1/notifications", &admin, body).await;
    assert_eq!(s, StatusCode::CREATED);
    failed_deployment(&st, &app, "<!channel> boom").await;
    notifications::tick(&st).await.unwrap();
    notifications::tick(&st).await.unwrap();
    assert_eq!(got.lock().unwrap().len(), 1, "the retry waits");
    assert!(got.lock().unwrap()[0].1.contains("&lt;!channel&gt;"));
    let (_, v) = call(&st, "GET", "/api/v1/notifications", &admin, json!(null)).await;
    assert_eq!(v["data"][0]["last_error"], "the receiver answered HTTP 500");
}

#[tokio::test]
async fn dashboard_page_adds_and_lists_channels() {
    let st = setup().await;
    let id = st.db.create_user("root", "x", "owner").await.unwrap().id;
    st.db
        .create_session(&sha256_hex(b"sid"), &id, "tok", 600, None, None)
        .await
        .unwrap();
    let send = |req: axum::http::request::Builder, body: Body| {
        let st = st.clone();
        async move {
            let req = req.header(header::COOKIE, "ambi_session=sid");
            let r = router(st).oneshot(req.body(body).unwrap()).await.unwrap();
            let s = r.status();
            let b = r.into_body().collect().await.unwrap().to_bytes();
            (s, String::from_utf8_lossy(&b).to_string())
        }
    };
    let form = "_csrf=tok&name=ops&kind=telegram&telegram_token=1:abc&telegram_chat_id=42\
                &backup_failed=on&certificate_failed=on";
    let post = Request::post("/notifications")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    send(post, Body::from(form)).await;
    let (s, html) = send(Request::get("/notifications"), Body::empty()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("ops") && html.contains("backup_failed, certificate_failed"));
    assert!(!html.contains("1:abc"));
}
