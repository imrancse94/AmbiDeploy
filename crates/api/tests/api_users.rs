//! Account administration and password changes.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_database::Db;
use ambideploy_security::{SecretBox, hash_password, random_token};

const PASSWORD: &str = "correct-horse-battery";
const NEW_PASSWORD: &str = "another-long-password";

async fn setup() -> AppState {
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
    let h = hash_password(PASSWORD).unwrap();
    st.db.create_user("root", &h, "owner").await.unwrap();
    st
}

struct Session {
    cookie: String,
    csrf: String,
}

async fn send(st: &AppState, req: Request<Body>) -> (StatusCode, Value, Option<String>) {
    let resp = router(st.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|c| c.split(';').next().unwrap().to_string());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        cookie,
    )
}

async fn call(
    st: &AppState,
    s: &Session,
    method: &str,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8000")
        .header(header::COOKIE, &s.cookie)
        .header("x-csrf-token", &s.csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, v, _) = send(st, req).await;
    (status, v)
}

async fn login(st: &AppState, user: &str, password: &str) -> Option<Session> {
    let body = json!({ "username": user, "password": password });
    let req = Request::post("/api/v1/auth/login")
        .header(header::HOST, "127.0.0.1:8000")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, v, cookie) = send(st, req).await;
    (status == StatusCode::OK).then(|| Session {
        cookie: cookie.unwrap(),
        csrf: v["data"]["csrf_token"].as_str().unwrap().to_string(),
    })
}

async fn create(st: &AppState, s: &Session, name: &str, role: &str) -> (StatusCode, String) {
    let body = json!({ "username": name, "password": PASSWORD, "role": role });
    let (status, v) = call(st, s, "POST", "/api/v1/users", body).await;
    (status, v["data"]["id"].as_str().unwrap_or("").to_string())
}

#[tokio::test]
async fn who_can_manage_whom() {
    let st = setup().await;
    let root = login(&st, "root", PASSWORD).await.unwrap();
    let root_id = st
        .db
        .get_user_by_username("root")
        .await
        .unwrap()
        .unwrap()
        .id;
    let (status, admin_id) = create(&st, &root, "ada", "admin").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        create(&st, &root, "eve", "owner").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        create(&st, &root, "x", "viewer").await.0,
        StatusCode::BAD_REQUEST
    );

    let ada = login(&st, "ada", PASSWORD).await.unwrap();
    assert_eq!(
        create(&st, &ada, "bob", "admin").await.0,
        StatusCode::FORBIDDEN
    );
    let (status, dev_id) = create(&st, &ada, "dev", "developer").await;
    assert_eq!(status, StatusCode::OK);
    // Not the owner, not themselves.
    for id in [&root_id, &admin_id] {
        let uri = format!("/api/v1/users/{id}");
        let (status, _) = call(&st, &ada, "PATCH", &uri, json!({ "disabled": true })).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let uri = format!("/api/v1/users/{dev_id}");
    let (status, _) = call(&st, &ada, "PATCH", &uri, json!({ "role": "admin" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let dev = login(&st, "dev", PASSWORD).await.unwrap();
    let (status, _) = call(&st, &dev, "GET", "/api/v1/users", json!(null)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Disabling ends the session and blocks sign-in.
    let (status, _) = call(&st, &ada, "PATCH", &uri, json!({ "disabled": true })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&st, &dev, "GET", "/api/v1/auth/me", json!(null)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(login(&st, "dev", PASSWORD).await.is_none());

    let body = json!({ "disabled": false, "password": NEW_PASSWORD });
    let (status, _) = call(&st, &ada, "PATCH", &uri, body).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(login(&st, "dev", PASSWORD).await.is_none());
    assert!(login(&st, "dev", NEW_PASSWORD).await.is_some());
}

#[tokio::test]
async fn changing_ones_own_password() {
    let st = setup().await;
    let a = login(&st, "root", PASSWORD).await.unwrap();
    let b = login(&st, "root", PASSWORD).await.unwrap();
    let change = |current: &str| {
        Request::post("/account/password")
            .header(header::COOKIE, &a.cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "_csrf={}&current={current}&new={NEW_PASSWORD}",
                a.csrf
            )))
            .unwrap()
    };
    send(&st, change("wrong")).await;
    assert!(login(&st, "root", NEW_PASSWORD).await.is_none());
    send(&st, change(PASSWORD)).await;
    assert!(login(&st, "root", NEW_PASSWORD).await.is_some());
    let me = "/api/v1/auth/me";
    assert_eq!(
        call(&st, &a, "GET", me, json!(null)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&st, &b, "GET", me, json!(null)).await.0,
        StatusCode::UNAUTHORIZED
    );
}
