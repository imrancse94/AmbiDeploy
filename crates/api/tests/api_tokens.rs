//! API token creation, listing and revocation.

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
    for (name, role) in [("admin", "owner"), ("dev", "developer")] {
        st.db.create_user(name, &h, role).await.unwrap();
    }
    st
}

async fn call(
    st: &AppState,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value, Option<String>) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8000");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    };
    let resp = router(st.clone()).oneshot(req.unwrap()).await.unwrap();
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

/// Sign in and create a token; returns `(id, bearer header)`.
async fn token(st: &AppState, user: &str) -> (String, String) {
    let (_, login, cookie) = call(
        st,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({ "username": user, "password": PASSWORD })),
    )
    .await;
    let csrf = login["data"]["csrf_token"].as_str().unwrap().to_string();
    let (status, v, _) = call(
        st,
        "POST",
        "/api/v1/tokens",
        &[("cookie", &cookie.unwrap()), ("x-csrf-token", &csrf)],
        Some(json!({ "name": format!("{user}-cli") })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    (
        v["data"]["id"].as_str().unwrap().to_string(),
        format!("Bearer {}", v["data"]["token"].as_str().unwrap()),
    )
}

#[tokio::test]
async fn list_and_revoke() {
    let st = setup().await;
    let (admin_id, admin) = token(&st, "admin").await;
    let (dev_id, dev) = token(&st, "dev").await;
    let admin_auth = [("authorization", admin.as_str())];
    let dev_auth = [("authorization", dev.as_str())];

    // A token cannot create further tokens.
    let body = Some(json!({ "name": "sneaky" }));
    let (status, _, _) = call(&st, "POST", "/api/v1/tokens", &dev_auth, body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Own tokens only for a developer; everyone's for an administrator.
    let (_, v, _) = call(&st, "GET", "/api/v1/tokens", &dev_auth, None).await;
    assert_eq!(v["data"].as_array().unwrap().len(), 1);
    assert_eq!(v["data"][0]["id"], dev_id.as_str());
    assert!(!v.to_string().contains("token_hash"));
    let (_, v, _) = call(&st, "GET", "/api/v1/tokens", &admin_auth, None).await;
    assert_eq!(v["data"].as_array().unwrap().len(), 2);

    let uri = format!("/api/v1/tokens/{admin_id}");
    let (status, _, _) = call(&st, "DELETE", &uri, &dev_auth, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let uri = format!("/api/v1/tokens/{dev_id}");
    let (status, _, _) = call(&st, "DELETE", &uri, &admin_auth, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = call(&st, "GET", "/api/v1/auth/me", &dev_auth, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn account_page_lists_and_revokes() {
    let st = setup().await;
    let (id, bearer) = token(&st, "dev").await;
    let (_, login, cookie) = call(
        &st,
        "POST",
        "/api/v1/auth/login",
        &[],
        Some(json!({ "username": "dev", "password": PASSWORD })),
    )
    .await;
    let cookie = cookie.unwrap();
    let send = |req: Request<Body>| {
        let st = st.clone();
        async move { router(st).oneshot(req).await.unwrap() }
    };
    let page = send(
        Request::get("/account")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let html = page.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&html).contains("dev-cli"));

    let csrf = login["data"]["csrf_token"].as_str().unwrap();
    send(
        Request::post(format!("/account/tokens/{id}/revoke"))
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={csrf}")))
            .unwrap(),
    )
    .await;
    let auth = [("authorization", bearer.as_str())];
    let (status, _, _) = call(&st, "GET", "/api/v1/auth/me", &auth, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
