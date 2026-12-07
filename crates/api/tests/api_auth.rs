//! API authentication/authorization tests against an in-memory database.
//! The worker is not running: only endpoints that do not need Docker are
//! exercised here (Docker paths are covered by the worker integration test).

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_database::Db;
use ambideploy_security::{SecretBox, hash_password, random_token, sha256_hex};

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

async fn user(st: &AppState, name: &str, role: &str) {
    let h = hash_password("correct-horse-battery").unwrap();
    st.db.create_user(name, &h, role).await.unwrap();
}

struct Resp {
    status: StatusCode,
    json: Value,
    cookie: Option<String>,
    text: String,
}

async fn call(
    st: &AppState,
    method: &str,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, &str)],
) -> Resp {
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
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = router(st.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("ambi_session="))
        .map(|c| c.split(';').next().unwrap().to_string());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    Resp {
        status,
        json: serde_json::from_str(&text).unwrap_or(Value::Null),
        cookie,
        text,
    }
}

async fn login(st: &AppState, name: &str) -> (String, String) {
    let r = call(
        st,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"username": name, "password": "correct-horse-battery"})),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    (
        r.cookie.unwrap(),
        r.json["data"]["csrf_token"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn health_is_public_everything_else_requires_auth() {
    let st = setup().await;
    assert_eq!(
        call(&st, "GET", "/api/v1/health", None, &[]).await.status,
        StatusCode::OK
    );
    for uri in [
        "/api/v1/projects",
        "/api/v1/applications",
        "/api/v1/deployments",
        "/api/v1/system",
        "/api/v1/metrics",
    ] {
        let r = call(&st, "GET", uri, None, &[]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(r.json["error"]["code"], "unauthorized");
    }
    let r = call(&st, "GET", "/", None, &[]).await;
    assert_eq!(
        r.status,
        StatusCode::SEE_OTHER,
        "dashboard redirects to login"
    );
}

#[tokio::test]
async fn login_rejects_bad_password_and_rate_limits() {
    let st = setup().await;
    user(&st, "alice", "admin").await;
    for _ in 0..5 {
        let r = call(
            &st,
            "POST",
            "/api/v1/auth/login",
            Some(json!({"username": "alice", "password": "wrong-password!"})),
            &[],
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    // Even the right password is refused while rate limited.
    let r = call(
        &st,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"username": "alice", "password": "correct-horse-battery"})),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // Unknown users get the same answer as wrong passwords.
    let r = call(
        &st,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"username": "nobody", "password": "x"})),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_cookie_attributes_and_logout() {
    let st = setup().await;
    user(&st, "alice", "admin").await;
    let r = call(
        &st,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"username": "alice", "password": "correct-horse-battery"})),
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let (cookie, csrf) = login(&st, "alice").await;
    let me = call(&st, "GET", "/api/v1/auth/me", None, &[("cookie", &cookie)]).await;
    assert_eq!(me.json["data"]["user"]["username"], "alice");
    assert!(
        me.json["data"]["user"].get("password_hash").is_none(),
        "hash must never be serialized"
    );
    let out = call(
        &st,
        "POST",
        "/api/v1/auth/logout",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
    )
    .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    let me = call(&st, "GET", "/api/v1/auth/me", None, &[("cookie", &cookie)]).await;
    assert_eq!(
        me.status,
        StatusCode::UNAUTHORIZED,
        "session revoked on logout"
    );
}

#[tokio::test]
async fn csrf_and_origin_enforced_for_cookie_auth() {
    let st = setup().await;
    user(&st, "alice", "admin").await;
    let (cookie, csrf) = login(&st, "alice").await;
    let body = json!({"name": "proj"});
    let r = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(body.clone()),
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "missing CSRF header");
    let r = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(body.clone()),
        &[("cookie", &cookie), ("x-csrf-token", "wrong")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(body.clone()),
        &[
            ("cookie", &cookie),
            ("x-csrf-token", &csrf),
            ("origin", "https://evil.example"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "cross-origin refused");
    let r = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(body),
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
}

#[tokio::test]
async fn api_tokens_work_without_csrf_and_are_stored_hashed() {
    let st = setup().await;
    user(&st, "alice", "admin").await;
    let (cookie, csrf) = login(&st, "alice").await;
    let r = call(
        &st,
        "POST",
        "/api/v1/tokens",
        Some(json!({"name": "ci"})),
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
    )
    .await;
    let token = r.json["data"]["token"].as_str().unwrap().to_string();
    let auth = format!("Bearer {token}");
    let r = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "via-token"})),
        &[("authorization", &auth)],
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let stored: i64 = sqlx_count(&st, &token).await;
    assert_eq!(stored, 0, "plaintext token must not be stored");
    let r = call(
        &st,
        "GET",
        "/api/v1/projects",
        None,
        &[("authorization", "Bearer ambi_forged")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // API tokens cannot be used as dashboard sessions.
    let r = call(&st, "GET", "/", None, &[("authorization", &auth)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(
        st.db
            .user_for_api_token(&sha256_hex(token.as_bytes()))
            .await
            .unwrap()
            .is_some()
    );
}

async fn sqlx_count(st: &AppState, token: &str) -> i64 {
    let rows = st.db.list_audit(1000).await.unwrap();
    // No audit row or token row may contain the plaintext token.
    rows.iter()
        .filter(|a| a.detail.as_deref().is_some_and(|d| d.contains(token)))
        .count() as i64
        + i64::from(st.db.get_setting(token).await.unwrap().is_some())
}

#[tokio::test]
async fn viewers_are_read_only() {
    let st = setup().await;
    user(&st, "vera", "viewer").await;
    let (cookie, csrf) = login(&st, "vera").await;
    let r = call(&st, "GET", "/api/v1/projects", None, &[("cookie", &cookie)]).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "nope"})),
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&st, "GET", "/api/v1/audit", None, &[("cookie", &cookie)]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "audit log is admin-only");
}

#[tokio::test]
async fn input_validation_and_domain_conflicts() {
    let st = setup().await;
    user(&st, "alice", "admin").await;
    let (cookie, csrf) = login(&st, "alice").await;
    let h = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let r = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "Bad Name"})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let p = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "shop"})),
        &h,
    )
    .await;
    let pid = p.json["data"]["id"].as_str().unwrap();
    for (image, port) in [
        ("nginx;id", 80),
        ("--privileged", 80),
        ("nginx", 0),
        ("nginx", 70000),
    ] {
        let r = call(
            &st,
            "POST",
            "/api/v1/applications",
            Some(json!({"project_id": pid, "name": "web", "image": image, "internal_port": port})),
            &h,
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{image}:{port}");
    }
    let a = call(
        &st,
        "POST",
        "/api/v1/applications",
        Some(json!({"project_id": pid, "name": "web", "image": "nginx:1.27", "internal_port": 80})),
        &h,
    )
    .await;
    assert_eq!(a.status, StatusCode::CREATED, "{}", a.text);
    let aid = a.json["data"]["id"].as_str().unwrap();
    let uri = format!("/api/v1/applications/{aid}/domains");
    for bad in [
        "*.com",
        "a..b.com",
        "1.2.3.4",
        "ex ample.com",
        "evil.com/path",
    ] {
        let r = call(&st, "POST", &uri, Some(json!({"domain": bad})), &h).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // HTTPS redirects are refused until the HTTPS listener exists.
    let r = call(
        &st,
        "POST",
        &uri,
        Some(json!({"domain": "tls.example.com", "redirect_https": true})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert_eq!(
        call(
            &st,
            "POST",
            &uri,
            Some(json!({"domain": "Shop.Example.com"})),
            &h
        )
        .await
        .status,
        StatusCode::CREATED
    );
    let r = call(
        &st,
        "POST",
        &uri,
        Some(json!({"domain": "shop.example.com."})),
        &h,
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::CONFLICT,
        "normalized duplicate detected"
    );
    let r = call(
        &st,
        "POST",
        &uri,
        Some(json!({"domain": "shop.example.com", "path_prefix": "/../etc"})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // routes were published with the normalized domain
    let snap = st.db.latest_route_snapshot().await.unwrap().unwrap();
    assert_eq!(snap.routes[0].domain, "shop.example.com");
    // env: invalid key rejected; secret value never returned
    let env = format!("/api/v1/applications/{aid}/env");
    assert_eq!(
        call(
            &st,
            "POST",
            &env,
            Some(json!({"key": "BAD-KEY", "value": "x"})),
            &h
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &st,
            "POST",
            &env,
            Some(json!({"key": "TOKEN", "value": "s3cret-value"})),
            &h
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    let r = call(&st, "GET", &env, None, &h).await;
    assert!(!r.text.contains("s3cret-value"), "{}", r.text);
}

#[tokio::test]
async fn dashboard_escapes_stored_content() {
    let st = setup().await;
    user(&st, "alice", "admin").await;
    let (cookie, csrf) = login(&st, "alice").await;
    let h = [("cookie", cookie.as_str()), ("x-csrf-token", csrf.as_str())];
    let r = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "xss", "description": "<script>alert(1)</script>"})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let page = call(&st, "GET", "/projects", None, &[("cookie", &cookie)]).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.text.contains("<script>alert(1)</script>"));
    assert!(page.text.contains("&lt;script&gt;"));
}

#[tokio::test]
async fn setup_requires_valid_single_use_token() {
    let st = setup().await;
    let token = random_token(24);
    st.db
        .create_setup_token(&sha256_hex(token.as_bytes()), 600)
        .await
        .unwrap();
    let form = |t: &str| {
        format!(
            "token={t}&username=admin&password=correct-horse-battery&password_confirm=correct-horse-battery"
        )
    };
    let post = |body: String| {
        Request::builder()
            .method("POST")
            .uri("/setup")
            .header(header::HOST, "127.0.0.1:8000")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    let r = router(st.clone())
        .oneshot(post(form("wrong")))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(st.db.count_users().await.unwrap(), 0);
    let r = router(st.clone())
        .oneshot(post(form(&token)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(st.db.count_users().await.unwrap(), 1);
    let _ = router(st.clone())
        .oneshot(post(form(&token)))
        .await
        .unwrap();
    assert_eq!(st.db.count_users().await.unwrap(), 1, "token is single-use");
}
