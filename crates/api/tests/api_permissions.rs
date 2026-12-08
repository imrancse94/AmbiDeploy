//! Project-level permissions: what a member can and cannot reach.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_database::Db;
use ambideploy_database::backups::NewDatabase;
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

/// An application with a domain in a new project; returns their ids.
async fn project_with_app(st: &AppState, root: &Session, name: &str) -> (String, String, String) {
    let (s, v) = call(
        st,
        root,
        "POST",
        "/api/v1/projects",
        json!({ "name": name }),
    )
    .await;
    assert!(s.is_success(), "{s} {v}");
    let project = v["data"]["id"].as_str().unwrap().to_string();
    let body = json!({ "project_id": project, "name": format!("{name}-app"),
        "source_type": "image", "image": "nginx:1.27", "internal_port": 80 });
    let (s, v) = call(st, root, "POST", "/api/v1/applications", body).await;
    assert!(s.is_success(), "{s} {v}");
    let app = v["data"]["id"].as_str().unwrap().to_string();
    let body = json!({ "domain": format!("{name}.example.com") });
    let uri = format!("/api/v1/applications/{app}/domains");
    let (s, v) = call(st, root, "POST", &uri, body).await;
    assert!(s.is_success(), "{s} {v}");
    let domain = v["data"]["id"].as_str().unwrap().to_string();
    (project, app, domain)
}

async fn page(st: &AppState, s: &Session, uri: &str) -> (StatusCode, String) {
    let req = Request::get(uri)
        .header(header::COOKIE, &s.cookie)
        .body(Body::empty())
        .unwrap();
    let resp = router(st.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

#[tokio::test]
async fn members_reach_only_their_projects() {
    let st = setup().await;
    let root = login(&st, "root", PASSWORD).await.unwrap();
    let (mine, my_app, _) = project_with_app(&st, &root, "mine").await;
    let (theirs, their_app, their_domain) = project_with_app(&st, &root, "theirs").await;
    let dep = st
        .db
        .enqueue_deployment(&their_app, "nginx:1.27", "manual", None, None)
        .await
        .unwrap()
        .id;
    let database = st
        .db
        .insert_database(&NewDatabase {
            id: "their-db".into(),
            project_id: theirs.clone(),
            name: "theirs-db".into(),
            engine: "postgres".into(),
            version: "17".into(),
            db_name: "app".into(),
            username: "app".into(),
            password_enc: "x".into(),
            root_password_enc: "x".into(),
            public_port: None,
            cpu_limit_millis: None,
            memory_limit_mb: None,
        })
        .await
        .unwrap()
        .id;
    let backup = st
        .db
        .insert_backup(
            "database",
            Some(&database),
            "theirs-db",
            None,
            "manual",
            None,
            None,
        )
        .await
        .unwrap()
        .id;
    let h = hash_password(PASSWORD).unwrap();
    let dev_id = st.db.create_user("dev", &h, "developer").await.unwrap().id;
    let viewer_id = st.db.create_user("view", &h, "viewer").await.unwrap().id;
    for id in [&dev_id, &viewer_id] {
        let uri = format!("/api/v1/projects/{mine}/members");
        let body = json!({ "user_id": id, "role": "developer" });
        let (s, _) = call(&st, &root, "POST", &uri, body).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let dev = login(&st, "dev", PASSWORD).await.unwrap();

    // Everything in the other project is "not found".
    let a = format!("/api/v1/applications/{their_app}");
    let d = format!("/api/v1/deployments/{dep}");
    let dom = format!("/api/v1/domains/{their_domain}");
    let none = json!(null);
    for (method, uri, body) in [
        ("GET", a.clone(), none.clone()),
        ("DELETE", a.clone(), none.clone()),
        ("GET", format!("{a}/env"), none.clone()),
        (
            "POST",
            format!("{a}/env"),
            json!({ "key": "K", "value": "v" }),
        ),
        ("GET", format!("{a}/domains"), none.clone()),
        (
            "POST",
            format!("{a}/domains"),
            json!({ "domain": "new.example.com" }),
        ),
        ("GET", format!("{a}/volumes"), none.clone()),
        ("DELETE", format!("{a}/volumes/data"), none.clone()),
        ("GET", format!("{a}/webhook"), none.clone()),
        ("POST", format!("{a}/deploy"), none.clone()),
        ("GET", d.clone(), none.clone()),
        ("GET", format!("{d}/logs"), none.clone()),
        ("POST", format!("{d}/cancel"), none.clone()),
        ("POST", format!("{d}/rollback"), none.clone()),
        ("PATCH", dom.clone(), json!({ "maintenance": true })),
        ("DELETE", dom.clone(), none.clone()),
        (
            "GET",
            format!("/api/v1/deployments?app_id={their_app}"),
            none.clone(),
        ),
        ("GET", format!("/api/v1/databases/{database}"), none.clone()),
        (
            "POST",
            format!("/api/v1/databases/{database}/actions/stop"),
            none.clone(),
        ),
        (
            "GET",
            format!("/api/v1/databases/{database}/backups"),
            none.clone(),
        ),
        (
            "POST",
            format!("/api/v1/databases/{database}/backups"),
            none.clone(),
        ),
        ("GET", format!("/api/v1/backups/{backup}"), none.clone()),
        (
            "POST",
            format!("/api/v1/backups/{backup}/verify"),
            none.clone(),
        ),
    ] {
        let (s, v) = call(&st, &dev, method, &uri, body).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method} {uri} {v}");
    }

    // Lists contain only the member's project.
    for uri in [
        "/api/v1/projects",
        "/api/v1/applications",
        "/api/v1/domains",
        "/api/v1/deployments",
        "/api/v1/databases",
        "/api/v1/backups",
    ] {
        let (s, v) = call(&st, &dev, "GET", uri, none.clone()).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        let text = v.to_string();
        for secret in [&theirs, &their_app, &their_domain, &dep, &database, &backup] {
            assert!(!text.contains(secret.as_str()), "{uri} leaks {secret}");
        }
    }
    // Server-wide views are for administrators.
    for uri in [
        "/api/v1/certificates",
        "/api/v1/certificates/status",
        "/api/v1/proxy/routes",
        "/api/v1/proxy/status",
        "/api/v1/registries",
        "/api/v1/git-credentials",
        "/api/v1/backups/destinations",
        "/api/v1/backups/settings",
        "/api/v1/audit",
        "/proxy",
        "/certificates",
        "/registries",
        "/audit",
        "/users",
    ] {
        let (s, _) = page(&st, &dev, uri).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{uri}");
    }
    let (s, _) = call(
        &st,
        &dev,
        "POST",
        "/api/v1/projects",
        json!({ "name": "x1" }),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Dashboard pages.
    for uri in [
        "/",
        "/projects",
        "/apps",
        "/deployments",
        "/domains",
        "/databases",
        "/backups",
    ] {
        let (s, html) = page(&st, &dev, uri).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert!(!html.contains("theirs"), "{uri} leaks the other project");
    }
    for uri in [
        format!("/apps/{their_app}"),
        format!("/deployments/{dep}"),
        format!("/domains/{their_domain}"),
    ] {
        let (s, _) = page(&st, &dev, &uri).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}");
    }

    // The member can work in their own project...
    let uri = format!("/api/v1/applications/{my_app}/env");
    let (s, _) = call(&st, &dev, "POST", &uri, json!({ "key": "K", "value": "v" })).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // ...but cannot divert the other project's traffic.
    let uri = format!("/api/v1/applications/{my_app}/domains");
    let (s, _) = call(
        &st,
        &dev,
        "POST",
        &uri,
        json!({ "domain": "theirs.example.com", "path_prefix": "/login" }),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(
        &st,
        &dev,
        "POST",
        &uri,
        json!({ "domain": "*.example.com" }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // A viewer account stays read-only even as a project developer.
    let viewer = login(&st, "view", PASSWORD).await.unwrap();
    let a = format!("/api/v1/applications/{my_app}");
    assert_eq!(
        call(&st, &viewer, "GET", &a, none.clone()).await.0,
        StatusCode::OK
    );
    let (s, _) = call(&st, &viewer, "POST", &format!("{a}/deploy"), none.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Removing the membership takes access away at once.
    let uri = format!("/api/v1/projects/{mine}/members/{dev_id}");
    assert_eq!(
        call(&st, &root, "DELETE", &uri, none.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&st, &dev, "GET", &a, none).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn members_cannot_retarget_shared_credentials() {
    let st = setup().await;
    let root = login(&st, "root", PASSWORD).await.unwrap();
    let (project, _, _) = project_with_app(&st, &root, "mine").await;
    let (s, v) = call(
        &st,
        &root,
        "POST",
        "/api/v1/registries",
        json!({ "name": "r", "server": "ghcr.io", "username": "u", "password": "p" }),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let registry = v["data"]["id"].as_str().unwrap().to_string();
    let body = |image: &str| {
        json!({ "project_id": project, "name": "private",
        "source_type": "image", "image": image, "internal_port": 80, "registry_id": registry })
    };
    let (s, v) = call(
        &st,
        &root,
        "POST",
        "/api/v1/applications",
        body("ghcr.io/o/app:1"),
    )
    .await;
    assert!(s.is_success(), "{v}");
    let app = format!("/api/v1/applications/{}", v["data"]["id"].as_str().unwrap());

    let h = hash_password(PASSWORD).unwrap();
    let dev_id = st.db.create_user("dev", &h, "developer").await.unwrap().id;
    st.db
        .set_project_member(&project, &dev_id, "developer")
        .await
        .unwrap();
    let dev = login(&st, "dev", PASSWORD).await.unwrap();
    let (s, v) = call(&st, &dev, "PUT", &app, body("ghcr.io/o/app:2")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&st, &dev, "PUT", &app, body("evil.example.com/o/app:2")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut new = body("ghcr.io/o/app:1");
    new["name"] = "second".into();
    let (s, _) = call(&st, &dev, "POST", "/api/v1/applications", new).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}
