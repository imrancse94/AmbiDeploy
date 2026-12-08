//! Deployment sources, credentials, volumes and webhooks.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::Config;

use ambideploy_database::Db;
use ambideploy_security::{SecretBox, hash_password, random_token};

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

struct Resp {
    status: StatusCode,
    json: Value,
    text: String,
}

async fn call(
    st: &AppState,
    method: &str,
    uri: &str,
    body: Option<Value>,
    h: &[(&str, &str)],
) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8000");
    for (k, v) in h {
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
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    Resp {
        status,
        json: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

/// Create a user and return an API bearer header value.
async fn token_for(st: &AppState, name: &str, role: &str) -> String {
    let h = hash_password("correct-horse-battery").unwrap();
    st.db.create_user(name, &h, role).await.unwrap();
    let user = st.db.get_user_by_username(name).await.unwrap().unwrap();
    let raw = format!("ambi_{}", random_token(32));
    st.db
        .create_api_token(
            &user.id,
            "test",
            &ambideploy_security::sha256_hex(raw.as_bytes()),
            None,
        )
        .await
        .unwrap();
    format!("Bearer {raw}")
}

fn sign(secret: &str, body: &str) -> String {
    ambideploy_security::sign_hmac_sha256(secret.as_bytes(), body.as_bytes())
}

/// A project every existing developer and viewer is a member of.
async fn project(st: &AppState) -> String {
    let p = st.db.create_project("demo", "").await.unwrap().id;
    join(st, &p).await;
    p
}

/// Developers and viewers only reach projects they belong to.
async fn join(st: &AppState, project_id: &str) {
    for u in st.db.list_users().await.unwrap() {
        if matches!(u.role.as_str(), "developer" | "viewer") {
            st.db
                .set_project_member(project_id, &u.id, &u.role)
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn sources_are_validated() {
    let st = setup().await;
    let dev = token_for(&st, "dev", "developer").await;
    let a = [("authorization", dev.as_str())];
    let p = project(&st).await;
    let cases = [
        (
            json!({"source_type": "git", "git_url": "file:///etc"}),
            "https://",
        ),
        (
            json!({"source_type": "git", "git_url": "https://169.254.169.254/x"}),
            "not allowed",
        ),
        (
            json!({"source_type": "git", "git_url": "https://github.com/o/r", "dockerfile_path": "../../etc/passwd"}),
            "relative path",
        ),
        (
            json!({"source_type": "git", "git_url": "https://github.com/o/r", "git_branch": "--upload-pack=x"}),
            "branch",
        ),
        (
            json!({"source_type": "git", "git_url": "https://github.com/o/r", "build_args": {"BAD KEY": "x"}}),
            "variable name",
        ),
        (
            json!({"source_type": "compose", "compose": "services:\n  web:\n    image: x\n    privileged: true\n", "compose_service": "web"}),
            "privileges",
        ),
        (
            json!({"source_type": "compose", "compose": "services:\n  web:\n    image: x\n", "compose_service": "web", "replicas": 2}),
            "replicas",
        ),
        (
            json!({"source_type": "dockerfile", "dockerfile": ""}),
            "dockerfile",
        ),
        (json!({"source_type": "nixpacks"}), "unknown source_type"),
    ];
    for (mut body, want) in cases {
        body["project_id"] = json!(p);
        body["name"] = json!("app");
        body["internal_port"] = json!(80);
        let r = call(&st, "POST", "/api/v1/applications", Some(body.clone()), &a).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {}", r.text);
        assert!(r.text.contains(want), "{body}: {}", r.text);
    }
    // A valid Git app gets a webhook secret; viewers cannot read it.
    let r = call(
        &st,
        "POST",
        "/api/v1/applications",
        Some(json!({
            "project_id": p, "name": "web", "source_type": "git", "internal_port": 3000,
            "git_url": "https://github.com/org/app.git", "git_branch": "main",
            "build_args": {"NODE_ENV": "production"}
        })),
        &a,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(
        r.json["data"].get("webhook_secret_enc").is_none(),
        "secret must not be serialized"
    );
    let id = r.json["data"]["id"].as_str().unwrap();
    let r = call(
        &st,
        "GET",
        &format!("/api/v1/applications/{id}/webhook"),
        None,
        &a,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.json["data"]["secret"].as_str().unwrap().len() >= 32);
    assert!(
        r.json["data"]["github_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/api/v1/webhooks/github/{id}"))
    );
    let viewer = token_for(&st, "view", "viewer").await;
    join(&st, &p).await;
    let r = call(
        &st,
        "GET",
        &format!("/api/v1/applications/{id}/webhook"),
        None,
        &[("authorization", viewer.as_str())],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Source type is fixed after creation.
    let r = call(
        &st,
        "PUT",
        &format!("/api/v1/applications/{id}"),
        Some(json!({"source_type": "image", "image": "nginx", "internal_port": 80})),
        &a,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Volumes: validated, compose apps refuse them.
    let r = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{id}/volumes"),
        Some(json!({"name": "data", "mount_path": "/proc"})),
        &a,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{id}/volumes"),
        Some(json!({"name": "data", "mount_path": "/data"})),
        &a,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let r = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{id}/volumes"),
        Some(json!({"name": "other", "mount_path": "/data"})),
        &a,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "mount path must be unique");
}

#[tokio::test]
async fn credentials_are_encrypted_and_admin_only() {
    let st = setup().await;
    let admin = token_for(&st, "root", "admin").await;
    let dev = token_for(&st, "dev", "developer").await;
    let body = json!({"name": "ghcr", "server": "ghcr.io", "username": "me", "password": "ghp_supersecret"});
    let r = call(
        &st,
        "POST",
        "/api/v1/registries",
        Some(body.clone()),
        &[("authorization", dev.as_str())],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(
        &st,
        "POST",
        "/api/v1/registries",
        Some(body),
        &[("authorization", admin.as_str())],
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(!r.text.contains("ghp_supersecret"));
    let rid = r.json["data"]["id"].as_str().unwrap().to_string();
    let row = st.db.get_registry(&rid).await.unwrap().unwrap();
    assert!(!row.password_enc.contains("ghp_supersecret"));
    assert_eq!(
        st.secrets
            .decrypt_string(&row.password_enc, &format!("registry:{rid}"))
            .unwrap(),
        "ghp_supersecret"
    );
    let r = call(
        &st,
        "GET",
        "/api/v1/registries",
        None,
        &[("authorization", dev.as_str())],
    )
    .await;
    assert!(!r.text.contains("ghp_supersecret") && !r.text.contains("password"));

    let r = call(
        &st,
        "POST",
        "/api/v1/git-credentials",
        Some(json!({"name": "k", "kind": "ssh", "secret": "not a key"})),
        &[("authorization", admin.as_str())],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = call(
        &st,
        "POST",
        "/api/v1/git-credentials",
        Some(json!({"name": "tok", "kind": "token", "secret": "glpat-abcdef123456"})),
        &[("authorization", admin.as_str())],
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(!r.text.contains("glpat-abcdef123456"));
}

/// Create a Git app and return (id, webhook secret).
async fn git_app(st: &AppState, auth: &str, branch: Option<&str>) -> (String, String) {
    let p = project(st).await;
    let mut body = json!({
        "project_id": p, "name": "web", "source_type": "git", "internal_port": 3000,
        "git_url": "https://github.com/org/app.git"
    });
    if let Some(b) = branch {
        body["git_branch"] = json!(b);
    }
    let r = call(
        st,
        "POST",
        "/api/v1/applications",
        Some(body),
        &[("authorization", auth)],
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.json["data"]["id"].as_str().unwrap().to_string();
    let r = call(
        st,
        "GET",
        &format!("/api/v1/applications/{id}/webhook"),
        None,
        &[("authorization", auth)],
    )
    .await;
    (id, r.json["data"]["secret"].as_str().unwrap().to_string())
}

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

#[tokio::test]
async fn github_webhook_verifies_signature_branch_and_replays() {
    let st = setup().await;
    let dev = token_for(&st, "dev", "developer").await;
    let (id, secret) = git_app(&st, &dev, Some("main")).await;
    let url = format!("/api/v1/webhooks/github/{id}");
    let push = |r: &str| {
        json!({"ref": r, "after": SHA, "repository": {"default_branch": "main"}}).to_string()
    };

    let call_raw = |body: String, sig: String, delivery: &'static str, event: &'static str| {
        let st = st.clone();
        let url = url.clone();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri(&url)
                .header(header::HOST, "deploy.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-github-event", event)
                .header("x-github-delivery", delivery)
                .header("x-hub-signature-256", sig)
                .body(Body::from(body))
                .unwrap();
            let resp = router(st).oneshot(req).await.unwrap();
            let status = resp.status();
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&b).to_string())
        }
    };

    // Bad or missing signatures and unknown apps look the same.
    let b = push("refs/heads/main");
    let (s, _) = call_raw(b.clone(), sign("wrong", &b), "d-1", "push").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call_raw(b.clone(), String::new(), "d-1", "push").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/webhooks/github/00000000-0000-0000-0000-000000000000")
        .header("x-hub-signature-256", sign(&secret, &b))
        .header("x-github-event", "push")
        .header("x-github-delivery", "d-x")
        .body(Body::from(b.clone()))
        .unwrap();
    assert_eq!(
        router(st.clone()).oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // ping
    let (s, t) = call_raw("{}".into(), sign(&secret, "{}"), "d-0", "ping").await;
    assert_eq!(s, StatusCode::OK, "{t}");

    // Other branches are ignored.
    let other = push("refs/heads/feature");
    let (s, t) = call_raw(other.clone(), sign(&secret, &other), "d-2", "push").await;
    assert_eq!(s, StatusCode::OK);
    assert!(t.contains("ignored"));

    // The right branch queues a deployment pinned to the pushed commit.
    let (s, t) = call_raw(b.clone(), sign(&secret, &b), "d-3", "push").await;
    assert_eq!(s, StatusCode::ACCEPTED, "{t}");
    let v: Value = serde_json::from_str(&t).unwrap();
    let dep_id = v["data"]["deployment_id"].as_str().unwrap();
    let dep = st.db.get_deployment(dep_id).await.unwrap().unwrap();
    assert_eq!(dep.trigger, "webhook");
    assert_eq!(dep.commit_sha.as_deref(), Some(SHA));
    assert_eq!(dep.source_ref.as_deref(), Some("main"));

    // The same delivery is not processed twice.
    let (s, t) = call_raw(b.clone(), sign(&secret, &b), "d-3", "push").await;
    assert_eq!(s, StatusCode::OK);
    assert!(t.contains("duplicate"), "{t}");

    // Branch deletion is ignored; bad commit ids are refused.
    let del = json!({"ref": "refs/heads/main", "after": "0000000000000000000000000000000000000000", "deleted": true}).to_string();
    let (s, t) = call_raw(del.clone(), sign(&secret, &del), "d-4", "push").await;
    assert!(s == StatusCode::OK && t.contains("deleted"), "{t}");
    let evil = json!({"ref": "refs/heads/main", "after": "--exec=sh"}).to_string();
    let (s, _) = call_raw(evil.clone(), sign(&secret, &evil), "d-5", "push").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Rotating the secret invalidates the old one.
    let r = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{id}/webhook"),
        None,
        &[("authorization", dev.as_str())],
    )
    .await;
    let new_secret = r.json["data"]["secret"].as_str().unwrap().to_string();
    assert_ne!(new_secret, secret);
    let (s, _) = call_raw(b.clone(), sign(&secret, &b), "d-6", "push").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn gitlab_webhook_uses_token_and_default_branch() {
    let st = setup().await;
    let dev = token_for(&st, "dev", "developer").await;
    let (id, secret) = git_app(&st, &dev, None).await;
    let url = format!("/api/v1/webhooks/gitlab/{id}");
    let body = json!({"ref": "refs/heads/trunk", "checkout_sha": SHA, "project": {"default_branch": "trunk"}}).to_string();
    let send = |token: String, uuid: &'static str| {
        let st = st.clone();
        let url = url.clone();
        let body = body.clone();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri(&url)
                .header("x-gitlab-token", token)
                .header("x-gitlab-event", "Push Hook")
                .header("x-gitlab-event-uuid", uuid)
                .body(Body::from(body))
                .unwrap();
            router(st).oneshot(req).await.unwrap().status()
        }
    };
    assert_eq!(send("nope".into(), "u-1").await, StatusCode::UNAUTHORIZED);
    assert_eq!(send(secret.clone(), "u-1").await, StatusCode::ACCEPTED);
    assert_eq!(
        send(secret.clone(), "u-1").await,
        StatusCode::OK,
        "replay ignored"
    );
}

#[tokio::test]
async fn deploy_hook_requires_fresh_signature_and_same_repository() {
    let st = setup().await;
    let dev = token_for(&st, "dev", "developer").await;
    let p = project(&st).await;
    let r = call(
        &st,
        "POST",
        "/api/v1/applications",
        Some(json!({
            "project_id": p, "name": "api", "image": "ghcr.io/org/api:1.0", "internal_port": 8080
        })),
        &[("authorization", dev.as_str())],
    )
    .await;
    let id = r.json["data"]["id"].as_str().unwrap().to_string();
    // Image apps get a secret on demand.
    let r = call(
        &st,
        "POST",
        &format!("/api/v1/applications/{id}/webhook"),
        None,
        &[("authorization", dev.as_str())],
    )
    .await;
    let secret = r.json["data"]["secret"].as_str().unwrap().to_string();
    let url = format!("/api/v1/webhooks/deploy/{id}");
    let digest = format!("ghcr.io/org/api@sha256:{}", "a".repeat(64));
    let send = |body: String, ts: i64, key: String| {
        let st = st.clone();
        let url = url.clone();
        async move {
            let sig = sign(&key, &format!("{ts}.{body}"));
            let req = Request::builder()
                .method("POST")
                .uri(&url)
                .header("x-ambideploy-timestamp", ts.to_string())
                .header("x-ambideploy-signature", sig)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let resp = router(st).oneshot(req).await.unwrap();
            let s = resp.status();
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            (s, String::from_utf8_lossy(&b).to_string())
        }
    };
    let now = ambideploy_database::now();
    let ok_body = json!({"image": digest}).to_string();
    let (s, _) = send(ok_body.clone(), now, "wrong".into()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = send(ok_body.clone(), now - 3600, secret.clone()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "stale timestamp");
    let other = json!({"image": "docker.io/evil/miner:latest"}).to_string();
    let (s, t) = send(other, now, secret.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{t}");
    let (s, t) = send(ok_body.clone(), now, secret.clone()).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{t}");
    let v: Value = serde_json::from_str(&t).unwrap();
    let dep = st
        .db
        .get_deployment(v["data"]["deployment_id"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dep.image, digest);
    let (s, _) = send(ok_body, now, secret.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "exact replay refused");
}

#[tokio::test]
async fn public_domain_routes_only_webhooks_by_default() {
    let db = Db::open_in_memory().await.unwrap();
    let mut config = Config::default();
    config.core.public_domain = Some("Deploy.Example.com".into());
    let st = make_state(
        db,
        CoreOptions {
            config: config.clone(),
            worker_token: random_token(32),
            proxy_token: random_token(32),
            secret_box: SecretBox::from_key(&SecretBox::generate_key()).unwrap(),
        },
    )
    .await
    .unwrap();
    st.publish_routes().await.unwrap();
    let snap = st.db.latest_route_snapshot().await.unwrap().unwrap();
    let r = snap
        .routes
        .iter()
        .find(|r| r.id == "system-control-plane")
        .unwrap();
    assert_eq!(r.domain, "deploy.example.com");
    assert_eq!(r.path_prefix, "/api/v1/webhooks");
    assert_eq!(r.upstreams[0].host, "127.0.0.1");
    assert_eq!(r.upstreams[0].port, 8000);
    assert!(!r.redirect_https, "webhook senders do not follow redirects");
    assert!(
        st.tls_names()
            .await
            .unwrap()
            .contains(&"deploy.example.com".to_string())
    );

    config.core.public_dashboard = true;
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
    assert_eq!(st.system_route().unwrap().path_prefix, "/");
}
