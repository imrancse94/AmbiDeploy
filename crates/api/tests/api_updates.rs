//! AmbiDeploy's own updates: overview, automatic-update setting, request
//! refusal, and (with AMBIDEPLOY_NETWORK_TESTS=1) a real GitHub check.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_core::selfupdate::{UpdateStatus, status_path};
use ambideploy_database::Db;
use ambideploy_security::{SecretBox, random_token, sha256_hex};

async fn setup(base: &std::path::Path) -> AppState {
    let db = Db::open_in_memory().await.unwrap();
    let mut config = Config {
        base_dir: base.to_path_buf(),
        ..Default::default()
    };
    config.worker.socket = base.join("worker.sock");
    config.proxy.admin_socket = base.join("proxy.sock");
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

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ambi-updates-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn overview_settings_and_refusals() {
    let base = tmp("overview");
    let st = setup(&base).await;
    let admin = token(&st, "root", "owner").await;
    let dev = token(&st, "dev", "developer").await;

    for (m, u, b) in [
        ("GET", "/api/v1/system/update", json!(null)),
        ("POST", "/api/v1/system/update", json!(null)),
        ("POST", "/api/v1/system/update/check", json!(null)),
        (
            "PUT",
            "/api/v1/system/update/auto",
            json!({ "enabled": true }),
        ),
    ] {
        let (s, _) = call(&st, m, u, &dev, b).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m} {u}");
    }

    let (s, v) = call(&st, "GET", "/api/v1/system/update", &admin, json!(null)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let d = &v["data"];
    assert_eq!(d["current"], ambideploy_core::VERSION);
    assert_eq!(d["available"], false);
    assert_eq!(d["auto"], false);
    assert_eq!(d["in_progress"], false);
    // No binary under base_dir and no update unit: not a native install.
    assert_eq!(d["mode"], "compose");

    let (s, _) = call(
        &st,
        "PUT",
        "/api/v1/system/update/auto",
        &admin,
        json!({ "enabled": true }),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, v) = call(&st, "GET", "/api/v1/system/update", &admin, json!(null)).await;
    assert_eq!(v["data"]["auto"], true);
    let audit = st.db.list_audit(10).await.unwrap();
    assert!(audit.iter().any(|a| a.action == "update.auto"), "audited");

    // Nothing to install without a known newer release, and never a request
    // file on an installation without the update service.
    let (s, v) = call(&st, "POST", "/api/v1/system/update", &admin, json!(null)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(!ambideploy_core::selfupdate::request_path(&st.cfg).exists());

    // The root service's status is shown.
    let sp = status_path(&st.cfg);
    std::fs::create_dir_all(sp.parent().unwrap()).unwrap();
    let last = UpdateStatus {
        state: "failed".into(),
        from: "0.2.1".into(),
        to: "v0.2.2".into(),
        message: "the new version did not start".into(),
        at: 1,
    };
    std::fs::write(&sp, serde_json::to_vec(&last).unwrap()).unwrap();
    let (_, v) = call(&st, "GET", "/api/v1/system/update", &admin, json!(null)).await;
    assert_eq!(v["data"]["last"]["state"], "failed");
    assert_eq!(v["data"]["last"]["to"], "v0.2.2");
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn checks_github_for_the_latest_release() {
    if std::env::var("AMBIDEPLOY_NETWORK_TESTS").is_err() {
        eprintln!("skipped: set AMBIDEPLOY_NETWORK_TESTS=1");
        return;
    }
    let base = tmp("check");
    let st = setup(&base).await;
    let admin = token(&st, "root", "owner").await;
    let (s, v) = call(
        &st,
        "POST",
        "/api/v1/system/update/check",
        &admin,
        json!(null),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let latest = v["data"]["latest"].as_str().unwrap().to_string();
    let parsed = ambideploy_core::selfupdate::parse_version(&latest).expect("a release tag");
    assert!(parsed >= (0, 2, 1), "{latest}");
    let (_, v) = call(&st, "GET", "/api/v1/system/update", &admin, json!(null)).await;
    assert_eq!(v["data"]["latest"], latest);
    assert!(v["data"]["checked_at"].is_i64());
    let _ = std::fs::remove_dir_all(&base);
}
