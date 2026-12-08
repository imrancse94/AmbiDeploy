//! Dashboard pages for databases and backups (no Docker: the worker is
//! unreachable, so provisioning fails visibly).

mod support;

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
    let mut config = Config::default();
    config.worker.socket = std::env::temp_dir().join("ambi-nonexistent-worker.sock");
    config.proxy.admin_socket = std::env::temp_dir().join("ambi-nonexistent-proxy.sock");
    make_state(
        Db::open_in_memory().await.unwrap(),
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
    location: Option<String>,
    flash: Option<String>,
    text: String,
}

async fn req(st: &AppState, method: &str, uri: &str, cookie: &str, form: Option<&str>) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8000")
        .header(header::ORIGIN, "http://127.0.0.1:8000")
        .header(header::COOKIE, cookie);
    let body = match form {
        Some(f) => {
            b = b.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            Body::from(f.to_string())
        }
        None => Body::empty(),
    };
    let resp = router(st.clone())
        .oneshot(b.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_string());
    let flash = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("ambi_flash=") && !c.starts_with("ambi_flash=;"))
        .map(str::to_string);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Resp {
        status,
        location,
        flash,
        text: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

async fn login(st: &AppState, name: &str, role: &str) -> (String, String) {
    st.db
        .create_user(name, &hash_password("correct-horse-battery").unwrap(), role)
        .await
        .unwrap();
    let r = router(st.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header(header::HOST, "127.0.0.1:8000")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": name, "password": "correct-horse-battery"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = r
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("ambi_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let v: Value =
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    (
        cookie,
        v["data"]["csrf_token"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn database_and_backup_pages() {
    let st = setup().await;
    let (admin, csrf) = login(&st, "admin1", "admin").await;
    let (viewer, vcsrf) = login(&st, "viewer1", "viewer").await;
    let p = st.db.create_project("shop", "").await.unwrap();
    join(&st, &p.id).await;

    let r = req(&st, "GET", "/databases", &admin, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("New database") && r.text.contains("PostgreSQL"));
    let r = req(&st, "GET", "/databases", &viewer, None).await;
    assert!(!r.text.contains("New database"));

    // CSRF is required.
    let r = req(
        &st,
        "POST",
        "/databases",
        &admin,
        Some(&format!(
            "_csrf=bad&project_id={}&name=pg&engine=postgres",
            p.id
        )),
    )
    .await;
    assert!(r.location.as_deref() == Some("/databases") && r.flash.is_some());
    assert!(st.db.list_databases(None).await.unwrap().is_empty());

    let r = req(
        &st,
        "POST",
        "/databases",
        &admin,
        Some(&format!(
            "_csrf={csrf}&project_id={}&name=pg&engine=postgres&version=&memory_limit_mb=256",
            p.id
        )),
    )
    .await;
    let loc = r.location.clone().unwrap();
    assert!(loc.starts_with("/databases/"), "{loc}");
    let id = loc.trim_start_matches("/databases/").to_string();
    // The worker is unreachable here: provisioning fails and says so.
    for _ in 0..50 {
        if st.db.get_database(&id).await.unwrap().unwrap().status == "failed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let d = st.db.get_database(&id).await.unwrap().unwrap();
    assert_eq!(d.status, "failed");
    assert!(d.status_message.unwrap_or_default().contains("worker"));

    let r = req(&st, "GET", &loc, &admin, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("postgres://app:") && r.text.contains("Danger zone"));
    let r = req(&st, "GET", &loc, &viewer, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.text.contains("postgres://app:") && !r.text.contains("Danger zone"));

    // Settings: retention and schedule.
    let r = req(
        &st,
        "POST",
        &format!("{loc}/settings"),
        &admin,
        Some(&format!("_csrf={csrf}&version=17&memory_limit_mb=256&backup_interval_hours=12&backup_retention=3&backup_destination_id=&public_port=")),
    )
    .await;
    assert_eq!(r.location.as_deref(), Some(loc.as_str()));
    let d = st.db.get_database(&id).await.unwrap().unwrap();
    assert_eq!((d.backup_interval_hours, d.backup_retention), (Some(12), 3));

    // Backups page and offsite storage (against the S3 mock).
    let r = req(&st, "GET", "/backups", &admin, None).await;
    assert!(r.text.contains("Control-plane backups") && r.text.contains("Add offsite storage"));
    let r = req(&st, "GET", "/backups", &viewer, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.text.contains("Add offsite storage"));
    let (endpoint, _store) = support::s3mock::start().await;
    let form = format!(
        "_csrf={csrf}&name=mock&endpoint={}&region=us-east-1&bucket=bkt&prefix=p&access_key=AK&secret_key=SK&path_style=1",
        endpoint.replace(':', "%3A").replace('/', "%2F")
    );
    req(&st, "POST", "/backups/destinations", &admin, Some(&form)).await;
    let dests = st.db.list_backup_destinations().await.unwrap();
    assert_eq!(dests.len(), 1, "destination saved after a successful probe");
    let r = req(
        &st,
        "POST",
        "/backups/settings",
        &admin,
        Some(&format!(
            "_csrf={csrf}&interval_hours=24&retention=5&destination_id={}",
            dests[0].id
        )),
    )
    .await;
    assert_eq!(r.location.as_deref(), Some("/backups"));
    let s = ambideploy_api::backup::cp_settings(&st).await.unwrap();
    assert_eq!((s.interval_hours, s.retention), (Some(24), 5));
    assert_eq!(s.destination_id.as_deref(), Some(dests[0].id.as_str()));

    // Deleting needs the name; the viewer cannot.
    let r = req(
        &st,
        "POST",
        &format!("{loc}/delete"),
        &viewer,
        Some(&format!("_csrf={vcsrf}&confirm=pg")),
    )
    .await;
    // Valid CSRF token, but viewers may not delete: refused with a message.
    assert!(r.flash.is_some());
    assert!(st.db.get_database(&id).await.unwrap().is_some());
    req(
        &st,
        "POST",
        &format!("{loc}/delete"),
        &admin,
        Some(&format!("_csrf={csrf}&confirm=wrong")),
    )
    .await;
    assert!(st.db.get_database(&id).await.unwrap().is_some());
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
