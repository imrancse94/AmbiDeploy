//! Managed databases and backups through the REST API, against a real
//! Docker Engine and an in-process worker. Opt-in: `AMBIDEPLOY_DOCKER_TESTS=1`.
//!
//! PostgreSQL: create, connection details, backup with an offsite copy
//! (in-process S3 mock), verify, restore (with an automatic safety backup),
//! tamper detection, retention, recovery from the offsite copy, a
//! control-plane backup, and deletion with purge.

mod support;

use std::path::PathBuf;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use bollard::exec::{CreateExecOptions, StartExecResults};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::{Config, UpstreamMode};
use ambideploy_database::Db;
use ambideploy_security::{SecretBox, hash_password, random_token};

fn enabled() -> bool {
    std::env::var("AMBIDEPLOY_DOCKER_TESTS").is_ok_and(|v| v == "1")
}

fn docker_socket() -> PathBuf {
    std::env::var("DOCKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/run/docker.sock"))
}

async fn setup() -> (AppState, PathBuf) {
    let dir = std::env::temp_dir().join(format!("ambi-backups-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let worker_sock = dir.join("worker.sock");
    let token = random_token(32);
    let docker =
        ambideploy_worker::docker::DockerOps::connect(&docker_socket(), UpstreamMode::ContainerIp)
            .unwrap()
            .negotiate()
            .await
            .unwrap();
    let ws = ambideploy_worker::WorkerState::new(
        docker,
        token.clone(),
        ambideploy_worker::build::BuildEnv::new(dir.join("work"), docker_socket()),
        1,
    );
    let s2 = worker_sock.clone();
    tokio::spawn(async move { ambideploy_worker::serve(&s2, ws).await.unwrap() });
    for _ in 0..50 {
        if worker_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut config = Config {
        base_dir: dir.clone(),
        ..Config::default()
    };
    config.worker.socket = worker_sock;
    config.proxy.admin_socket = dir.join("no-proxy.sock");
    let st = make_state(
        Db::open(&dir.join("core.db")).await.unwrap(),
        CoreOptions {
            config,
            worker_token: token,
            proxy_token: random_token(32),
            secret_box: SecretBox::from_key(&SecretBox::generate_key()).unwrap(),
        },
    )
    .await
    .unwrap();
    (st, dir)
}

async fn call(
    st: &AppState,
    method: &str,
    uri: &str,
    body: Option<Value>,
    auth: &str,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8000")
        .header("authorization", auth);
    let req = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            b.body(Body::from(v.to_string())).unwrap()
        }
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = router(st.clone()).oneshot(req).await.unwrap();
    let s = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn token(st: &AppState, name: &str, role: &str) -> String {
    let h = hash_password("correct-horse-battery").unwrap();
    st.db.create_user(name, &h, role).await.unwrap();
    let user = st.db.get_user_by_username(name).await.unwrap().unwrap();
    let raw = format!("ambi_{}", random_token(32));
    st.db
        .create_api_token(
            &user.id,
            "t",
            &ambideploy_security::sha256_hex(raw.as_bytes()),
            None,
        )
        .await
        .unwrap();
    format!("Bearer {raw}")
}

async fn psql(docker: &bollard::Docker, container: &str, sql: &str) -> String {
    let script = format!(
        r#"export PGPASSWORD="$POSTGRES_PASSWORD"; psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "{sql}""#
    );
    let exec = docker
        .create_exec(
            container,
            CreateExecOptions::<String> {
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                cmd: Some(vec!["sh".into(), "-c".into(), script]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut out = String::new();
    if let StartExecResults::Attached { mut output, .. } =
        docker.start_exec(&exec.id, None).await.unwrap()
    {
        while let Some(Ok(o)) = output.next().await {
            out.push_str(&String::from_utf8_lossy(&o.into_bytes()));
        }
    }
    out.trim().to_string()
}

async fn wait_backup(st: &AppState, id: &str) -> ambideploy_database::Backup {
    for _ in 0..600 {
        let b = st.db.get_backup(id).await.unwrap().unwrap();
        if b.status != "running" {
            return b;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("backup {id} did not finish");
}

async fn wait_uploaded(st: &AppState, id: &str) {
    for _ in 0..200 {
        let b = st.db.get_backup(id).await.unwrap().unwrap();
        if b.remote_status.is_some() {
            assert_eq!(
                b.remote_status.as_deref(),
                Some("uploaded"),
                "{:?}",
                b.message
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("backup {id} was not uploaded");
}

#[tokio::test]
async fn database_backup_restore_and_control_plane() {
    if !enabled() {
        eprintln!("skipped: set AMBIDEPLOY_DOCKER_TESTS=1");
        return;
    }
    let (st, dir) = setup().await;
    let admin = token(&st, "root", "admin").await;
    let viewer = token(&st, "viewer", "viewer").await;
    let developer = token(&st, "dev", "developer").await;
    let docker = bollard::Docker::connect_with_unix(
        &docker_socket().to_string_lossy(),
        120,
        bollard::API_DEFAULT_VERSION,
    )
    .unwrap()
    .negotiate_version()
    .await
    .unwrap();
    let (endpoint, store) = support::s3mock::start().await;

    let (s, v) = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "dbproj"})),
        &admin,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let project = v["data"]["id"].as_str().unwrap().to_string();

    // Offsite destination (credentials checked with a probe object).
    let dest_body = json!({
        "name": "offsite", "endpoint": endpoint, "region": "us-east-1",
        "bucket": "bkt", "prefix": "srv1", "access_key": "AK", "secret_key": "SK"
    });
    let (s, _) = call(
        &st,
        "POST",
        "/api/v1/backups/destinations",
        Some(dest_body.clone()),
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &st,
        "POST",
        "/api/v1/backups/destinations",
        Some(dest_body),
        &admin,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let dest = v["data"]["id"].as_str().unwrap().to_string();
    assert!(v["data"].get("secret_enc").is_none());

    join(&st, &project).await;

    // Only administrators may expose a database port.
    let (s, _) = call(
        &st,
        "POST",
        "/api/v1/databases",
        Some(json!({"project_id": project, "name": "main", "engine": "postgres", "version": "17-alpine", "public_port": 25432})),
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &st,
        "POST",
        "/api/v1/databases",
        Some(json!({"project_id": project, "name": "main", "engine": "postgres", "version": "17-alpine", "memory_limit_mb": 512})),
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let id = v["data"]["id"].as_str().unwrap().to_string();
    assert!(v["data"].get("password_enc").is_none());

    // The name is now a host name on the project network.
    let (s, _) = call(
        &st,
        "POST",
        "/api/v1/applications",
        Some(json!({"project_id": project, "name": "main", "image": "nginx:1.27", "internal_port": 80})),
        &admin,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let mut view = Value::Null;
    for _ in 0..300 {
        let (_, v) = call(
            &st,
            "GET",
            &format!("/api/v1/databases/{id}"),
            None,
            &developer,
        )
        .await;
        view = v["data"].clone();
        assert_ne!(view["status"], "failed", "{view}");
        if view["status"] == "running" && view["health"] == "healthy" {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(view["health"], "healthy", "{view}");
    let url = view["connection"]["internal_url"].as_str().unwrap();
    assert!(
        url.starts_with("postgres://app:") && url.ends_with("@main:5432/app"),
        "{url}"
    );
    let (_, v) = call(
        &st,
        "GET",
        &format!("/api/v1/databases/{id}"),
        None,
        &viewer,
    )
    .await;
    assert!(
        v["data"]["connection"].is_null(),
        "viewers do not see passwords"
    );
    let container = view["container_id"].as_str().unwrap().to_string();

    psql(
        &docker,
        &container,
        "CREATE TABLE t(v text); INSERT INTO t VALUES ('one')",
    )
    .await;

    // Retention 2, offsite copies.
    let (s, v) = call(
        &st,
        "PUT",
        &format!("/api/v1/databases/{id}"),
        Some(json!({"version": "17-alpine", "memory_limit_mb": 512, "backup_retention": 2, "backup_destination_id": dest})),
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, v) = call(
        &st,
        "POST",
        &format!("/api/v1/databases/{id}/backups"),
        None,
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let b1 = wait_backup(&st, v["data"]["id"].as_str().unwrap()).await;
    assert_eq!(b1.status, "success", "{:?}", b1.message);
    wait_uploaded(&st, &b1.id).await;
    let b1 = st.db.get_backup(&b1.id).await.unwrap().unwrap();
    let remote_key = format!("bkt/{}", b1.remote_key.clone().unwrap());
    assert!(remote_key.starts_with("bkt/srv1/databases/"));
    let local = dir.join("backups").join(b1.file_name.as_ref().unwrap());
    assert_eq!(
        store.objects.lock().unwrap().get(&remote_key).unwrap(),
        &std::fs::read(&local).unwrap()
    );
    // The file is encrypted: no plaintext dump content.
    let raw = std::fs::read(&local).unwrap();
    assert!(raw.starts_with(b"AMBIBAK1"));
    assert!(!raw.windows(3).any(|w| w == b"one"));

    let (s, v) = call(
        &st,
        "POST",
        &format!("/api/v1/backups/{}/verify", b1.id),
        None,
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["header"]["engine"], "postgres");

    // Restore: administrators only; brings back 'one'.
    psql(&docker, &container, "UPDATE t SET v = 'two'").await;
    let (s, _) = call(
        &st,
        "POST",
        &format!("/api/v1/backups/{}/restore", b1.id),
        None,
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &st,
        "POST",
        &format!("/api/v1/backups/{}/restore", b1.id),
        None,
        &admin,
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let mut msg = String::new();
    for _ in 0..300 {
        let d = st.db.get_database(&id).await.unwrap().unwrap();
        msg = d.status_message.unwrap_or_default();
        if msg.starts_with("restored") || msg.starts_with("restore failed") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(msg.starts_with("restored"), "{msg}");
    assert_eq!(psql(&docker, &container, "SELECT v FROM t").await, "one");
    let all = st
        .db
        .list_backups(Some("database"), Some(&id), 50)
        .await
        .unwrap();
    let safety = all
        .iter()
        .find(|b| b.trigger == "pre_restore")
        .expect("safety backup");
    assert_eq!(safety.status, "success");

    // A third backup exceeds retention 2: the oldest (b1) goes, locally and offsite.
    let (_, v) = call(
        &st,
        "POST",
        &format!("/api/v1/databases/{id}/backups"),
        None,
        &developer,
    )
    .await;
    let b3 = wait_backup(&st, v["data"]["id"].as_str().unwrap()).await;
    assert_eq!(b3.status, "success", "{:?}", b3.message);
    wait_uploaded(&st, &b3.id).await;
    let all = st
        .db
        .list_backups(Some("database"), Some(&id), 50)
        .await
        .unwrap();
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all.iter().all(|b| b.id != b1.id));
    assert!(!local.exists());
    assert!(!store.objects.lock().unwrap().contains_key(&remote_key));

    // Tampering is detected by verification.
    let b3_path = dir.join("backups").join(b3.file_name.as_ref().unwrap());
    let good = std::fs::read(&b3_path).unwrap();
    let mut bad = good.clone();
    let n = bad.len() / 2;
    bad[n] ^= 0x40;
    std::fs::write(&b3_path, &bad).unwrap();
    let (s, v) = call(
        &st,
        "POST",
        &format!("/api/v1/backups/{}/verify", b3.id),
        None,
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");

    // Lost local file: verification downloads the offsite copy.
    std::fs::remove_file(&b3_path).unwrap();
    let (s, v) = call(
        &st,
        "POST",
        &format!("/api/v1/backups/{}/verify", b3.id),
        None,
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(std::fs::read(&b3_path).unwrap(), good);

    // Download of the encrypted file (administrators).
    let (s, _) = call(
        &st,
        "GET",
        &format!("/api/v1/backups/{}/download", b3.id),
        None,
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Control-plane backup: SQLite snapshot and configuration.
    let (s, v) = call(&st, "POST", "/api/v1/backups/control-plane", None, &admin).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let cp = wait_backup(&st, v["data"]["id"].as_str().unwrap()).await;
    assert_eq!(cp.status, "success", "{:?}", cp.message);
    let x = dir.join("extract");
    std::fs::create_dir_all(&x).unwrap();
    let (h, names) = ambideploy_api::backup::extract_control_plane_archive(
        &dir.join("backups").join(cp.file_name.as_ref().unwrap()),
        &st.secrets.backup_secret(),
        &x,
    )
    .unwrap();
    assert_eq!(h.kind, "control_plane");
    assert_eq!(names, vec!["ambideploy.db", "ambideploy.toml"]);
    let snap = Db::open(&x.join("ambideploy.db")).await.unwrap();
    assert_eq!(snap.list_databases(None).await.unwrap().len(), 1);

    // Delete with purge removes the container and the volume; backups stay.
    let (s, _) = call(
        &st,
        "DELETE",
        &format!("/api/v1/databases/{id}?purge=true"),
        None,
        &developer,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &st,
        "DELETE",
        &format!("/api/v1/databases/{id}?purge=true"),
        None,
        &admin,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert!(st.worker.database_status(&id).await.is_err());
    assert!(
        docker
            .inspect_volume(&ambideploy_core::dbengine::volume_name(&id))
            .await
            .is_err()
    );
    assert_eq!(
        st.db.list_backups(None, Some(&id), 50).await.unwrap().len(),
        2
    );
    let _ = docker
        .remove_network(&ambideploy_core::worker_api::project_network(&project))
        .await;
    let _ = std::fs::remove_dir_all(&dir);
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
