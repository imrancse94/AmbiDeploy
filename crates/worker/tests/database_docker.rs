//! Managed databases against a real Docker Engine. Opt-in:
//! `AMBIDEPLOY_DOCKER_TESTS=1`. Engines: `AMBIDEPLOY_DB_TEST_ENGINES`
//! (comma separated, default `postgres,redis`; `all` for every engine).
//!
//! For each engine: create, wait healthy, write a value, dump, change the
//! value, restore the dump, and check the original value is back. Creates
//! only AmbiDeploy-labelled resources and purges them afterwards.

use std::path::PathBuf;
use std::time::Duration;

use bollard::exec::{CreateExecOptions, StartExecResults};
use futures_util::StreamExt;

use ambideploy_core::config::UpstreamMode;
use ambideploy_core::dbengine::{ALL_ENGINES, DbCredentials, DbEngine};
use ambideploy_core::worker_api::{DatabaseRequest, frame};
use ambideploy_worker::docker::DockerOps;

fn enabled() -> bool {
    std::env::var("AMBIDEPLOY_DOCKER_TESTS").is_ok_and(|v| v == "1")
}

fn docker_socket() -> PathBuf {
    std::env::var("DOCKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/run/docker.sock"))
}

fn engines() -> Vec<DbEngine> {
    let v = std::env::var("AMBIDEPLOY_DB_TEST_ENGINES").unwrap_or_else(|_| "postgres,redis".into());
    if v == "all" {
        return ALL_ENGINES.to_vec();
    }
    v.split(',')
        .map(|e| DbEngine::parse(e.trim()).unwrap())
        .collect()
}

/// Small images where the official image offers them.
fn version(e: DbEngine) -> &'static str {
    match e {
        DbEngine::Postgres => "17-alpine",
        DbEngine::Redis => "7.4-alpine",
        DbEngine::Valkey => "8.1-alpine",
        DbEngine::Mysql => "8.4",
        DbEngine::Mariadb => "11.4",
        DbEngine::Mongodb => "8.0",
    }
}

/// Shell commands run in the container: (set value to $1 placeholder, read value).
fn set_and_read(e: DbEngine, value: &str, create: bool) -> (String, String) {
    match e {
        DbEngine::Postgres => (
            format!(
                r#"export PGPASSWORD="$POSTGRES_PASSWORD"; psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "{}""#,
                if create {
                    format!("CREATE TABLE t(v text); INSERT INTO t VALUES ('{value}')")
                } else {
                    format!("UPDATE t SET v = '{value}'")
                }
            ),
            r#"export PGPASSWORD="$POSTGRES_PASSWORD"; psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT v FROM t""#.into(),
        ),
        DbEngine::Mysql | DbEngine::Mariadb => {
            let (cli, pw) = if e == DbEngine::Mysql {
                ("mysql", "$MYSQL_ROOT_PASSWORD")
            } else {
                ("mariadb", "$MARIADB_ROOT_PASSWORD")
            };
            let db = if e == DbEngine::Mysql { "$MYSQL_DATABASE" } else { "$MARIADB_DATABASE" };
            (
                format!(
                    r#"export MYSQL_PWD="{pw}"; {cli} -h 127.0.0.1 -uroot "{db}" -e "{}""#,
                    if create {
                        format!("CREATE TABLE t(v text); INSERT INTO t VALUES ('{value}')")
                    } else {
                        format!("UPDATE t SET v = '{value}'")
                    }
                ),
                format!(r#"export MYSQL_PWD="{pw}"; {cli} -h 127.0.0.1 -uroot "{db}" -N -e "SELECT v FROM t""#),
            )
        }
        DbEngine::Redis | DbEngine::Valkey => {
            let cli = if e == DbEngine::Redis { "redis-cli" } else { "valkey-cli" };
            (
                format!("{cli} -h 127.0.0.1 SET k {value}"),
                format!("{cli} -h 127.0.0.1 GET k"),
            )
        }
        DbEngine::Mongodb => {
            let auth = r#"--host 127.0.0.1 -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin"#;
            (
                format!(
                    r#"mongosh --quiet {auth} "$MONGO_INITDB_DATABASE" --eval 'db.t.updateOne({{k: 1}}, {{$set: {{v: "{value}"}}}}, {{upsert: true}})'"#
                ),
                format!(
                    r#"mongosh --quiet {auth} "$MONGO_INITDB_DATABASE" --eval 'print(db.t.findOne({{k: 1}}).v)'"#
                ),
            )
        }
    }
}

async fn sh(docker: &bollard::Docker, container: &str, script: &str) -> (i64, String) {
    let exec = docker
        .create_exec(
            container,
            CreateExecOptions::<String> {
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                cmd: Some(vec!["sh".into(), "-c".into(), script.into()]),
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
    let mut code = None;
    for _ in 0..50 {
        let i = docker.inspect_exec(&exec.id).await.unwrap();
        if i.running != Some(true) {
            code = i.exit_code;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (code.unwrap_or(-1), out)
}

async fn wait_healthy(ops: &DockerOps, id: &str) {
    for _ in 0..240 {
        let s = ops.database_status(id).await.unwrap();
        if s.health.as_deref() == Some("healthy") {
            return;
        }
        assert_ne!(s.health.as_deref(), Some("unhealthy"), "database unhealthy");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("database {id} did not become healthy");
}

async fn dump(ops: &DockerOps, id: &str) -> Result<Vec<u8>, String> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let ops2 = ops.clone();
    let id2 = id.to_string();
    tokio::spawn(async move { ops2.dump_database(&id2, tx).await });
    let mut dec = frame::Decoder::default();
    let mut data = Vec::new();
    while let Some(b) = rx.recv().await {
        dec.push(&b);
        while let Some((tag, payload)) = dec.next_frame().unwrap() {
            match tag {
                frame::DATA => data.extend_from_slice(&payload),
                frame::END_OK => return Ok(data),
                _ => return Err(String::from_utf8_lossy(&payload).into_owned()),
            }
        }
    }
    Err("stream ended without a terminal frame".into())
}

#[tokio::test]
async fn databases_dump_and_restore() {
    if !enabled() {
        eprintln!("skipped: set AMBIDEPLOY_DOCKER_TESTS=1");
        return;
    }
    let ops = DockerOps::connect(&docker_socket(), UpstreamMode::ContainerIp)
        .unwrap()
        .negotiate()
        .await
        .unwrap();
    let docker = bollard::Docker::connect_with_unix(
        &docker_socket().to_string_lossy(),
        120,
        bollard::API_DEFAULT_VERSION,
    )
    .unwrap()
    .negotiate_version()
    .await
    .unwrap();
    let project = format!("itestdbp-{}", std::process::id());

    for engine in engines() {
        let id = format!("itestdb{:x}-{}", std::process::id(), engine.as_str());
        let req = DatabaseRequest {
            database_id: id.clone(),
            project_id: project.clone(),
            name: format!("db-{}", engine.as_str()),
            engine,
            version: version(engine).into(),
            credentials: DbCredentials {
                database: "app".into(),
                username: "app".into(),
                password: ambideploy_security::random_token(18).replace(['-', '_'], "x"),
                root_password: ambideploy_security::random_token(18).replace(['-', '_'], "y"),
            },
            cpu_millis: None,
            memory_mb: Some(1024),
            public_port: None,
            pull: false,
        };
        let result = async {
            let st = ops.ensure_database(&req).await.map_err(|e| e.to_string())?;
            assert!(st.running);
            wait_healthy(&ops, &id).await;
            let container = st.container_id;

            let (set1, read) = set_and_read(engine, "one", true);
            let (c, o) = sh(&docker, &container, &set1).await;
            assert_eq!(c, 0, "{engine:?} write: {o}");
            let data = dump(&ops, &id).await?;
            assert!(data.len() > 16, "{engine:?} dump too small");

            let (set2, _) = set_and_read(engine, "two", false);
            let (c, o) = sh(&docker, &container, &set2).await;
            assert_eq!(c, 0, "{engine:?} update: {o}");
            let (_, o) = sh(&docker, &container, &read).await;
            assert!(o.contains("two"), "{engine:?} before restore: {o}");

            let body = futures_util::stream::iter(
                data.chunks(7000)
                    .map(|c| Ok::<_, axum::Error>(axum::body::Bytes::copy_from_slice(c)))
                    .collect::<Vec<_>>(),
            );
            ops.restore_database(&id, body)
                .await
                .map_err(|e| e.to_string())?;
            wait_healthy(&ops, &id).await;
            let (_, o) = sh(&docker, &container, &read).await;
            assert!(
                o.contains("one") && !o.contains("two"),
                "{engine:?} after restore: {o}"
            );

            // Re-creating the container (new settings) keeps the data.
            ops.ensure_database(&req).await.map_err(|e| e.to_string())?;
            wait_healthy(&ops, &id).await;
            let container = ops.database_status(&id).await.unwrap().container_id;
            let (_, o) = sh(&docker, &container, &read).await;
            assert!(o.contains("one"), "{engine:?} after re-create: {o}");

            // A truncated dump must fail loudly, never half-succeed silently.
            // (Destructive: the core verifies a backup before restoring.)
            // SQL text dumps (MySQL, MariaDB) cut at a statement boundary still
            // parse; for them the core's backup verification is the guard.
            if matches!(engine, DbEngine::Postgres | DbEngine::Mongodb) {
                let cut = futures_util::stream::iter(vec![Ok::<_, axum::Error>(
                    axum::body::Bytes::copy_from_slice(&data[..data.len() / 2]),
                )]);
                assert!(
                    ops.restore_database(&id, cut).await.is_err(),
                    "{engine:?} truncated restore"
                );
            }

            ops.stop_database(&id).await.map_err(|e| e.to_string())?;
            assert!(dump(&ops, &id).await.is_err(), "dump of a stopped database");
            Ok::<_, String>(())
        }
        .await;
        ops.remove_database(&id, true).await.unwrap();
        assert!(ops.database_status(&id).await.is_err());
        result.unwrap_or_else(|e| panic!("{engine:?}: {e}"));
        eprintln!("{engine:?}: ok");
    }
    let _ = docker
        .remove_network(&ambideploy_core::worker_api::project_network(&project))
        .await;
}
