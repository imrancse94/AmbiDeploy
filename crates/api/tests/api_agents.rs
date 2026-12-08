//! Agent enrollment and heartbeats over real mutual TLS.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, agent_client, agents, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_database::Db;
use ambideploy_security::{SecretBox, random_token, sha256_hex};

async fn setup() -> (AppState, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.agents.listen = Some(listener.local_addr().unwrap());
    config.agents.host = Some("127.0.0.1".into());
    config.worker.socket = std::env::temp_dir().join("ambi-nonexistent-worker.sock");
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
    tokio::spawn(agents::serve(st.clone(), listener));
    let id = st.db.create_user("root", "x", "owner").await.unwrap().id;
    st.db
        .create_session(&sha256_hex(b"sid"), &id, "tok", 600, None, None)
        .await
        .unwrap();
    (st, "ambi_session=sid".into())
}

/// Create a server through the dashboard and return its join code.
async fn join_code(st: &AppState, cookie: &str, name: &str) -> String {
    let req = Request::post("/servers")
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("_csrf=tok&name={name}")))
        .unwrap();
    let r = router(st.clone()).oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = r.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&html);
    let start = html.find(agents::JOIN_PREFIX).unwrap();
    html[start..].split(['\n', '<']).next().unwrap().to_string()
}

fn temp_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("ambi-agent-{}", random_token(8)))
}

#[tokio::test]
async fn join_heartbeat_renew_and_revoke() {
    let (st, cookie) = setup().await;
    let code = join_code(&st, &cookie, "edge-1").await;
    let dir = temp_dir();
    agent_client::join(&code, &dir).await.unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("identity.pem"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
    }
    // The code is spent.
    let again = temp_dir();
    let e = agent_client::join(&code, &again).await.unwrap_err();
    assert!(e.contains("401"), "{e}");

    agent_client::heartbeat(&dir).await.unwrap();
    let s = st.db.list_remote_servers().await.unwrap().remove(0);
    assert!(s.last_seen_at.is_some());
    assert!(s.info.unwrap().contains(ambideploy_core::VERSION));

    // Renewal: the new certificate works and retires the old one.
    let old = std::fs::read(dir.join("identity.pem")).unwrap();
    agent_client::renew(&dir).await.unwrap();
    agent_client::heartbeat(&dir).await.unwrap();
    let stale = temp_dir();
    std::fs::create_dir_all(&stale).unwrap();
    for f in ["ca.crt", "server.url"] {
        std::fs::copy(dir.join(f), stale.join(f)).unwrap();
    }
    std::fs::write(stale.join("identity.pem"), old).unwrap();
    let e = agent_client::heartbeat(&stale).await.unwrap_err();
    assert!(e.contains("401"), "{e}");

    // Removing the server revokes the certificate.
    let root = st.db.list_remote_servers().await.unwrap().remove(0);
    assert!(st.db.delete_remote_server(&root.id).await.unwrap());
    let e = agent_client::heartbeat(&dir).await.unwrap_err();
    assert!(e.contains("401"), "{e}");
    for d in [dir, again, stale] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn certificates_from_another_authority_are_refused() {
    let (st, cookie) = setup().await;
    let dir = temp_dir();
    agent_client::join(&join_code(&st, &cookie, "edge-1").await, &dir)
        .await
        .unwrap();

    // A self-made identity does not pass the TLS handshake.
    let other = ambideploy_security::pki::generate_ca().unwrap();
    let (key, csr) = ambideploy_security::pki::agent_request().unwrap();
    let forged = ambideploy_security::pki::sign_agent(&other.key_pem, &csr, "x").unwrap();
    std::fs::write(dir.join("identity.pem"), format!("{key}{forged}")).unwrap();
    let e = agent_client::heartbeat(&dir).await.unwrap_err();
    assert!(!e.contains("200"), "{e}");
    assert!(
        st.db.list_remote_servers().await.unwrap()[0]
            .last_seen_at
            .is_none()
    );

    // And an agent does not talk to a server its CA did not sign.
    std::fs::write(dir.join("ca.crt"), &other.cert_pem).unwrap();
    let e = agent_client::heartbeat(&dir).await.unwrap_err();
    assert!(e.to_lowercase().contains("certificate"), "{e}");
    let _ = std::fs::remove_dir_all(dir);
}
