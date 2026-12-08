//! HTTPS certificate management: uploads, encrypted key storage, domain
//! HTTPS settings, ACME eligibility handling and the proxy TLS sync socket.
//! No network access: ACME orders against a real CA are covered by the
//! opt-in Pebble test (see PROGRESS.md).

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_core::tls::TlsSnapshot;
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

fn self_signed(names: &[&str]) -> (String, String) {
    let ck =
        rcgen::generate_simple_self_signed(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
    (ck.cert.pem(), ck.signing_key.serialize_pem())
}

#[tokio::test]
async fn certificate_upload_is_validated_encrypted_and_admin_only() {
    let st = setup().await;
    let admin = token_for(&st, "root", "admin").await;
    let dev = token_for(&st, "dev", "developer").await;
    let (cert, key) = self_signed(&["shop.example.com", "www.shop.example.com"]);
    let (_, other_key) = self_signed(&["x.example.com"]);

    let body = json!({"certificate_pem": cert, "private_key_pem": key});
    let r = call(
        &st,
        "POST",
        "/api/v1/certificates",
        Some(body.clone()),
        &[("authorization", &dev)],
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "developers cannot upload keys"
    );

    for bad in [
        json!({"certificate_pem": cert, "private_key_pem": other_key}),
        json!({"certificate_pem": "not a cert", "private_key_pem": key}),
        json!({"certificate_pem": cert, "private_key_pem": ""}),
    ] {
        let r = call(
            &st,
            "POST",
            "/api/v1/certificates",
            Some(bad),
            &[("authorization", &admin)],
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    }

    let r = call(
        &st,
        "POST",
        "/api/v1/certificates",
        Some(body),
        &[("authorization", &admin)],
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.json["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(r.json["data"]["source"], "custom");
    assert_eq!(r.json["data"]["state"], "valid");
    assert_eq!(
        r.json["data"]["names"],
        json!(["shop.example.com", "www.shop.example.com"])
    );

    // Keys never appear in API output and are encrypted at rest.
    let list = call(
        &st,
        "GET",
        "/api/v1/certificates",
        None,
        &[("authorization", &admin)],
    )
    .await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(
        !list.text.contains("PRIVATE KEY") && !list.text.contains("key_enc"),
        "{}",
        list.text
    );
    let row = st.db.get_certificate(&id).await.unwrap().unwrap();
    assert!(!row.key_enc.contains("PRIVATE KEY"));

    // The proxy snapshot carries the decrypted key.
    let snap = ambideploy_api::tls::snapshot(&st).await.unwrap();
    assert_eq!(snap.certificates.len(), 1);
    assert_eq!(snap.certificates[0].key_pem, key);

    let before = st.tls.current();
    let r = call(
        &st,
        "DELETE",
        &format!("/api/v1/certificates/{id}"),
        None,
        &[("authorization", &admin)],
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_ne!(
        st.tls.current(),
        before,
        "deletion is published to the proxy"
    );
    assert!(
        ambideploy_api::tls::snapshot(&st)
            .await
            .unwrap()
            .certificates
            .is_empty()
    );
}

#[tokio::test]
async fn domain_https_settings_and_acme_eligibility() {
    let st = setup().await;
    let admin = token_for(&st, "root", "admin").await;
    let h = [("authorization", admin.as_str())];
    let p = call(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "shop"})),
        &h,
    )
    .await;
    let pid = p.json["data"]["id"].as_str().unwrap();
    let a = call(
        &st,
        "POST",
        "/api/v1/applications",
        Some(json!({"project_id": pid, "name": "web", "image": "nginx:1.27", "internal_port": 80})),
        &h,
    )
    .await;
    let aid = a.json["data"]["id"].as_str().unwrap();
    let uri = format!("/api/v1/applications/{aid}/domains");

    // HTTPS is on by default.
    let d = call(
        &st,
        "POST",
        &uri,
        Some(json!({"domain": "app.localhost"})),
        &h,
    )
    .await;
    assert_eq!(d.status, StatusCode::CREATED, "{}", d.text);
    assert_eq!(d.json["data"]["ssl_enabled"], true);
    let wild = call(
        &st,
        "POST",
        &uri,
        Some(json!({"domain": "*.apps.example.com", "redirect_https": true})),
        &h,
    )
    .await;
    assert_eq!(wild.status, StatusCode::CREATED, "{}", wild.text);
    let plain = call(
        &st,
        "POST",
        &uri,
        Some(json!({"domain": "plain.example.com", "ssl_enabled": false})),
        &h,
    )
    .await;
    assert_eq!(plain.status, StatusCode::CREATED);

    // The routes carry the flags.
    let snap = st.db.latest_route_snapshot().await.unwrap().unwrap();
    let w = snap
        .routes
        .iter()
        .find(|r| r.domain == "*.apps.example.com")
        .unwrap();
    assert!(w.ssl_enabled && w.redirect_https);

    // PATCH: redirect without HTTPS is refused; disabling HTTPS drops the redirect.
    let wid = wild.json["data"]["id"].as_str().unwrap();
    let pid_ = plain.json["data"]["id"].as_str().unwrap();
    let r = call(
        &st,
        "PATCH",
        &format!("/api/v1/domains/{pid_}"),
        Some(json!({"redirect_https": true})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = call(
        &st,
        "PATCH",
        &format!("/api/v1/domains/{wid}"),
        Some(json!({"ssl_enabled": false})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["data"]["redirect_https"], false);
    let r = call(
        &st,
        "PATCH",
        &format!("/api/v1/domains/{wid}"),
        Some(json!({"ssl_enabled": true})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);

    // One ACME pass: neither name can be issued here, and both say why
    // without contacting a CA.
    ambideploy_api::tls::tick(&st).await.unwrap();
    let status = call(&st, "GET", "/api/v1/certificates/status", None, &h).await;
    let names: Vec<&str> = status.json["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["*.apps.example.com", "app.localhost"]);
    let err = |n: &str| {
        status.json["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == n)
            .unwrap()["order"]["last_error"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert!(
        err("app.localhost").contains("not publicly resolvable"),
        "{}",
        status.text
    );
    assert!(
        err("*.apps.example.com").contains("DNS-01"),
        "{}",
        status.text
    );

    // An uploaded certificate covers the name, so ACME leaves it alone.
    let (cert, key) = self_signed(&["app.localhost"]);
    let r = call(
        &st,
        "POST",
        "/api/v1/certificates",
        Some(json!({"certificate_pem": cert, "private_key_pem": key})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let status = call(&st, "GET", "/api/v1/certificates/status", None, &h).await;
    let app = status.json["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "app.localhost")
        .unwrap()
        .clone();
    assert_eq!(app["certificate_id"], r.json["data"]["id"]);

    // Renewal of an unknown name is refused; a known one is queued.
    let r = call(
        &st,
        "POST",
        "/api/v1/certificates/renew",
        Some(json!({"domain": "nope.example.com"})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = call(
        &st,
        "POST",
        "/api/v1/certificates/renew",
        Some(json!({"domain": "app.localhost"})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);

    // Removing the domain prunes its ACME state.
    let r = call(&st, "DELETE", &format!("/api/v1/domains/{wid}"), None, &h).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    ambideploy_api::tls::tick(&st).await.unwrap();
    assert!(
        st.db
            .get_acme_order("*.apps.example.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn acme_settings_validation() {
    let st = setup().await;
    let admin = token_for(&st, "root", "admin").await;
    let dev = token_for(&st, "dev", "developer").await;
    let h = [("authorization", admin.as_str())];
    let r = call(
        &st,
        "GET",
        "/api/v1/certificates/settings",
        None,
        &[("authorization", &dev)],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&st, "GET", "/api/v1/certificates/settings", None, &h).await;
    assert_eq!(r.json["data"]["directory"], "production");
    assert_eq!(r.json["data"]["challenge"], "http-01");
    assert_eq!(r.json["data"]["cloudflare_configured"], false);
    for bad in [
        json!({"email": "not-an-email"}),
        json!({"challenge": "tls-alpn-01"}),
        json!({"cloudflare_api_token": "has space"}),
    ] {
        let r = call(&st, "PUT", "/api/v1/certificates/settings", Some(bad), &h).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    }
    let r = call(
        &st,
        "PUT",
        "/api/v1/certificates/settings",
        Some(json!({"email": "ops@example.com", "challenge": "dns-01"})),
        &h,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["data"]["email"], "ops@example.com");
    assert_eq!(r.json["data"]["challenge"], "dns-01");
}

#[tokio::test]
async fn proxy_tls_sync_long_polls_and_acknowledges() {
    let st = setup().await;
    let dir = std::env::temp_dir().join(format!("ambi-tls-{}", random_token(6)));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("routes.sock");
    let token = random_token(32);
    {
        let (st, sock, token) = (st.clone(), sock.clone(), token.clone());
        tokio::spawn(async move {
            ambideploy_api::internal::serve_routes_socket(&sock, st, token).await
        });
    }
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let get = |path: String, tok: String| {
        let sock = sock.clone();
        async move {
            ambideploy_core::ipc::request(&sock, "GET", &path, &tok, None, Duration::from_secs(10))
                .await
                .unwrap()
        }
    };
    assert_eq!(
        get("/internal/v1/tls?after=0".into(), "wrong".into())
            .await
            .status,
        401
    );

    let r = get("/internal/v1/tls?after=0".into(), token.clone()).await;
    assert_eq!(r.status, 200);
    let snap: TlsSnapshot = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(snap.generation, st.tls.current());

    // Polling with the current generation acknowledges it and waits.
    let r = get(
        format!("/internal/v1/tls?after={}&wait=1", snap.generation),
        token.clone(),
    )
    .await;
    assert_eq!(r.status, 204);
    assert_eq!(*st.tls.seen.borrow(), snap.generation);

    // A change wakes a waiting poll.
    let waiter = tokio::spawn(get(
        format!("/internal/v1/tls?after={}&wait=10", snap.generation),
        token.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let next = st.tls.bump();
    let r = waiter.await.unwrap();
    assert_eq!(r.status, 200);
    let snap: TlsSnapshot = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(snap.generation, next);
    let _ = std::fs::remove_dir_all(&dir);
}
