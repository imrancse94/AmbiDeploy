//! Two-factor enrollment through the dashboard and its effect on sign-in.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use ambideploy_api::{AppState, CoreOptions, make_state, router};
use ambideploy_core::config::Config;
use ambideploy_database::Db;
use ambideploy_security::{SecretBox, hash_password, random_token, totp};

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
    st.db.create_user("alice", &h, "owner").await.unwrap();
    st
}

struct Resp {
    status: StatusCode,
    cookie: Option<String>,
    text: String,
}

async fn send(st: &AppState, req: Request<Body>) -> Resp {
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
    Resp {
        status,
        cookie,
        text: String::from_utf8_lossy(&bytes).to_string(),
    }
}

async fn api_login(st: &AppState, code: Option<&str>) -> (Resp, Value) {
    let mut body = json!({ "username": "alice", "password": PASSWORD });
    if let Some(c) = code {
        body["totp"] = c.into();
    }
    let r = send(
        st,
        Request::post("/api/v1/auth/login")
            .header(header::HOST, "127.0.0.1:8000")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    let v = serde_json::from_str(&r.text).unwrap_or(Value::Null);
    (r, v)
}

async fn get(st: &AppState, uri: &str, cookie: &str) -> Resp {
    send(
        st,
        Request::get(uri)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

/// Form values here are alphanumerics, `-` and `_`, so need no escaping.
async fn form(st: &AppState, uri: &str, cookie: &str, fields: &[(&str, &str)]) -> Resp {
    let body: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
    send(
        st,
        Request::post(uri)
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.join("&")))
            .unwrap(),
    )
    .await
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let s = &s[s.find(a).unwrap_or_else(|| panic!("no {a}")) + a.len()..];
    &s[..s.find(b).unwrap()]
}

fn base32_decode(s: &str) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            _ => c - b'2' + 26,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn now() -> u64 {
    u64::try_from(ambideploy_database::now()).unwrap()
}

#[tokio::test]
async fn enroll_sign_in_and_turn_off() {
    let st = setup().await;
    let (r, _) = api_login(&st, None).await;
    let session = r.cookie.unwrap();
    let (r2, _) = api_login(&st, None).await;
    let other_session = r2.cookie.unwrap();
    let page = get(&st, "/account", &session).await.text;
    let csrf = between(&page, "name=\"_csrf\" value=\"", "\"").to_string();

    // Enrollment needs the password and a CSRF token.
    form(
        &st,
        "/account/2fa/start",
        &session,
        &[("_csrf", &csrf), ("password", "wrong")],
    )
    .await;
    assert!(!get(&st, "/account", &session).await.text.contains("<svg"));
    form(
        &st,
        "/account/2fa/start",
        &session,
        &[("_csrf", "nope"), ("password", PASSWORD)],
    )
    .await;
    assert!(!get(&st, "/account", &session).await.text.contains("<svg"));
    form(
        &st,
        "/account/2fa/start",
        &session,
        &[("_csrf", &csrf), ("password", PASSWORD)],
    )
    .await;
    let page = get(&st, "/account", &session).await.text;
    assert!(page.contains("<svg"));
    let secret = base32_decode(between(&page, "<code>", "</code>"));

    // Pending enrollment does not change sign-in.
    assert_eq!(api_login(&st, None).await.0.status, StatusCode::OK);

    let code = totp::code_at(&secret, now());
    let r = form(
        &st,
        "/account/2fa/enable",
        &session,
        &[("_csrf", &csrf), ("code", &code)],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let recovery: Vec<String> = r
        .text
        .split("<code>")
        .skip(1)
        .map(|p| p.split("</code>").next().unwrap().to_string())
        .collect();
    assert_eq!(recovery.len(), 10);

    // Stored encrypted; other sessions are ended.
    let u = st.db.get_user_by_username("alice").await.unwrap().unwrap();
    assert!(!u.totp_secret_enc.unwrap().contains(&totp::base32(&secret)));
    assert_ne!(
        get(&st, "/account", &other_session).await.status,
        StatusCode::OK
    );

    let (r, v) = api_login(&st, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"]["code"], "totp_required");
    // The enrollment code was already used.
    assert_eq!(
        api_login(&st, Some(&code)).await.0.status,
        StatusCode::UNAUTHORIZED
    );
    let next = totp::code_at(&secret, now() + 30);
    assert_eq!(api_login(&st, Some(&next)).await.0.status, StatusCode::OK);
    assert_eq!(
        api_login(&st, Some(&next)).await.0.status,
        StatusCode::UNAUTHORIZED
    );
    // A recovery code works once.
    assert_eq!(
        api_login(&st, Some(&recovery[0])).await.0.status,
        StatusCode::OK
    );
    assert_eq!(
        api_login(&st, Some(&recovery[0])).await.0.status,
        StatusCode::UNAUTHORIZED
    );

    // Turning it off needs password and a code.
    form(
        &st,
        "/account/2fa/disable",
        &session,
        &[
            ("_csrf", &csrf),
            ("password", PASSWORD),
            ("code", "aaaaa-aaaaa"),
        ],
    )
    .await;
    assert_eq!(
        api_login(&st, None).await.0.status,
        StatusCode::UNAUTHORIZED
    );
    form(
        &st,
        "/account/2fa/disable",
        &session,
        &[
            ("_csrf", &csrf),
            ("password", PASSWORD),
            ("code", &recovery[1]),
        ],
    )
    .await;
    assert_eq!(api_login(&st, None).await.0.status, StatusCode::OK);
    assert_eq!(st.db.count_recovery_codes(&u.id).await.unwrap(), 0);
}

#[tokio::test]
async fn wrong_codes_are_rate_limited() {
    let st = setup().await;
    let u = st.db.get_user_by_username("alice").await.unwrap().unwrap();
    let enc = st
        .secrets
        .encrypt(&totp::generate_secret(), &format!("totp:{}", u.id))
        .unwrap();
    st.db.set_totp_pending(&u.id, Some(&enc)).await.unwrap();
    assert!(st.db.enable_totp(&u.id, &enc, 0, &[], "").await.unwrap());
    for _ in 0..5 {
        let (r, _) = api_login(&st, Some("aaaaa-bbbbb")).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let (r, _) = api_login(&st, Some("aaaaa-bbbbb")).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}
