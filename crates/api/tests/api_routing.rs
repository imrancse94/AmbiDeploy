//! Per-domain routing settings (maintenance, limits, IP and header rules)
//! through the REST API and the dashboard, down to the route snapshot the
//! proxy receives.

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
    json: Value,
    text: String,
    location: Option<String>,
}

async fn send(st: &AppState, b: axum::http::request::Builder, body: Body) -> Resp {
    let resp = router(st.clone())
        .oneshot(b.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    Resp {
        status,
        json: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
        location,
    }
}

async fn api(st: &AppState, method: &str, uri: &str, body: Option<Value>, auth: &str) -> Resp {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8000")
        .header("authorization", auth)
        .header(header::CONTENT_TYPE, "application/json");
    let body = body.map(|v| Body::from(v.to_string())).unwrap_or_default();
    send(st, b, body).await
}

async fn ui(st: &AppState, method: &str, uri: &str, cookie: &str, form: Option<String>) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8000")
        .header(header::ORIGIN, "http://127.0.0.1:8000")
        .header(header::COOKIE, cookie);
    let body = match form {
        Some(f) => {
            b = b.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            Body::from(f)
        }
        None => Body::empty(),
    };
    send(st, b, body).await
}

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

/// Session cookie and CSRF token for an existing user.
async fn login(st: &AppState, name: &str) -> (String, String) {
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

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn domain_settings_reach_the_route_snapshot() {
    let st = setup().await;
    let admin = token_for(&st, "root", "admin").await;
    let viewer = token_for(&st, "watcher", "viewer").await;
    let p = api(
        &st,
        "POST",
        "/api/v1/projects",
        Some(json!({"name": "shop"})),
        &admin,
    )
    .await;
    let pid = p.json["data"]["id"].as_str().unwrap().to_string();
    let a = api(
        &st,
        "POST",
        "/api/v1/applications",
        Some(json!({"project_id": pid, "name": "web", "image": "nginx:1.27", "internal_port": 80})),
        &admin,
    )
    .await;
    let aid = a.json["data"]["id"].as_str().unwrap().to_string();
    let d = api(
        &st,
        "POST",
        &format!("/api/v1/applications/{aid}/domains"),
        Some(json!({"domain": "shop.example.com", "ssl_enabled": false})),
        &admin,
    )
    .await;
    assert_eq!(d.status, StatusCode::CREATED, "{}", d.text);
    assert_eq!(d.json["data"]["policy"]["ip_allow"], json!([]));
    let did = d.json["data"]["id"].as_str().unwrap().to_string();
    let uri = format!("/api/v1/domains/{did}");

    let r = api(
        &st,
        "PATCH",
        &uri,
        Some(json!({
            "maintenance": true,
            "priority": 5,
            "max_body_bytes": 2_097_152,
            "policy": {
                "rate_limit": {"requests_per_second": 20, "burst": 40},
                "ip_allow": ["10.1.2.3/8", "2001:db8::/32"],
                "ip_deny": ["10.6.6.6"],
                "request_headers": {"set": [{"name": "X-Tenant", "value": "shop"}], "remove": ["Cookie"]},
                "response_headers": {"set": [{"name": "Strict-Transport-Security", "value": "max-age=31536000"}]}
            }
        })),
        &admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let pol = &r.json["data"]["policy"];
    assert_eq!(pol["ip_allow"], json!(["10.0.0.0/8", "2001:db8::/32"]));
    assert_eq!(pol["ip_deny"], json!(["10.6.6.6/32"]));
    assert_eq!(pol["request_headers"]["set"][0]["name"], "x-tenant");
    assert_eq!(r.json["data"]["maintenance"], true);

    let snap = st.db.latest_route_snapshot().await.unwrap().unwrap();
    let route = snap.routes.iter().find(|r| r.id == did).unwrap();
    assert!(route.maintenance);
    assert_eq!(route.priority, 5);
    assert_eq!(route.max_body_bytes, Some(2_097_152));
    assert_eq!(route.rate_limit.unwrap().burst, 40);
    assert_eq!(route.ip_deny, vec!["10.6.6.6/32".to_string()]);
    assert_eq!(route.request_headers.remove, vec!["cookie".to_string()]);
    let version = snap.version;

    // Invalid settings are refused and nothing changes.
    for bad in [
        json!({"policy": {"ip_allow": ["10.0.0.0/33"]}}),
        json!({"policy": {"ip_deny": ["example.com"]}}),
        json!({"policy": {"rate_limit": {"requests_per_second": 0, "burst": 1}}}),
        json!({"policy": {"request_headers": {"set": [{"name": "X-Forwarded-For", "value": "1.2.3.4"}]}}}),
        json!({"policy": {"response_headers": {"set": [{"name": "X-A", "value": "a\r\nSet-Cookie: x=1"}]}}}),
        json!({"policy": {"response_headers": {"remove": ["Transfer-Encoding"]}}}),
        json!({"priority": 100000}),
        json!({"max_body_bytes": 17_179_869_185u64}),
        json!({"upstreams": [{"host": "169.254.169.254", "port": 80}]}),
    ] {
        let r = api(&st, "PATCH", &uri, Some(bad.clone()), &admin).await;
        assert_eq!(
            r.status.as_u16() / 100,
            4,
            "{bad} -> {} {}",
            r.status,
            r.text
        );
    }
    let snap = st.db.latest_route_snapshot().await.unwrap().unwrap();
    assert_eq!(snap.version, version, "a refused update must not publish");

    // Viewers cannot change settings, and non-members cannot see them.
    let patch = Some(json!({"maintenance": false}));
    let r = api(&st, "PATCH", &uri, patch, &viewer).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    let member = st
        .db
        .get_user_by_username("watcher")
        .await
        .unwrap()
        .unwrap();
    for p in st.db.list_projects().await.unwrap() {
        st.db
            .set_project_member(&p.id, &member.id, "viewer")
            .await
            .unwrap();
    }
    let r = api(
        &st,
        "PATCH",
        &uri,
        Some(json!({"maintenance": false})),
        &viewer,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);

    // Partial update keeps the policy; max_body_bytes 0 returns to default.
    let r = api(
        &st,
        "PATCH",
        &uri,
        Some(json!({"maintenance": false, "max_body_bytes": 0})),
        &admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["data"]["policy"]["rate_limit"]["burst"], 40);
    assert_eq!(r.json["data"]["max_body_bytes"], Value::Null);

    // Dashboard: the page shows the stored values; the form replaces them.
    let (cookie, csrf) = login(&st, "root").await;
    let page = ui(&st, "GET", &format!("/domains/{did}"), &cookie, None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text.contains("10.0.0.0/8"), "{}", page.text);
    assert!(page.text.contains("x-tenant: shop"));
    assert!(page.text.contains("Save and apply"));
    let form = format!(
        "_csrf={}&websocket_enabled=1&priority=0&max_body_mb=8&rate_rps=5&rate_burst=&ip_allow=&ip_deny={}&request_set=&request_remove=&response_set={}&response_remove={}",
        enc(&csrf),
        enc("192.0.2.0/24\n198.51.100.7"),
        enc("X-Frame-Options: DENY"),
        enc("X-Powered-By"),
    );
    let r = ui(
        &st,
        "POST",
        &format!("/domains/{did}/settings"),
        &cookie,
        Some(form),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(
        r.location.as_deref(),
        Some(format!("/domains/{did}").as_str())
    );
    let dom = st.db.get_domain(&did).await.unwrap().unwrap();
    assert!(!dom.maintenance);
    assert_eq!(dom.max_body_bytes, Some(8 * 1024 * 1024));
    let rl = dom.policy.rate_limit.unwrap();
    assert_eq!((rl.requests_per_second, rl.burst), (5, 10));
    assert!(dom.policy.ip_allow.is_empty());
    assert_eq!(dom.policy.ip_deny, vec!["192.0.2.0/24", "198.51.100.7/32"]);
    assert_eq!(dom.policy.response_headers.set[0].name, "x-frame-options");
    assert_eq!(dom.policy.response_headers.remove, vec!["x-powered-by"]);
    assert!(dom.policy.request_headers.is_empty());

    // A bad form value is reported and nothing is stored.
    let form = format!(
        "_csrf={}&websocket_enabled=1&ip_allow={}",
        enc(&csrf),
        enc("nope")
    );
    let r = ui(
        &st,
        "POST",
        &format!("/domains/{did}/settings"),
        &cookie,
        Some(form),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let dom = st.db.get_domain(&did).await.unwrap().unwrap();
    assert_eq!(dom.policy.ip_deny.len(), 2);

    // Viewers see the page read-only.
    let vtoken = "watcher";
    let (vcookie, _) = login(&st, vtoken).await;
    let page = ui(&st, "GET", &format!("/domains/{did}"), &vcookie, None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.text.contains("Save and apply"));
}
