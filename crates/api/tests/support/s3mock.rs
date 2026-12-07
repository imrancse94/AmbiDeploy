//! In-process stand-in for an S3-compatible object store: path-style
//! PUT/GET/DELETE and multipart upload, in memory. It checks that requests
//! carry a SigV4 presigned signature but does not verify it (that needs the
//! provider's secret); signing itself is covered by rusty-s3's own tests.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};

/// Uploaded parts by (upload id/key, part number).
type Parts = HashMap<(String, u32), Vec<u8>>;

#[derive(Clone, Default)]
pub struct Store {
    pub objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    parts: Arc<Mutex<Parts>>,
    pub multipart_completed: Arc<Mutex<u32>>,
}

pub async fn start() -> (String, Store) {
    let store = Store::default();
    let app = axum::Router::new()
        .fallback(handle)
        .with_state(store.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), store)
}

fn query(req: &Request) -> HashMap<String, String> {
    req.uri()
        .query()
        .unwrap_or("")
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn xml_error(code: StatusCode, c: &str) -> Response {
    (
        code,
        format!("<Error><Code>{c}</Code><Message>{c}</Message></Error>"),
    )
        .into_response()
}

async fn handle(State(st): State<Store>, req: Request) -> Response {
    let q = query(&req);
    if !q.contains_key("X-Amz-Signature") || !q.contains_key("X-Amz-Credential") {
        return xml_error(StatusCode::FORBIDDEN, "AccessDenied");
    }
    let key = req.uri().path().trim_start_matches('/').to_string();
    let method = req.method().clone();
    let body: Bytes = axum::body::to_bytes(req.into_body(), 512 * 1024 * 1024)
        .await
        .unwrap_or_default();
    match method {
        Method::PUT => {
            if let (Some(n), Some(u)) = (q.get("partNumber"), q.get("uploadId")) {
                let n: u32 = n.parse().unwrap();
                st.parts
                    .lock()
                    .unwrap()
                    .insert((format!("{u}/{key}"), n), body.to_vec());
                return (
                    StatusCode::OK,
                    [("etag", format!("\"etag-{n}\""))],
                    "",
                )
                    .into_response();
            }
            st.objects.lock().unwrap().insert(key, body.to_vec());
            StatusCode::OK.into_response()
        }
        Method::GET => match st.objects.lock().unwrap().get(&key) {
            Some(b) => (StatusCode::OK, b.clone()).into_response(),
            None => xml_error(StatusCode::NOT_FOUND, "NoSuchKey"),
        },
        Method::DELETE => {
            st.objects.lock().unwrap().remove(&key);
            StatusCode::NO_CONTENT.into_response()
        }
        Method::POST if q.contains_key("uploads") => (
            StatusCode::OK,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>b</Bucket><Key>{key}</Key><UploadId>up1</UploadId></InitiateMultipartUploadResult>"
            ),
        )
            .into_response(),
        Method::POST if q.contains_key("uploadId") => {
            let u = &q["uploadId"];
            let text = String::from_utf8_lossy(&body).into_owned();
            let mut data = Vec::new();
            let mut n = 0;
            let mut parts = st.parts.lock().unwrap();
            for block in text.split("<Part>").skip(1) {
                n += 1;
                let num: u32 = block
                    .split("<PartNumber>")
                    .nth(1)
                    .and_then(|r| r.split('<').next())
                    .and_then(|v| v.parse().ok())
                    .unwrap();
                assert_eq!(num, n, "parts must be listed in order");
                assert!(block.contains(&format!("etag-{num}")), "ETag of part {num}");
                match parts.remove(&(format!("{u}/{key}"), num)) {
                    Some(p) => data.extend(p),
                    None => return xml_error(StatusCode::BAD_REQUEST, "InvalidPart"),
                }
            }
            st.objects.lock().unwrap().insert(key, data);
            *st.multipart_completed.lock().unwrap() += 1;
            (StatusCode::OK, "<CompleteMultipartUploadResult/>").into_response()
        }
        _ => xml_error(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed"),
    }
}
