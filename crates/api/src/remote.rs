//! Off-server backup copies in S3-compatible object storage (AWS S3,
//! Cloudflare R2, Backblaze B2, MinIO, …).
//!
//! Requests are signed with AWS Signature V4 presigned URLs (`rusty-s3`)
//! and sent with the same rustls HTTP client stack as the ACME code. Files
//! are already encrypted before upload; the storage provider never sees
//! plaintext. Large files use multipart upload with bounded part buffers.

use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use ambideploy_database::backups::NewDestination;
use ambideploy_database::{Backup, BackupDestination};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::service::audit;
use crate::state::AppState;

type Https = hyper_rustls::HttpsConnector<HttpConnector>;
type Body = BoxBody<Bytes, std::io::Error>;

/// Files up to this size are uploaded with one PUT.
const SINGLE_PUT_MAX: u64 = 64 * 1024 * 1024;
/// Multipart part size (S3 minimum is 5 MiB; at most 10,000 parts).
const PART_SIZE: usize = 16 * 1024 * 1024;
const SIGN_TTL: Duration = Duration::from_secs(3600);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1800);

pub struct S3 {
    bucket: Bucket,
    creds: Credentials,
    prefix: String,
    client: Client<Https, Body>,
    single_put_max: u64,
    part_size: usize,
}

fn io(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl S3 {
    pub fn new(
        endpoint: &str,
        region: &str,
        bucket: &str,
        prefix: &str,
        access_key: &str,
        secret_key: &str,
        path_style: bool,
    ) -> Result<Self, String> {
        let url = url::Url::parse(endpoint).map_err(|e| format!("endpoint: {e}"))?;
        let style = if path_style {
            UrlStyle::Path
        } else {
            UrlStyle::VirtualHost
        };
        let bucket = Bucket::new(url, style, bucket.to_string(), region.to_string())
            .map_err(|e| format!("bucket: {e}"))?;
        ambideploy_acme::install_crypto_provider();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .map_err(|e| format!("cannot load trusted CA roots: {e}"))?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            bucket,
            creds: Credentials::new(access_key, secret_key),
            prefix: prefix.trim_matches('/').to_string(),
            client: Client::builder(TokioExecutor::new()).build(connector),
            single_put_max: SINGLE_PUT_MAX,
            part_size: PART_SIZE,
        })
    }

    /// Override the multipart thresholds (tests; S3 requires parts of at
    /// least 5 MiB except the last).
    pub fn with_limits(mut self, single_put_max: u64, part_size: usize) -> Self {
        self.single_put_max = single_put_max;
        self.part_size = part_size.max(1);
        self
    }

    pub fn from_destination(state: &AppState, d: &BackupDestination) -> ApiResult<Self> {
        let secret = state
            .secrets
            .decrypt_string(&d.secret_enc, &format!("backup-destination:{}", d.id))
            .map_err(|e| ApiError::Internal(format!("destination secret: {e}")))?;
        Self::new(
            &d.endpoint,
            &d.region,
            &d.bucket,
            &d.prefix,
            &d.access_key,
            &secret,
            d.path_style,
        )
        .map_err(ApiError::BadRequest)
    }

    pub fn key(&self, rel: &str) -> String {
        if self.prefix.is_empty() {
            rel.to_string()
        } else {
            format!("{}/{rel}", self.prefix)
        }
    }

    async fn send(
        &self,
        method: &str,
        url: url::Url,
        body: Body,
        len: Option<u64>,
    ) -> Result<(u16, hyper::HeaderMap, hyper::body::Incoming), String> {
        let mut req = hyper::Request::builder().method(method).uri(url.as_str());
        if let Some(l) = len {
            req = req.header("content-length", l);
        }
        let req = req.body(body).map_err(io)?;
        let resp = tokio::time::timeout(REQUEST_TIMEOUT, self.client.request(req))
            .await
            .map_err(|_| "storage request timed out".to_string())?
            .map_err(|e| format!("storage request failed: {e}"))?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        Ok((status, headers, resp.into_body()))
    }

    async fn send_small(
        &self,
        method: &str,
        url: url::Url,
        body: Bytes,
    ) -> Result<(u16, hyper::HeaderMap, String), String> {
        let len = body.len() as u64;
        let (status, headers, b) = self.send(method, url, full(body), Some(len)).await?;
        let text = read_text(b).await;
        Ok((status, headers, text))
    }

    /// Upload a local file to `key`.
    pub async fn put_file(&self, key: &str, path: &Path) -> Result<(), String> {
        let len = tokio::fs::metadata(path).await.map_err(io)?.len();
        if len <= self.single_put_max {
            let f = tokio::fs::File::open(path).await.map_err(io)?;
            let url = self
                .bucket
                .put_object(Some(&self.creds), key)
                .sign(SIGN_TTL);
            let (status, _, b) = self.send("PUT", url, file_body(f), Some(len)).await?;
            let text = read_text(b).await;
            return check(status, &text, "upload");
        }
        let url = self
            .bucket
            .create_multipart_upload(Some(&self.creds), key)
            .sign(SIGN_TTL);
        let (status, _, text) = self.send_small("POST", url, Bytes::new()).await?;
        check(status, &text, "start multipart upload")?;
        let created = rusty_s3::actions::CreateMultipartUpload::parse_response(&text)
            .map_err(|e| format!("multipart response: {e}"))?;
        let upload_id = created.upload_id().to_string();
        let r = self.upload_parts(key, &upload_id, path).await;
        if r.is_err() {
            let url = self
                .bucket
                .abort_multipart_upload(Some(&self.creds), key, &upload_id)
                .sign(SIGN_TTL);
            let _ = self.send_small("DELETE", url, Bytes::new()).await;
        }
        r
    }

    async fn upload_parts(&self, key: &str, upload_id: &str, path: &Path) -> Result<(), String> {
        let mut f = tokio::fs::File::open(path).await.map_err(io)?;
        let mut etags: Vec<String> = Vec::new();
        let mut part: u16 = 1;
        loop {
            let mut buf = Vec::with_capacity(self.part_size);
            while buf.len() < self.part_size {
                let mut chunk = vec![0u8; (self.part_size - buf.len()).min(1024 * 1024)];
                let n = f.read(&mut chunk).await.map_err(io)?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            if buf.is_empty() {
                break;
            }
            if part == 10_000 {
                return Err("file too large for multipart upload".into());
            }
            let url = self
                .bucket
                .upload_part(Some(&self.creds), key, part, upload_id)
                .sign(SIGN_TTL);
            let (status, headers, text) = self.send_small("PUT", url, Bytes::from(buf)).await?;
            check(status, &text, "upload part")?;
            let etag = headers
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .ok_or("storage returned no ETag for a part")?
                .to_string();
            etags.push(etag);
            part += 1;
        }
        let action = self.bucket.complete_multipart_upload(
            Some(&self.creds),
            key,
            upload_id,
            etags.iter().map(String::as_str),
        );
        let url = action.sign(SIGN_TTL);
        let body = action.body();
        let (status, _, text) = self.send_small("POST", url, Bytes::from(body)).await?;
        // S3 may report a failed completion with status 200 and an Error body.
        if text.contains("<Error>") {
            return Err(format!("complete multipart upload: {}", snippet(&text)));
        }
        check(status, &text, "complete multipart upload")
    }

    /// Download `key` into a new file at `dest` (written as `.part`, then
    /// renamed).
    pub async fn get_to_file(&self, key: &str, dest: &Path) -> Result<(), String> {
        let url = self
            .bucket
            .get_object(Some(&self.creds), key)
            .sign(SIGN_TTL);
        let (status, _, mut body) = self.send("GET", url, full(Bytes::new()), None).await?;
        if !(200..300).contains(&status) {
            let text = read_text(body).await;
            return Err(format!("download failed ({status}): {}", snippet(&text)));
        }
        let part = dest.with_extension("download.part");
        let mut f = tokio::fs::File::create(&part).await.map_err(io)?;
        let r = async {
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(io)?;
                if let Ok(d) = frame.into_data() {
                    f.write_all(&d).await.map_err(io)?;
                }
            }
            f.sync_all().await.map_err(io)?;
            tokio::fs::rename(&part, dest).await.map_err(io)
        }
        .await;
        if r.is_err() {
            let _ = tokio::fs::remove_file(&part).await;
        }
        r
    }

    pub async fn delete(&self, key: &str) -> Result<(), String> {
        let url = self
            .bucket
            .delete_object(Some(&self.creds), key)
            .sign(SIGN_TTL);
        let (status, _, text) = self.send_small("DELETE", url, Bytes::new()).await?;
        if status == 404 {
            return Ok(());
        }
        check(status, &text, "delete")
    }

    /// Write, read back and delete a small probe object.
    pub async fn probe(&self) -> Result<(), String> {
        let key = self.key(&format!(
            ".ambideploy-probe-{}",
            ambideploy_database::new_id()
        ));
        let url = self
            .bucket
            .put_object(Some(&self.creds), &key)
            .sign(SIGN_TTL);
        let (status, _, text) = self
            .send_small("PUT", url, Bytes::from_static(b"ambideploy"))
            .await?;
        check(status, &text, "write test object")?;
        let url = self
            .bucket
            .get_object(Some(&self.creds), &key)
            .sign(SIGN_TTL);
        let (status, _, text) = self.send_small("GET", url, Bytes::new()).await?;
        check(status, &text, "read test object")?;
        if text != "ambideploy" {
            return Err("the storage returned different content than was written".into());
        }
        self.delete(&key).await
    }
}

fn full(b: Bytes) -> Body {
    Full::new(b).map_err(|never| match never {}).boxed()
}

fn file_body(f: tokio::fs::File) -> Body {
    let stream = futures_util::stream::unfold(f, |mut f| async move {
        let mut buf = vec![0u8; 256 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(hyper::body::Frame::data(Bytes::from(buf))), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });
    http_body_util::StreamBody::new(stream).boxed()
}

async fn read_text(b: hyper::body::Incoming) -> String {
    Limited::new(b, 64 * 1024)
        .collect()
        .await
        .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned())
        .unwrap_or_default()
}

fn snippet(text: &str) -> String {
    // S3 errors are XML: <Code>…</Code><Message>…</Message>
    let pick = |tag: &str| {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let s = text.find(&open)? + open.len();
        let e = text[s..].find(&close)? + s;
        Some(text[s..e].to_string())
    };
    match (pick("Code"), pick("Message")) {
        (Some(c), Some(m)) => format!("{c}: {m}"),
        (Some(c), None) => c,
        _ => text.chars().take(200).collect(),
    }
}

fn check(status: u16, text: &str, what: &str) -> Result<(), String> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("{what} failed ({status}): {}", snippet(text)))
    }
}

// ------------------------------------------------------------- backups

/// Upload a finished backup to its destination, if it has one.
pub fn upload_in_background(state: &AppState, backup_id: &str) {
    let (st, id) = (state.clone(), backup_id.to_string());
    tokio::spawn(async move {
        if let Err(e) = upload(&st, &id).await {
            tracing::warn!(backup = %id, error = %e, "offsite upload failed");
        }
    });
}

pub async fn upload(state: &AppState, backup_id: &str) -> ApiResult<()> {
    let b = state
        .db
        .get_backup(backup_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (Some(dest_id), Some(rel)) = (&b.destination_id, &b.file_name) else {
        return Ok(());
    };
    let Some(dest) = state.db.get_backup_destination(dest_id).await? else {
        return Ok(());
    };
    let s3 = S3::from_destination(state, &dest)?;
    let key = s3.key(rel);
    let path = crate::backup::file_path(&state.cfg.backups_dir(), rel)?;
    match s3.put_file(&key, &path).await {
        Ok(()) => {
            state
                .db
                .set_backup_remote(&b.id, Some(&key), "uploaded", None)
                .await?;
            Ok(())
        }
        Err(e) => {
            let msg = format!("offsite upload to {}: {e}", dest.name);
            state
                .db
                .set_backup_remote(&b.id, None, "failed", Some(&msg))
                .await?;
            Err(ApiError::Unavailable(msg))
        }
    }
}

/// Delete the remote copy. Failures are logged, not returned, so an
/// unreachable bucket never blocks local retention.
pub async fn delete_remote(state: &AppState, b: &Backup) -> ApiResult<()> {
    let (Some(dest_id), Some(key)) = (&b.destination_id, &b.remote_key) else {
        return Ok(());
    };
    let Some(dest) = state.db.get_backup_destination(dest_id).await? else {
        return Ok(());
    };
    match S3::from_destination(state, &dest) {
        Ok(s3) => {
            if let Err(e) = s3.delete(key).await {
                tracing::warn!(backup = %b.id, key, error = %e, "remote backup not deleted");
            }
        }
        Err(e) => tracing::warn!(backup = %b.id, error = %e, "remote backup not deleted"),
    }
    Ok(())
}

/// Download the remote copy of a backup whose local file is gone.
pub async fn fetch(state: &AppState, b: &Backup, dest: &Path) -> ApiResult<()> {
    let (Some(dest_id), Some(key)) = (&b.destination_id, &b.remote_key) else {
        return Err(ApiError::Conflict(
            "the backup file is no longer on this server and has no offsite copy".into(),
        ));
    };
    let d = state
        .db
        .get_backup_destination(dest_id)
        .await?
        .ok_or_else(|| ApiError::Conflict("the backup destination was deleted".into()))?;
    let s3 = S3::from_destination(state, &d)?;
    if let Some(dir) = dest.parent() {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;
    }
    s3.get_to_file(key, dest)
        .await
        .map_err(|e| ApiError::Unavailable(format!("download from {}: {e}", d.name)))
}

// ------------------------------------------------------------ settings

#[derive(Debug, Deserialize)]
pub struct DestinationInput {
    pub name: String,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default = "yes")]
    pub path_style: bool,
}

fn yes() -> bool {
    true
}

fn validate(i: &DestinationInput) -> ApiResult<()> {
    let bad = |m: &str| Err(ApiError::BadRequest(m.into()));
    let name = i.name.trim();
    if name.is_empty() || name.len() > 64 || name.bytes().any(|b| b.is_ascii_control()) {
        return bad("name must be 1-64 characters");
    }
    let url = url::Url::parse(i.endpoint.trim())
        .map_err(|_| ApiError::BadRequest("endpoint must be a URL".into()))?;
    let host = url.host_str().unwrap_or_default();
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return bad("endpoint must use https (http only for a storage server on this host)"),
    }
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() {
        return bad("endpoint must not contain credentials or a query");
    }
    let b = i.bucket.trim();
    if !(3..=63).contains(&b.len())
        || !b
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
    {
        return bad("bucket names are 3-63 lowercase letters, digits, '.' and '-'");
    }
    let r = i.region.trim();
    if r.is_empty() || r.len() > 32 || !r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        return bad("region is letters, digits and '-' (for example us-east-1 or auto)");
    }
    let p = i.prefix.trim().trim_matches('/');
    if p.len() > 200
        || p.split('/').any(|s| s == ".." || s == ".")
        || !p
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'_' | b'-' | b'.'))
    {
        return bad("prefix may contain letters, digits, '/', '_', '-' and '.'");
    }
    for (v, what) in [(&i.access_key, "access key"), (&i.secret_key, "secret key")] {
        let v = v.trim();
        if v.is_empty()
            || v.len() > 256
            || v.bytes()
                .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
        {
            return Err(ApiError::BadRequest(format!("{what} is invalid")));
        }
    }
    Ok(())
}

/// Validate, check the credentials with a probe object and store.
pub async fn create_destination(
    state: &AppState,
    u: &AuthUser,
    i: DestinationInput,
) -> ApiResult<BackupDestination> {
    u.require_admin()?;
    validate(&i)?;
    let s3 = S3::new(
        i.endpoint.trim(),
        i.region.trim(),
        i.bucket.trim(),
        i.prefix.trim(),
        i.access_key.trim(),
        i.secret_key.trim(),
        i.path_style,
    )
    .map_err(ApiError::BadRequest)?;
    s3.probe()
        .await
        .map_err(|e| ApiError::BadRequest(format!("storage check failed: {e}")))?;
    let id = ambideploy_database::new_id();
    let secret_enc = state
        .secrets
        .encrypt(
            i.secret_key.trim().as_bytes(),
            &format!("backup-destination:{id}"),
        )
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let d = state
        .db
        .insert_backup_destination(&NewDestination {
            id,
            name: i.name.trim().into(),
            endpoint: i.endpoint.trim().trim_end_matches('/').into(),
            region: i.region.trim().into(),
            bucket: i.bucket.trim().into(),
            prefix: i.prefix.trim().trim_matches('/').into(),
            access_key: i.access_key.trim().into(),
            secret_enc,
            path_style: i.path_style,
        })
        .await?;
    audit(state, u, "backup_destination.create", &d.name).await;
    Ok(d)
}

pub async fn delete_destination(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    u.require_admin()?;
    state.db.delete_backup_destination(id).await?;
    audit(state, u, "backup_destination.delete", id).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> DestinationInput {
        DestinationInput {
            name: "offsite".into(),
            endpoint: "https://s3.eu-central-1.amazonaws.com".into(),
            region: "eu-central-1".into(),
            bucket: "my-backups".into(),
            prefix: "ambideploy/server1".into(),
            access_key: "AKIAEXAMPLE".into(),
            secret_key: "secret".into(),
            path_style: false,
        }
    }

    #[test]
    fn destination_validation() {
        validate(&input()).unwrap();
        let cases: [fn(&mut DestinationInput); 9] = [
            |i| i.endpoint = "http://s3.example.com".into(),
            |i| i.endpoint = "https://user:pw@s3.example.com".into(),
            |i| i.endpoint = "ftp://x".into(),
            |i| i.bucket = "UPPER".into(),
            |i| i.bucket = "ab".into(),
            |i| i.region = "eu central".into(),
            |i| i.prefix = "a/../b".into(),
            |i| i.access_key = "has space".into(),
            |i| i.secret_key = String::new(),
        ];
        for (n, f) in cases.iter().enumerate() {
            let mut i = input();
            f(&mut i);
            assert!(validate(&i).is_err(), "case {n}");
        }
        let mut i = input();
        i.endpoint = "http://127.0.0.1:9000".into();
        validate(&i).unwrap();
    }

    #[test]
    fn keys_and_errors() {
        let s3 = S3::new(
            "https://s3.example.com",
            "us-east-1",
            "bkt",
            "/a/b/",
            "k",
            "s",
            true,
        )
        .unwrap();
        assert_eq!(s3.key("databases/x/1.ambibak"), "a/b/databases/x/1.ambibak");
        assert_eq!(
            snippet("<Error><Code>AccessDenied</Code><Message>no</Message></Error>"),
            "AccessDenied: no"
        );
    }
}
