//! Backups: database dumps and control-plane snapshots, encrypted with
//! the installation key (see `ambideploy_security::backup`), verification,
//! restore, retention and scheduling.
//!
//! Every backup is written to `<backups>/<kind dir>/...` as `*.part`,
//! fsynced and renamed only once the source reported success and the
//! authenticated final record is written. Restores verify the whole file
//! (checksum and authentication) before anything reaches the database and
//! take a safety backup of the current data first.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use ambideploy_core::worker_api::frame;
use ambideploy_database::{Backup, ManagedDatabase};
use ambideploy_security::backup::{BackupReader, BackupSecret, BackupWriter};

use crate::auth::AuthUser;
use crate::databases::engine_of;
use crate::error::{ApiError, ApiResult};
use crate::service::audit;
use crate::state::AppState;

pub const FILE_EXT: &str = "ambibak";
/// Lock key and source name of control-plane backups.
const CONTROL_PLANE: &str = "control-plane";
const SETTING_CP_INTERVAL: &str = "backup.control_plane.interval_hours";
const SETTING_CP_RETENTION: &str = "backup.control_plane.retention";
const SETTING_CP_DESTINATION: &str = "backup.control_plane.destination_id";
/// Entries of a control-plane archive.
pub const CP_DB_ENTRY: &str = "ambideploy.db";
pub const CP_CONFIG_ENTRY: &str = "ambideploy.toml";
pub const CP_KEY_ENTRY: &str = "master.key";

/// Unencrypted metadata at the start of each backup file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupHeader {
    pub format: u32,
    pub backup_id: String,
    /// `database` or `control_plane`.
    pub kind: String,
    pub source_id: Option<String>,
    pub source_name: String,
    pub engine: Option<String>,
    pub engine_version: Option<String>,
    /// `gzip` when the plaintext is gzip-compressed by AmbiDeploy.
    pub compression: Option<String>,
    pub created_at: i64,
    pub ambideploy_version: String,
    /// Archive entries (control plane).
    #[serde(default)]
    pub contents: Vec<String>,
}

// ------------------------------------------------------------------ locks

static LOCKS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

/// One backup or restore per source at a time. Released on drop.
pub struct SourceLock(String);

pub fn lock(key: &str) -> ApiResult<SourceLock> {
    let mut g = LOCKS.lock().unwrap_or_else(|p| p.into_inner());
    let set = g.get_or_insert_with(HashSet::new);
    if !set.insert(key.to_string()) {
        return Err(ApiError::Conflict(
            "a backup or restore of this source is already running".into(),
        ));
    }
    Ok(SourceLock(key.to_string()))
}

impl Drop for SourceLock {
    fn drop(&mut self) {
        let mut g = LOCKS.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(set) = g.as_mut() {
            set.remove(&self.0);
        }
    }
}

// ------------------------------------------------------------------ paths

/// Resolve a stored relative file name inside the backups directory.
pub fn file_path(backups_dir: &Path, rel: &str) -> ApiResult<PathBuf> {
    let p = Path::new(rel);
    if rel.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(ApiError::Internal(format!("invalid backup path {rel}")));
    }
    Ok(backups_dir.join(p))
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn short(id: &str) -> String {
    id.chars().filter(|c| *c != '-').take(8).collect()
}

/// Synchronous writer that encrypts into a file and hashes what it writes.
pub struct EncryptedFile {
    file: std::fs::File,
    writer: Option<BackupWriter>,
    hasher: Sha256,
    size: u64,
}

impl EncryptedFile {
    pub fn create(
        path: &Path,
        secret: &BackupSecret,
        header: &BackupHeader,
    ) -> std::io::Result<Self> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        let header = serde_json::to_vec(header).map_err(std::io::Error::other)?;
        let (writer, pre) =
            BackupWriter::new(secret, &header).map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut me = Self {
            file,
            writer: Some(writer),
            hasher: Sha256::new(),
            size: 0,
        };
        me.raw(&pre)?;
        Ok(me)
    }

    fn raw(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.file.write_all(b)?;
        self.hasher.update(b);
        self.size += b.len() as u64;
        Ok(())
    }

    /// Finish and fsync; returns (size, sha256 hex).
    pub fn finish(mut self) -> std::io::Result<(u64, String)> {
        let w = self
            .writer
            .take()
            .ok_or_else(|| std::io::Error::other("already finished"))?;
        let tail = w
            .finish()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.raw(&tail)?;
        self.file.sync_all()?;
        Ok((self.size, hex::encode(self.hasher.clone().finalize())))
    }
}

impl Write for EncryptedFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let ct = self
            .writer
            .as_mut()
            .ok_or_else(|| std::io::Error::other("already finished"))?
            .update(buf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.raw(&ct)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Rename `part` to its final name and fsync the directory.
fn publish(part: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::rename(part, dest)?;
    if let Some(dir) = dest.parent()
        && let Ok(d) = std::fs::File::open(dir)
    {
        let _ = d.sync_all();
    }
    Ok(())
}

// -------------------------------------------------------- database backup

/// Start a backup of a database in the background; returns the row.
pub async fn start_database_backup(
    state: &AppState,
    db: &ManagedDatabase,
    trigger: &str,
    user: Option<&AuthUser>,
) -> ApiResult<Backup> {
    if db.status != "running" {
        return Err(ApiError::Conflict("the database is not running".into()));
    }
    let guard = lock(&db.id)?;
    let row = state
        .db
        .insert_backup(
            "database",
            Some(&db.id),
            &db.name,
            Some(&db.engine),
            trigger,
            db.backup_destination_id.as_deref(),
            user.map(|u| u.user.id.as_str()),
        )
        .await?;
    if let Some(u) = user {
        audit(state, u, "backup.database", &db.id).await;
    }
    let (st, db, r) = (state.clone(), db.clone(), row.clone());
    tokio::spawn(async move {
        let _guard = guard;
        let _ = run_database_backup(&st, &db, &r).await;
    });
    Ok(row)
}

/// Dump the database into the backup file for `row` and record the result.
async fn run_database_backup(
    state: &AppState,
    db: &ManagedDatabase,
    row: &Backup,
) -> ApiResult<Backup> {
    let r = dump_to_file(state, db, row).await;
    match r {
        Ok((rel, size, sha)) => {
            state
                .db
                .finish_backup(&row.id, &rel, size as i64, &sha)
                .await?;
            tracing::info!(database = %db.name, size, "database backup complete");
            crate::remote::upload_in_background(state, &row.id);
            let _ = apply_retention(state, "database", Some(&db.id), db.backup_retention).await;
        }
        Err(e) => {
            tracing::warn!(database = %db.name, error = %e, "database backup failed");
            state.db.fail_backup(&row.id, &e.to_string()).await?;
        }
    }
    state
        .db
        .get_backup(&row.id)
        .await?
        .ok_or(ApiError::NotFound)
}

async fn dump_to_file(
    state: &AppState,
    db: &ManagedDatabase,
    row: &Backup,
) -> ApiResult<(String, u64, String)> {
    let engine = engine_of(db)?;
    let dir = state.cfg.backups_dir().join("databases").join(&db.id);
    ensure_private_dir(&dir).map_err(|e| ApiError::Internal(format!("backup directory: {e}")))?;
    let rel = format!(
        "databases/{}/{}-{}.{}.{FILE_EXT}",
        db.id,
        row.created_at,
        short(&row.id),
        engine.dump_extension()
    );
    let dest = file_path(&state.cfg.backups_dir(), &rel)?;
    let part = dest.with_extension(format!("{FILE_EXT}.part"));
    let header = BackupHeader {
        format: 1,
        backup_id: row.id.clone(),
        kind: "database".into(),
        source_id: Some(db.id.clone()),
        source_name: db.name.clone(),
        engine: Some(db.engine.clone()),
        engine_version: Some(db.version.clone()),
        compression: engine.compress_dump().then(|| "gzip".to_string()),
        created_at: row.created_at,
        ambideploy_version: env!("CARGO_PKG_VERSION").into(),
        contents: Vec::new(),
    };
    let secret = state.secrets.backup_secret();
    let result = async {
        let mut out = EncryptedFile::create(&part, &secret, &header)
            .map_err(|e| ApiError::Internal(format!("backup file: {e}")))?;
        let mut gz = engine
            .compress_dump()
            .then(|| flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        let mut body = state
            .worker
            .dump_database(&db.id)
            .await
            .map_err(|e| ApiError::Unavailable(e.to_string()))?;
        let mut dec = frame::Decoder::default();
        let mut ok = false;
        'read: while let Some(f) = body.frame().await {
            let f = f.map_err(|e| ApiError::Unavailable(format!("dump stream: {e}")))?;
            let Ok(data) = f.into_data() else { continue };
            dec.push(&data);
            while let Some((tag, payload)) = dec
                .next_frame()
                .map_err(|e| ApiError::Unavailable(format!("dump stream: {e}")))?
            {
                match tag {
                    frame::DATA => {
                        let plain = match gz.as_mut() {
                            Some(g) => {
                                g.write_all(&payload)
                                    .map_err(|e| ApiError::Internal(e.to_string()))?;
                                std::mem::take(g.get_mut())
                            }
                            None => payload,
                        };
                        // Small synchronous writes; the file is local.
                        out.write_all(&plain)
                            .map_err(|e| ApiError::Internal(format!("backup file: {e}")))?;
                    }
                    frame::END_OK => {
                        ok = true;
                        break 'read;
                    }
                    _ => {
                        return Err(ApiError::Unavailable(
                            String::from_utf8_lossy(&payload).into_owned(),
                        ));
                    }
                }
            }
        }
        if !ok {
            return Err(ApiError::Unavailable(
                "the dump stream ended before the database finished".into(),
            ));
        }
        if let Some(g) = gz {
            let rest = g.finish().map_err(|e| ApiError::Internal(e.to_string()))?;
            out.write_all(&rest)
                .map_err(|e| ApiError::Internal(format!("backup file: {e}")))?;
        }
        let (size, sha) = out
            .finish()
            .map_err(|e| ApiError::Internal(format!("backup file: {e}")))?;
        publish(&part, &dest).map_err(|e| ApiError::Internal(format!("backup file: {e}")))?;
        Ok((rel.clone(), size, sha))
    }
    .await;
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

// ----------------------------------------------------------- verification

/// Check the file's checksum and decrypt it completely without keeping the
/// plaintext. Returns the header.
pub async fn verify(state: &AppState, b: &Backup) -> ApiResult<BackupHeader> {
    let path = ensure_local(state, b).await?;
    let expected = b.sha256.clone();
    let secret = state.secrets.backup_secret();
    tokio::task::spawn_blocking(move || verify_file(&path, &secret, expected.as_deref()))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
}

pub fn verify_file(
    path: &Path,
    secret: &BackupSecret,
    expected_sha: Option<&str>,
) -> ApiResult<BackupHeader> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)
        .map_err(|e| ApiError::Conflict(format!("backup file unavailable: {e}")))?;
    let mut hasher = Sha256::new();
    let mut reader = BackupReader::new(secret.clone());
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| ApiError::Conflict(format!("backup file unreadable: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        reader
            .push(&buf[..n])
            .map_err(|e| ApiError::Conflict(format!("backup verification failed: {e}")))?;
    }
    let header: BackupHeader = reader
        .header()
        .and_then(|h| serde_json::from_slice(h).ok())
        .ok_or_else(|| ApiError::Conflict("backup header is invalid".into()))?;
    reader
        .finish()
        .map_err(|e| ApiError::Conflict(format!("backup verification failed: {e}")))?;
    if let Some(e) = expected_sha
        && hex::encode(hasher.finalize()) != e
    {
        return Err(ApiError::Conflict(
            "backup checksum does not match the recorded value".into(),
        ));
    }
    Ok(header)
}

fn local_path(state: &AppState, b: &Backup) -> ApiResult<PathBuf> {
    if b.status != "success" {
        return Err(ApiError::Conflict("the backup did not complete".into()));
    }
    let rel = b
        .file_name
        .as_deref()
        .ok_or_else(|| ApiError::Conflict("the backup has no file".into()))?;
    file_path(&state.cfg.backups_dir(), rel)
}

/// Whether the backup can be read: locally or from its offsite copy.
fn available(state: &AppState, b: &Backup) -> ApiResult<()> {
    let p = local_path(state, b)?;
    if p.is_file() || (b.remote_status.as_deref() == Some("uploaded") && b.remote_key.is_some()) {
        Ok(())
    } else {
        Err(ApiError::Conflict(
            "the backup file is no longer on this server and has no offsite copy".into(),
        ))
    }
}

/// The local file, downloaded from the offsite copy first if needed.
async fn ensure_local(state: &AppState, b: &Backup) -> ApiResult<PathBuf> {
    let p = local_path(state, b)?;
    if !p.is_file() {
        if let Some(dir) = p.parent() {
            ensure_private_dir(dir).map_err(|e| ApiError::Internal(e.to_string()))?;
        }
        crate::remote::fetch(state, b, &p).await?;
    }
    Ok(p)
}

// ---------------------------------------------------------------- restore

/// Restore a database backup into its database. Runs in the background;
/// the outcome is recorded on the database (`status_message`) and in the
/// audit log.
pub async fn start_restore(state: &AppState, u: &AuthUser, backup_id: &str) -> ApiResult<()> {
    u.require_admin()?;
    let b = state
        .db
        .get_backup(backup_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if b.kind != "database" {
        return Err(ApiError::BadRequest(
            "control-plane backups are restored with `ambideploy restore`".into(),
        ));
    }
    let db_id = b
        .source_id
        .clone()
        .ok_or_else(|| ApiError::BadRequest("backup has no source".into()))?;
    let db = state
        .db
        .get_database(&db_id)
        .await?
        .ok_or_else(|| ApiError::Conflict("the backed-up database no longer exists".into()))?;
    if b.engine.as_deref() != Some(db.engine.as_str()) {
        return Err(ApiError::Conflict("backup engine does not match".into()));
    }
    if db.status != "running" {
        return Err(ApiError::Conflict(
            "start the database before restoring".into(),
        ));
    }
    available(state, &b)?;
    let guard = lock(&db.id)?;
    audit(state, u, "backup.restore", &b.id).await;
    let st = state.clone();
    let user_id = u.user.id.clone();
    tokio::spawn(async move {
        let _guard = guard;
        let msg = match restore_inner(&st, &db, &b, &user_id).await {
            Ok(()) => format!("restored from the backup of {}", fmt_time(b.created_at)),
            Err(e) => format!("restore failed: {e}"),
        };
        tracing::info!(database = %db.name, %msg, "restore finished");
        let _ = st
            .db
            .set_database_status(&db.id, &db.status, Some(&msg), None, None)
            .await;
        let _ = st
            .db
            .audit(
                Some(&user_id),
                "backup.restore_result",
                Some(&b.id),
                None,
                Some(&msg),
            )
            .await;
    });
    Ok(())
}

async fn restore_inner(
    state: &AppState,
    db: &ManagedDatabase,
    b: &Backup,
    user_id: &str,
) -> ApiResult<()> {
    let header = verify(state, b).await?;
    // Safety copy of the current data, so a wrong restore can be undone.
    let safety = state
        .db
        .insert_backup(
            "database",
            Some(&db.id),
            &db.name,
            Some(&db.engine),
            "pre_restore",
            None,
            Some(user_id),
        )
        .await?;
    let safety = run_database_backup(state, db, &safety).await?;
    if safety.status != "success" {
        return Err(ApiError::Conflict(format!(
            "could not back up the current data first ({}); nothing was restored",
            safety.message.unwrap_or_default()
        )));
    }

    let path = ensure_local(state, b).await?;
    let gzip = header.compression.as_deref() == Some("gzip");
    let secret = state.secrets.backup_secret();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let producer = tokio::spawn(async move {
        let r = stream_plaintext(&path, secret, gzip, &tx).await;
        if let Err(e) = &r {
            let _ = tx.send(Err(std::io::Error::other(e.clone()))).await;
        }
        r
    });
    let body = http_body_util::StreamBody::new(futures_util::stream::unfold(rx, |mut rx| async {
        let item = rx.recv().await?;
        Some((item.map(hyper::body::Frame::data), rx))
    }));
    let res = state.worker.restore_database(&db.id, body).await;
    let produced = producer
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    produced.map_err(ApiError::Internal)?;
    res.map_err(|e| ApiError::Unavailable(e.to_string()))?;
    Ok(())
}

/// Decrypt (and gunzip) a backup file into `tx` as it is read.
async fn stream_plaintext(
    path: &Path,
    secret: BackupSecret,
    gzip: bool,
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> Result<(), String> {
    let mut f = tokio::fs::File::open(path)
        .await
        .map_err(|e| e.to_string())?;
    let mut reader = BackupReader::new(secret);
    let mut gz = gzip.then(|| flate2::write::GzDecoder::new(Vec::new()));
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let plain = reader.push(&buf[..n]).map_err(|e| e.to_string())?;
        let out = match gz.as_mut() {
            Some(g) => {
                g.write_all(&plain).map_err(|e| e.to_string())?;
                std::mem::take(g.get_mut())
            }
            None => plain,
        };
        if !out.is_empty() && tx.send(Ok(Bytes::from(out))).await.is_err() {
            return Err("the restore was interrupted".into());
        }
    }
    reader.finish().map_err(|e| e.to_string())?;
    if let Some(g) = gz {
        let rest = g.finish().map_err(|e| e.to_string())?;
        if !rest.is_empty() && tx.send(Ok(Bytes::from(rest))).await.is_err() {
            return Err("the restore was interrupted".into());
        }
    }
    Ok(())
}

fn fmt_time(t: i64) -> String {
    ambideploy_dashboard::fmt_time(t)
}

// ---------------------------------------------------------- control plane

/// Write a control-plane archive (gzip tar of the SQLite snapshot and the
/// configuration, optionally the master key) as an encrypted backup file.
/// Synchronous; used by the core and by `ambideploy backup`.
pub fn write_control_plane_archive(
    out: &Path,
    secret: &BackupSecret,
    header: &BackupHeader,
    db_snapshot: &Path,
    config_toml: &str,
    master_key: Option<&[u8]>,
) -> std::io::Result<(u64, String)> {
    let file = EncryptedFile::create(out, secret, header)?;
    let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    tar.mode(tar::HeaderMode::Deterministic);
    let mut f = std::fs::File::open(db_snapshot)?;
    tar.append_file(CP_DB_ENTRY, &mut f)?;
    let mut add = |name: &str, data: &[u8]| -> std::io::Result<()> {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o600);
        h.set_cksum();
        tar.append_data(&mut h, name, data)
    };
    add(CP_CONFIG_ENTRY, config_toml.as_bytes())?;
    if let Some(k) = master_key {
        add(CP_KEY_ENTRY, k)?;
    }
    let gz = tar.into_inner()?;
    let file = gz.finish()?;
    file.finish()
}

/// Extract a control-plane archive into `dir`, accepting only the known
/// entries. Returns the names extracted.
pub fn extract_control_plane_archive(
    path: &Path,
    secret: &BackupSecret,
    dir: &Path,
) -> Result<(BackupHeader, Vec<String>), String> {
    use std::io::Read;
    // Decrypt to a temporary gzip file first, so nothing is extracted from
    // a backup that fails authentication at its end.
    let gz_path = dir.join("archive.tar.gz");
    let mut reader = BackupReader::new(secret.clone());
    {
        let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut out = std::fs::File::create(&gz_path).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let plain = reader.push(&buf[..n]).map_err(|e| e.to_string())?;
            out.write_all(&plain).map_err(|e| e.to_string())?;
        }
        out.sync_all().map_err(|e| e.to_string())?;
    }
    let header: BackupHeader = reader
        .header()
        .and_then(|h| serde_json::from_slice(h).ok())
        .ok_or("backup header is invalid")?;
    reader.finish().map_err(|e| e.to_string())?;
    if header.kind != "control_plane" {
        return Err("this is not a control-plane backup".into());
    }
    let mut names = Vec::new();
    let gz =
        flate2::read::GzDecoder::new(std::fs::File::open(&gz_path).map_err(|e| e.to_string())?);
    let mut ar = tar::Archive::new(gz);
    for entry in ar.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let name = entry
            .path()
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        if ![CP_DB_ENTRY, CP_CONFIG_ENTRY, CP_KEY_ENTRY].contains(&name.as_str())
            || !entry.header().entry_type().is_file()
        {
            return Err(format!("unexpected entry in archive: {name}"));
        }
        let dest = dir.join(&name);
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| e.to_string())?;
        std::io::copy(&mut entry, &mut out).map_err(|e| e.to_string())?;
        out.sync_all().map_err(|e| e.to_string())?;
        names.push(name);
    }
    let _ = std::fs::remove_file(&gz_path);
    if !names.iter().any(|n| n == CP_DB_ENTRY) {
        return Err("archive has no database".into());
    }
    Ok((header, names))
}

pub fn control_plane_header(backup_id: &str, created_at: i64, with_key: bool) -> BackupHeader {
    let mut contents = vec![CP_DB_ENTRY.to_string(), CP_CONFIG_ENTRY.to_string()];
    if with_key {
        contents.push(CP_KEY_ENTRY.into());
    }
    BackupHeader {
        format: 1,
        backup_id: backup_id.into(),
        kind: "control_plane".into(),
        source_id: None,
        source_name: "control plane".into(),
        engine: None,
        engine_version: None,
        compression: Some("gzip".into()),
        created_at,
        ambideploy_version: env!("CARGO_PKG_VERSION").into(),
        contents,
    }
}

/// Start a control-plane backup in the background.
pub async fn start_control_plane_backup(
    state: &AppState,
    trigger: &str,
    user: Option<&AuthUser>,
) -> ApiResult<Backup> {
    if let Some(u) = user {
        u.require_admin()?;
    }
    let guard = lock(CONTROL_PLANE)?;
    let dest = state.db.get_setting(SETTING_CP_DESTINATION).await?;
    let row = state
        .db
        .insert_backup(
            "control_plane",
            None,
            "control plane",
            None,
            trigger,
            dest.as_deref(),
            user.map(|u| u.user.id.as_str()),
        )
        .await?;
    if let Some(u) = user {
        audit(state, u, "backup.control_plane", &row.id).await;
    }
    let (st, r) = (state.clone(), row.clone());
    tokio::spawn(async move {
        let _guard = guard;
        match control_plane_backup(&st, &r).await {
            Ok((rel, size, sha)) => {
                let _ = st.db.finish_backup(&r.id, &rel, size as i64, &sha).await;
                crate::remote::upload_in_background(&st, &r.id);
                let keep = cp_settings(&st).await.map(|s| s.retention).unwrap_or(7);
                let _ = apply_retention(&st, "control_plane", None, keep).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "control-plane backup failed");
                let _ = st.db.fail_backup(&r.id, &e.to_string()).await;
            }
        }
    });
    Ok(row)
}

async fn control_plane_backup(state: &AppState, row: &Backup) -> ApiResult<(String, u64, String)> {
    let dir = state.cfg.backups_dir().join(CONTROL_PLANE);
    ensure_private_dir(&dir).map_err(|e| ApiError::Internal(format!("backup directory: {e}")))?;
    let snap = dir.join(format!(".snapshot-{}.db", short(&row.id)));
    let _ = std::fs::remove_file(&snap);
    state.db.snapshot_to(&snap).await?;
    let rel = format!(
        "{CONTROL_PLANE}/{}-{}.tar.gz.{FILE_EXT}",
        row.created_at,
        short(&row.id)
    );
    let dest = file_path(&state.cfg.backups_dir(), &rel)?;
    let part = dest.with_extension(format!("{FILE_EXT}.part"));
    let header = control_plane_header(&row.id, row.created_at, false);
    let secret = state.secrets.backup_secret();
    let config = state.cfg.to_toml();
    let (snap2, part2, dest2) = (snap.clone(), part.clone(), dest.clone());
    let r = tokio::task::spawn_blocking(move || {
        let r = write_control_plane_archive(&part2, &secret, &header, &snap2, &config, None)
            .and_then(|r| publish(&part2, &dest2).map(|_| r));
        let _ = std::fs::remove_file(&snap2);
        r
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;
    match r {
        Ok((size, sha)) => Ok((rel, size, sha)),
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(ApiError::Internal(format!("control-plane backup: {e}")))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlPlaneSettings {
    /// Hours between scheduled control-plane backups; None disables them.
    pub interval_hours: Option<i64>,
    pub retention: i64,
    pub destination_id: Option<String>,
}

pub async fn cp_settings(state: &AppState) -> ApiResult<ControlPlaneSettings> {
    let get = |k| state.db.get_setting(k);
    Ok(ControlPlaneSettings {
        interval_hours: get(SETTING_CP_INTERVAL).await?.and_then(|v| v.parse().ok()),
        retention: get(SETTING_CP_RETENTION)
            .await?
            .and_then(|v| v.parse().ok())
            .unwrap_or(7),
        destination_id: get(SETTING_CP_DESTINATION).await?,
    })
}

pub async fn put_cp_settings(
    state: &AppState,
    u: &AuthUser,
    s: ControlPlaneSettings,
) -> ApiResult<ControlPlaneSettings> {
    u.require_admin()?;
    if s.interval_hours.is_some_and(|h| !(1..=720).contains(&h)) {
        return Err(ApiError::BadRequest(
            "backup interval must be 1-720 hours".into(),
        ));
    }
    if !(1..=365).contains(&s.retention) {
        return Err(ApiError::BadRequest(
            "keep between 1 and 365 backups".into(),
        ));
    }
    let dest = s
        .destination_id
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_string);
    if let Some(d) = &dest {
        state
            .db
            .get_backup_destination(d)
            .await?
            .ok_or_else(|| ApiError::BadRequest("backup destination not found".into()))?;
    }
    match s.interval_hours {
        Some(h) => {
            state
                .db
                .set_setting(SETTING_CP_INTERVAL, &h.to_string())
                .await?
        }
        None => state.db.delete_setting(SETTING_CP_INTERVAL).await?,
    }
    state
        .db
        .set_setting(SETTING_CP_RETENTION, &s.retention.to_string())
        .await?;
    match &dest {
        Some(d) => state.db.set_setting(SETTING_CP_DESTINATION, d).await?,
        None => state.db.delete_setting(SETTING_CP_DESTINATION).await?,
    }
    audit(state, u, "backup.settings", "control_plane").await;
    cp_settings(state).await
}

// -------------------------------------------------------- retention, etc.

/// Delete successful backups of a source beyond the newest `keep` (files,
/// remote copies and rows).
pub async fn apply_retention(
    state: &AppState,
    kind: &str,
    source_id: Option<&str>,
    keep: i64,
) -> ApiResult<usize> {
    let old = state
        .db
        .backups_beyond_retention(kind, source_id, keep)
        .await?;
    let n = old.len();
    for b in old {
        remove_backup(state, &b).await?;
    }
    Ok(n)
}

async fn remove_backup(state: &AppState, b: &Backup) -> ApiResult<()> {
    if let Some(rel) = &b.file_name {
        let p = file_path(&state.cfg.backups_dir(), rel)?;
        match tokio::fs::remove_file(&p).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(ApiError::Internal(format!("remove backup: {e}"))),
        }
    }
    crate::remote::delete_remote(state, b).await?;
    state.db.delete_backup_row(&b.id).await?;
    Ok(())
}

pub async fn delete(state: &AppState, u: &AuthUser, id: &str) -> ApiResult<()> {
    u.require_admin()?;
    let b = state.db.get_backup(id).await?.ok_or(ApiError::NotFound)?;
    if b.status == "running" {
        return Err(ApiError::Conflict("the backup is still running".into()));
    }
    remove_backup(state, &b).await?;
    audit(state, u, "backup.delete", id).await;
    Ok(())
}

/// The encrypted file, for download (administrators). Streams from disk.
pub async fn open_download(
    state: &AppState,
    u: &AuthUser,
    id: &str,
) -> ApiResult<(String, u64, axum::body::Body)> {
    u.require_admin()?;
    let b = state.db.get_backup(id).await?.ok_or(ApiError::NotFound)?;
    let path = ensure_local(state, &b).await?;
    let f = tokio::fs::File::open(&path)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let len = f.metadata().await.map(|m| m.len()).unwrap_or(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("{id}.{FILE_EXT}"));
    let stream = futures_util::stream::unfold(f, |mut f| async move {
        let mut buf = vec![0u8; 64 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, std::io::Error>(Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });
    audit(state, u, "backup.download", id).await;
    Ok((name, len, axum::body::Body::from_stream(stream.boxed())))
}

// --------------------------------------------------------------- scheduler

/// Runs for the life of the core: marks interrupted backups failed, then
/// once a minute starts due scheduled backups, one at a time.
pub async fn scheduler(state: AppState) {
    if let Ok(n) = state.db.fail_interrupted_backups().await
        && n > 0
    {
        tracing::warn!(
            count = n,
            "backups interrupted by a restart were marked failed"
        );
    }
    clean_partial_files(&state.cfg.backups_dir());
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let now = ambideploy_database::now();
        if let Ok(due) = state.db.databases_due_for_backup(now).await {
            for db in due {
                let Ok(guard) = lock(&db.id) else { continue };
                let row = match state
                    .db
                    .insert_backup(
                        "database",
                        Some(&db.id),
                        &db.name,
                        Some(&db.engine),
                        "scheduled",
                        db.backup_destination_id.as_deref(),
                        None,
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let _ = run_database_backup(&state, &db, &row).await;
                drop(guard);
            }
        }
        if let Ok(s) = cp_settings(&state).await
            && let Some(h) = s.interval_hours
        {
            let last = state
                .db
                .list_backups(Some("control_plane"), None, 20)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|b| b.status != "failed")
                .map(|b| b.created_at)
                .max()
                .unwrap_or(0);
            if last <= now - h * 3600 {
                let _ = start_control_plane_backup(&state, "scheduled", None).await;
            }
        }
    }
}

/// Remove `*.part` files left by a crash.
fn clean_partial_files(dir: &Path) {
    fn walk(d: &Path, depth: u32) {
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() && depth < 3 {
                walk(&p, depth + 1);
            } else if p
                .file_name()
                .is_some_and(|n| n.to_string_lossy().ends_with(".part"))
            {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    walk(dir, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_stay_inside_the_backups_directory() {
        let base = Path::new("/b");
        assert_eq!(
            file_path(base, "databases/x/1-a.pgdump.ambibak").unwrap(),
            PathBuf::from("/b/databases/x/1-a.pgdump.ambibak")
        );
        for bad in ["", "../x", "/etc/passwd", "a/../../x", "./a"] {
            assert!(file_path(base, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn locks_are_exclusive_and_released() {
        let a = lock("t-lock-1").unwrap();
        assert!(lock("t-lock-1").is_err());
        let _b = lock("t-lock-2").unwrap();
        drop(a);
        lock("t-lock-1").unwrap();
    }

    #[test]
    fn control_plane_archive_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ambi-cp-{}", ambideploy_database::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let snap = dir.join("snap.db");
        std::fs::write(&snap, vec![42u8; 300_000]).unwrap();
        let secret = BackupSecret::Passphrase("a long enough passphrase".into());
        let header = control_plane_header("bid", 1, true);
        let out = dir.join("cp.ambibak");
        let (size, sha) = write_control_plane_archive(
            &out,
            &secret,
            &header,
            &snap,
            "base_dir = \"/x\"\n",
            Some(&[9u8; 32]),
        )
        .unwrap();
        assert_eq!(size, std::fs::metadata(&out).unwrap().len());
        verify_file(&out, &secret, Some(&sha)).unwrap();
        assert!(verify_file(&out, &secret, Some("00")).is_err());

        let x = dir.join("x");
        std::fs::create_dir_all(&x).unwrap();
        let (h, names) = extract_control_plane_archive(&out, &secret, &x).unwrap();
        assert_eq!(h, header);
        assert_eq!(names, vec![CP_DB_ENTRY, CP_CONFIG_ENTRY, CP_KEY_ENTRY]);
        assert_eq!(
            std::fs::read(x.join(CP_DB_ENTRY)).unwrap(),
            vec![42u8; 300_000]
        );
        assert_eq!(std::fs::read(x.join(CP_KEY_ENTRY)).unwrap(), vec![9u8; 32]);

        // A truncated file extracts nothing.
        let bytes = std::fs::read(&out).unwrap();
        let cut = dir.join("cut.ambibak");
        std::fs::write(&cut, &bytes[..bytes.len() - 10]).unwrap();
        let y = dir.join("y");
        std::fs::create_dir_all(&y).unwrap();
        assert!(extract_control_plane_archive(&cut, &secret, &y).is_err());
        assert!(!y.join(CP_DB_ENTRY).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
