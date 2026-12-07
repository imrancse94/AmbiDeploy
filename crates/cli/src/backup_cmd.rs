//! `ambideploy backup` and `ambideploy restore`: control-plane backups
//! made and restored on the server itself (disaster recovery).
//!
//! Backups are encrypted with the installation master key, or with a
//! passphrase; passphrase backups also carry the master key, so they can
//! rebuild an installation on a new server.

use std::path::{Path, PathBuf};

use ambideploy_api::backup::{
    CP_CONFIG_ENTRY, CP_DB_ENTRY, CP_KEY_ENTRY, control_plane_header,
    extract_control_plane_archive, write_control_plane_archive,
};
use ambideploy_core::config::Config;
use ambideploy_security::SecretBox;
use ambideploy_security::backup::BackupSecret;

const PASSPHRASE_ENV: &str = "AMBIDEPLOY_BACKUP_PASSPHRASE";

fn passphrase(file: Option<&Path>) -> Result<Option<String>, String> {
    let p = match file {
        Some(f) => Some(
            std::fs::read_to_string(f)
                .map_err(|e| format!("{}: {e}", f.display()))?
                .trim_end_matches(['\r', '\n'])
                .to_string(),
        ),
        None => std::env::var(PASSPHRASE_ENV).ok(),
    };
    if let Some(p) = &p
        && p.len() < 12
    {
        return Err("the backup passphrase must be at least 12 characters".into());
    }
    Ok(p)
}

fn master(cfg: &Config) -> Result<SecretBox, String> {
    SecretBox::load(&cfg.master_key_path()).map_err(|e| {
        format!(
            "cannot read the master key {}: {e}",
            cfg.master_key_path().display()
        )
    })
}

fn now() -> i64 {
    ambideploy_database::now()
}

fn rt() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

/// Write a control-plane backup to `output` (default: current directory).
pub fn backup(
    cfg: &Config,
    output: Option<PathBuf>,
    pass_file: Option<&Path>,
) -> Result<(), String> {
    let pass = passphrase(pass_file)?;
    let key_bytes;
    let (secret, with_key) = match &pass {
        Some(p) => {
            key_bytes = std::fs::read(cfg.master_key_path())
                .map_err(|e| format!("cannot read the master key: {e}"))?;
            (BackupSecret::Passphrase(p.clone()), true)
        }
        None => {
            key_bytes = Vec::new();
            (master(cfg)?.backup_secret(), false)
        }
    };
    let ts = now();
    let out = output
        .unwrap_or_else(|| PathBuf::from(format!("ambideploy-control-plane-{ts}.tar.gz.ambibak")));
    if out.exists() {
        return Err(format!("{} already exists", out.display()));
    }
    let snap = cfg
        .data_dir()
        .join(format!(".cli-snapshot-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&snap);
    rt()?.block_on(async {
        let db = ambideploy_database::Db::open(&cfg.database_path())
            .await
            .map_err(|e| e.to_string())?;
        db.snapshot_to(&snap).await.map_err(|e| e.to_string())
    })?;
    let id = ambideploy_database::new_id();
    let header = control_plane_header(&id, ts, with_key);
    let r = write_control_plane_archive(
        &out,
        &secret,
        &header,
        &snap,
        &cfg.to_toml(),
        with_key.then_some(key_bytes.as_slice()),
    );
    let _ = std::fs::remove_file(&snap);
    let (size, sha) = r.map_err(|e| {
        let _ = std::fs::remove_file(&out);
        format!("backup failed: {e}")
    })?;
    println!("Backup written: {} ({size} bytes)", out.display());
    println!("SHA-256: {sha}");
    if with_key {
        println!("It includes the master key and is protected by your passphrase.");
        println!("Keep the passphrase safe: the backup cannot be restored without it.");
    } else {
        println!(
            "It is encrypted with this server's master key ({}).",
            cfg.master_key_path().display()
        );
        println!("To restore on a new server you also need a copy of that key,");
        println!("or make a portable backup with --passphrase-file.");
    }
    Ok(())
}

fn core_running(cfg: &Config) -> bool {
    std::net::TcpStream::connect_timeout(&cfg.core.listen, std::time::Duration::from_secs(1))
        .is_ok()
}

#[cfg(unix)]
fn copy_owner(from: &Path, to: &Path) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = std::fs::metadata(from) {
        let _ = std::os::unix::fs::chown(to, Some(m.uid()), Some(m.gid()));
    }
}
#[cfg(not(unix))]
fn copy_owner(_: &Path, _: &Path) {}

/// Restore a control-plane backup. The control plane must be stopped.
/// The current database (and master key, if replaced) are kept beside the
/// restored files.
pub fn restore(
    cfg: &Config,
    file: &Path,
    pass_file: Option<&Path>,
    dry_run: bool,
) -> Result<(), String> {
    let (header, needs_pass) = ambideploy_security::backup::read_header(file)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let header: ambideploy_api::backup::BackupHeader =
        serde_json::from_slice(&header).map_err(|_| "the backup header is invalid".to_string())?;
    println!(
        "Backup: {} of {}, made by AmbiDeploy {} at {}",
        header.kind.replace('_', " "),
        header.source_name,
        header.ambideploy_version,
        ambideploy_dashboard::fmt_time(header.created_at)
    );
    println!("Contents: {}", header.contents.join(", "));
    if header.kind != "control_plane" {
        return Err("database backups are restored from the dashboard or the API".into());
    }
    let secret = if needs_pass {
        BackupSecret::Passphrase(passphrase(pass_file)?.ok_or_else(|| {
            format!("this backup needs its passphrase: --passphrase-file or {PASSPHRASE_ENV}")
        })?)
    } else {
        master(cfg)?.backup_secret()
    };
    if !dry_run && core_running(cfg) {
        return Err(format!(
            "the control plane is running on {}; stop it first (ambideploy stop)",
            cfg.core.listen
        ));
    }

    let ts = now();
    let work = cfg.data_dir().join(format!("restore-{ts}"));
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700));
    }
    let result = (|| {
        let (_, names) = extract_control_plane_archive(file, &secret, &work)?;
        // The snapshot must open and migrate with this version.
        let new_db = work.join(CP_DB_ENTRY);
        let apps = rt()?.block_on(async {
            let db = ambideploy_database::Db::open(&new_db)
                .await
                .map_err(|e| format!("the backed-up database does not open: {e}"))?;
            let n = db
                .list_applications(None)
                .await
                .map_err(|e| e.to_string())?
                .len();
            let d = db
                .list_databases(None)
                .await
                .map_err(|e| e.to_string())?
                .len();
            db.pool.close().await;
            Ok::<_, String>((n, d))
        })?;
        println!(
            "Verified: the backup decrypts and its database opens ({} applications, {} databases).",
            apps.0, apps.1
        );
        if dry_run {
            println!("Dry run: nothing was changed.");
            return Ok(());
        }

        let data = cfg.data_dir();
        let keep = data.join(format!("pre-restore-{ts}"));
        std::fs::create_dir_all(&keep).map_err(|e| e.to_string())?;
        let current = cfg.database_path();
        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{suffix}", current.display()));
            if p.exists() {
                let name = p.file_name().unwrap_or_default().to_owned();
                std::fs::rename(&p, keep.join(name)).map_err(|e| e.to_string())?;
            }
        }
        // Remove WAL files the migration check left beside the new copy.
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", new_db.display()));
        }
        std::fs::rename(&new_db, &current).map_err(|e| e.to_string())?;
        copy_owner(
            &keep.join(current.file_name().unwrap_or_default()),
            &current,
        );
        if !keep.join(current.file_name().unwrap_or_default()).exists() {
            copy_owner(&data, &current);
        }
        println!(
            "Database restored ({}); the previous one is in {}",
            current.display(),
            keep.display()
        );

        if names.iter().any(|n| n == CP_KEY_ENTRY) {
            let key_path = cfg.master_key_path();
            let new_key = std::fs::read(work.join(CP_KEY_ENTRY)).map_err(|e| e.to_string())?;
            SecretBox::from_key(&new_key)
                .map_err(|e| format!("the backed-up master key is invalid: {e}"))?;
            if key_path.exists() {
                std::fs::copy(&key_path, keep.join("master.key")).map_err(|e| e.to_string())?;
            }
            let owner_ref = if key_path.exists() {
                key_path.clone()
            } else {
                cfg.secrets_dir()
            };
            ambideploy_security::write_secret_file(&key_path, &new_key)
                .map_err(|e| e.to_string())?;
            copy_owner(&owner_ref, &key_path);
            println!("Master key restored ({}).", key_path.display());
        }
        if names.iter().any(|n| n == CP_CONFIG_ENTRY) {
            let dest = keep.join("ambideploy.toml.from-backup");
            std::fs::rename(work.join(CP_CONFIG_ENTRY), &dest).map_err(|e| e.to_string())?;
            println!(
                "The backed-up configuration was saved to {} for review;",
                dest.display()
            );
            println!("the current configuration was not changed.");
        }
        println!("Start AmbiDeploy again: ambideploy start");
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_and_restore_roundtrip() {
        let base = std::env::temp_dir().join(format!("ambi-cli-bk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut cfg = Config {
            base_dir: base.clone(),
            ..Config::default()
        };
        // A port nothing listens on: the control plane counts as stopped.
        cfg.core.listen = "127.0.0.1:1".parse().unwrap();
        std::fs::create_dir_all(cfg.data_dir()).unwrap();
        std::fs::create_dir_all(cfg.secrets_dir()).unwrap();
        let key = SecretBox::generate_key();
        ambideploy_security::write_secret_file(&cfg.master_key_path(), &key).unwrap();
        rt().unwrap().block_on(async {
            let db = ambideploy_database::Db::open(&cfg.database_path())
                .await
                .unwrap();
            db.create_project("before", "").await.unwrap();
        });

        let pass = base.join("pass");
        std::fs::write(&pass, "a sufficiently long passphrase\n").unwrap();
        let out_key = base.join("k.ambibak");
        let out_pass = base.join("p.ambibak");
        backup(&cfg, Some(out_key.clone()), None).unwrap();
        backup(&cfg, Some(out_pass.clone()), Some(&pass)).unwrap();
        assert!(
            backup(&cfg, Some(out_key.clone()), None).is_err(),
            "no overwrite"
        );

        // Change state after the backup.
        rt().unwrap().block_on(async {
            let db = ambideploy_database::Db::open(&cfg.database_path())
                .await
                .unwrap();
            db.create_project("after", "").await.unwrap();
            db.pool.close().await;
        });
        restore(&cfg, &out_key, None, true).unwrap();
        restore(&cfg, &out_key, None, false).unwrap();
        let names = |cfg: &Config| {
            rt().unwrap().block_on(async {
                let db = ambideploy_database::Db::open(&cfg.database_path())
                    .await
                    .unwrap();
                let v: Vec<String> = db
                    .list_projects()
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|p| p.name)
                    .collect();
                db.pool.close().await;
                v
            })
        };
        assert_eq!(names(&cfg), vec!["before"]);

        // New server: different master key; the passphrase backup brings
        // the original key back.
        let other = SecretBox::generate_key();
        ambideploy_security::write_secret_file(&cfg.master_key_path(), &other).unwrap();
        assert!(
            restore(&cfg, &out_key, None, true).is_err(),
            "wrong master key"
        );
        assert!(
            restore(&cfg, &out_pass, None, true).is_err(),
            "passphrase required"
        );
        restore(&cfg, &out_pass, Some(&pass), false).unwrap();
        assert_eq!(std::fs::read(cfg.master_key_path()).unwrap(), key);
        assert_eq!(names(&cfg), vec!["before"]);

        // Refuses while the control plane listens.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.core.listen = l.local_addr().unwrap();
        assert!(restore(&cfg, &out_key, None, false).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
