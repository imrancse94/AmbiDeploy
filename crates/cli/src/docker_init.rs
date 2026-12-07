//! `ambideploy docker-init`: one-shot initialisation for the Docker Compose
//! installation. Runs as root in a short-lived container before the services
//! start. It creates the secrets once (never overwriting existing ones) and
//! hands each service only the secret it needs:
//!
//! - core volume:   master.key, worker.token, proxy.token (owned by core)
//! - worker volume: worker.token only
//! - proxy volume:  proxy.token only
//!
//! The proxy therefore never holds the master key or the worker token.

use std::path::{Path, PathBuf};

use ambideploy_core::config::Config;
use ambideploy_security::write_secret_file;

pub struct Options {
    pub worker_secrets: PathBuf,
    pub proxy_secrets: PathBuf,
    /// uid:gid of the unprivileged services (core, proxy).
    pub service_uid: u32,
    pub service_gid: u32,
}

pub fn run(cfg: &Config, opts: &Options) -> Result<(), String> {
    let created = crate::secrets::ensure(cfg)?;
    for c in &created {
        println!("created {c}");
    }
    let owner = (Some(opts.service_uid), Some(opts.service_gid));
    // Core owns its data, secrets and backups.
    for dir in [cfg.secrets_dir(), cfg.data_dir(), cfg.backups_dir()] {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        chown_tree(&dir, owner)?;
    }
    export(
        &cfg.worker_token_path(),
        &opts.worker_secrets,
        // The worker runs as root (it holds the Docker socket anyway).
        (Some(0), Some(0)),
    )?;
    export(&cfg.proxy_token_path(), &opts.proxy_secrets, owner)?;
    println!("secrets ready");
    Ok(())
}

/// Copy one secret file into a service's own secrets volume when it is
/// missing or differs.
fn export(src: &Path, dest_dir: &Path, owner: (Option<u32>, Option<u32>)) -> Result<(), String> {
    let name = src.file_name().ok_or("bad secret path")?;
    let dest = dest_dir.join(name);
    let bytes = std::fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
    if std::fs::read(&dest).ok().as_deref() != Some(bytes.as_slice()) {
        std::fs::create_dir_all(dest_dir).map_err(|e| format!("{}: {e}", dest_dir.display()))?;
        write_secret_file(&dest, &bytes).map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    chown(dest_dir, owner)?;
    chown(&dest, owner)
}

fn chown_tree(dir: &Path, owner: (Option<u32>, Option<u32>)) -> Result<(), String> {
    chown(dir, owner)?;
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = entry.map_err(|e| e.to_string())?.path();
        if p.is_dir() {
            chown_tree(&p, owner)?;
        } else {
            chown(&p, owner)?;
        }
    }
    Ok(())
}

fn chown(p: &Path, (uid, gid): (Option<u32>, Option<u32>)) -> Result<(), String> {
    #[cfg(unix)]
    {
        std::os::unix::fs::lchown(p, uid, gid).map_err(|e| format!("chown {}: {e}", p.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (p, uid, gid);
        Ok(())
    }
}
