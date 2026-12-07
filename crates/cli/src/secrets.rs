//! Generation and loading of the secret files under `<base>/secrets`.

use std::path::Path;

use ambideploy_core::config::Config;
use ambideploy_security::{SecretBox, random_token, write_secret_file};

/// Create any missing secret file. Existing files are never overwritten.
/// Returns the list of files created.
pub fn ensure(cfg: &Config) -> Result<Vec<String>, String> {
    let mut created = Vec::new();
    let dir = cfg.secrets_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750));
    }
    let key = cfg.master_key_path();
    if !key.exists() {
        write_secret_file(&key, &SecretBox::generate_key()).map_err(|e| e.to_string())?;
        created.push(key.display().to_string());
    }
    for p in [cfg.worker_token_path(), cfg.proxy_token_path()] {
        if !p.exists() {
            write_secret_file(&p, random_token(32).as_bytes()).map_err(|e| e.to_string())?;
            created.push(p.display().to_string());
        }
    }
    Ok(created)
}

pub fn read_token(path: &Path) -> Result<String, String> {
    let t = ambideploy_core::ipc::read_token(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if t.len() < 32 {
        return Err(format!("{} does not contain a valid token", path.display()));
    }
    Ok(t)
}
