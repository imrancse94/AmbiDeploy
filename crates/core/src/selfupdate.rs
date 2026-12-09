//! Self-update handshake between the control plane and the root update
//! service.
//!
//! Core runs unprivileged and cannot replace binaries or restart systemd
//! units. To update, it writes the wanted release tag to [`request_path`]
//! (inside its own data directory). A root systemd path unit
//! (`ambideploy-update.path`) notices the file and starts
//! `ambideploy update --from-request`, which deletes the request, runs the
//! normal signed update and writes [`status_path`] (in a root-owned
//! directory). Core can only ask for a release: the update itself still
//! verifies the release signature and refuses downgrades.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Config;

/// The systemd path unit that watches for requests. Its presence means the
/// installation can update itself from the dashboard.
pub const PATH_UNIT: &str = "ambideploy-update.path";
pub const SERVICE_UNIT: &str = "ambideploy-update.service";

/// Longest request accepted (a tag such as `v12.34.56`).
pub const MAX_REQUEST: usize = 64;

pub fn request_path(cfg: &Config) -> PathBuf {
    cfg.data_dir().join("update").join("request")
}

pub fn status_path(cfg: &Config) -> PathBuf {
    cfg.base_dir.join("update").join("status.json")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateStatus {
    /// `running`, `succeeded` or `failed`.
    pub state: String,
    pub from: String,
    pub to: String,
    pub message: String,
    pub at: i64,
}

/// `major.minor.patch` of a release tag (`v1.2.3` or `1.2.3`). Pre-release
/// suffixes are not release versions here.
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim().strip_prefix('v').unwrap_or(s.trim());
    let mut it = s.split('.');
    let mut n = || -> Option<u64> {
        let p = it.next()?;
        if p.is_empty() || p.len() > 6 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let v = (n()?, n()?, n()?);
    it.next().is_none().then_some(v)
}

/// Whether `candidate` is a newer release than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(c), Some(cur)) => c > cur,
        _ => false,
    }
}

/// The canonical tag for a version: `v1.2.3`.
pub fn tag(v: (u64, u64, u64)) -> String {
    format!("v{}.{}.{}", v.0, v.1, v.2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.2.1"), Some((0, 2, 1)));
        assert_eq!(parse_version("10.0.3"), Some((10, 0, 3)));
        assert_eq!(parse_version("v0.2"), None);
        assert_eq!(parse_version("v0.2.1-rc.1"), None);
        assert_eq!(parse_version("v0.2.1.4"), None);
        assert_eq!(parse_version("../../etc"), None);
        assert_eq!(parse_version("v1.2.3\nrm"), None);
        assert!(is_newer("v0.2.2", "0.2.1"));
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("v0.2.1", "0.2.1"));
        assert!(!is_newer("v0.2.0", "0.2.1"));
        assert!(!is_newer("garbage", "0.2.1"));
        assert_eq!(tag((1, 2, 3)), "v1.2.3");
    }
}
