//! Validation of deployment sources: Git URLs and refs, repository-relative
//! paths, build arguments and volume mounts. Everything here is checked in
//! core when it is saved and again in the worker before it is used, and all
//! values are passed to `git` and `docker` as separate arguments, never
//! through a shell.

use std::net::IpAddr;

use crate::error::CoreError;

fn bad(msg: impl Into<String>) -> CoreError {
    CoreError::InvalidSource(msg.into())
}

/// Git repository URL: `https://host/path`, `ssh://[user@]host[:port]/path`
/// or scp-like `user@host:path`. Local paths, `file://`, `git://`, `ext::`
/// and option-looking values are refused. Loopback, link-local (cloud
/// metadata) and unspecified addresses are refused as SSRF targets.
pub fn validate_git_url(url: &str) -> Result<GitUrlKind, CoreError> {
    if url.is_empty() || url.len() > 512 {
        return Err(bad("repository URL must be 1-512 characters"));
    }
    if url.starts_with('-')
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(bad("repository URL contains invalid characters"));
    }
    let (kind, host) = if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(bad(
                "put credentials in a Git credential, not in the repository URL",
            ));
        }
        (GitUrlKind::Https, authority)
    } else if let Some(rest) = url.strip_prefix("ssh://") {
        let authority = rest.split('/').next().unwrap_or("");
        let host = authority.rsplit('@').next().unwrap_or("");
        (GitUrlKind::Ssh, host)
    } else if !url.contains("://") && url.contains('@') && url.contains(':') {
        // scp-like: user@host:path
        let (userhost, path) = url.split_once(':').unwrap_or_default();
        if path.is_empty() || path == "/" {
            return Err(bad("repository path is missing"));
        }
        let host = userhost.rsplit('@').next().unwrap_or("");
        (GitUrlKind::Ssh, host)
    } else {
        return Err(bad(
            "repository URL must start with https:// or ssh://, or be git@host:path",
        ));
    };
    let host_only = strip_port(host);
    if host_only.is_empty()
        || !host_only
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':'))
    {
        return Err(bad("repository host is invalid"));
    }
    let lower = host_only.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err(bad("repository host must not be loopback"));
    }
    if let Ok(ip) = host_only
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        let blocked = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if blocked {
            return Err(bad(format!("repository address {ip} is not allowed")));
        }
    }
    Ok(kind)
}

fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        return host.split_once(']').map(|(h, _)| &h[1..]).unwrap_or(host);
    }
    match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}

/// Host part of a validated Git URL (for SSH known-hosts checks).
pub fn git_url_host(url: &str) -> Option<String> {
    let host = if let Some(rest) = url.strip_prefix("https://") {
        rest.split('/').next()?
    } else if let Some(rest) = url.strip_prefix("ssh://") {
        rest.split('/').next()?.rsplit('@').next()?
    } else {
        url.split_once(':')?.0.rsplit('@').next()?
    };
    Some(strip_port(host).to_ascii_lowercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitUrlKind {
    Https,
    Ssh,
}

/// Branch or tag name, following `git check-ref-format` rules that matter
/// for safety: no leading '-', no "..", no control characters or spaces.
pub fn validate_git_ref(r: &str) -> Result<(), CoreError> {
    let ok = !r.is_empty()
        && r.len() <= 200
        && !r.starts_with('-')
        && !r.starts_with('/')
        && !r.ends_with('/')
        && !r.ends_with(".lock")
        && !r.contains("..")
        && !r.contains("@{")
        && !r.contains("//")
        && r.bytes().all(|b| {
            b.is_ascii_graphic() && !matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        });
    if ok {
        Ok(())
    } else {
        Err(bad(format!("'{r}' is not a valid branch name")))
    }
}

/// Full or abbreviated (7+) lowercase hex commit id.
pub fn validate_commit_sha(s: &str) -> Result<(), CoreError> {
    if (7..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(bad("commit must be 7-64 lowercase hex characters"))
    }
}

/// A path inside the repository: relative, no `..` segments, no absolute
/// path, no leading '-'. `.` means the repository root.
pub fn validate_repo_path(p: &str) -> Result<(), CoreError> {
    if p == "." {
        return Ok(());
    }
    let ok = !p.is_empty()
        && p.len() <= 256
        && !p.starts_with('/')
        && !p.starts_with('-')
        && !p.contains('\\')
        && !p.bytes().any(|b| b.is_ascii_control())
        && p.split('/').all(|seg| !seg.is_empty() && seg != "..");
    if ok {
        Ok(())
    } else {
        Err(bad(format!(
            "'{p}' must be a relative path inside the repository"
        )))
    }
}

/// Build argument names follow environment-variable rules.
pub fn validate_build_arg(key: &str, value: &str) -> Result<(), CoreError> {
    crate::model::validate_env_key(key)?;
    crate::model::validate_env_value(value)?;
    Ok(())
}

/// Docker volume name chosen by the user (`data`, `uploads`).
pub fn validate_volume_name(name: &str) -> Result<(), CoreError> {
    crate::model::validate_resource_name(name).map_err(|_| {
        bad(format!(
            "volume name '{name}' must be 1-48 chars of a-z, 0-9, '-'"
        ))
    })
}

/// Mount point inside the container: absolute, normalized, not a system
/// directory whose replacement would break the container or expose it.
pub fn validate_mount_path(p: &str) -> Result<(), CoreError> {
    let ok = p.starts_with('/')
        && p.len() <= 256
        && p != "/"
        && !p.ends_with('/')
        && !p.contains("//")
        && !p.contains(':')
        && !p.contains(',')
        && !p.bytes().any(|b| b.is_ascii_control() || b == b' ')
        && p.split('/').skip(1).all(|seg| seg != ".." && seg != ".");
    if !ok {
        return Err(bad(format!(
            "mount path '{p}' must be an absolute path such as /data"
        )));
    }
    // Volumes are container-local, so this protects the container, not the
    // host: never shadow kernel interfaces or a whole system directory.
    const KERNEL: [&str; 3] = ["/proc", "/sys", "/dev"];
    const SYSTEM: [&str; 8] = [
        "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/run", "/boot",
    ];
    if KERNEL
        .iter()
        .any(|r| p == *r || p.starts_with(&format!("{r}/")))
        || SYSTEM.contains(&p)
    {
        return Err(bad(format!("mount path '{p}' is a reserved system path")));
    }
    Ok(())
}

/// Docker volume name for an application volume.
pub fn app_volume_name(app_id: &str, name: &str) -> String {
    let short: String = app_id.chars().filter(|c| *c != '-').take(12).collect();
    format!("ambi-v-{short}-{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_urls() {
        for ok in [
            "https://github.com/org/repo.git",
            "https://git.example.com:8443/org/repo",
            "ssh://git@github.com/org/repo.git",
            "ssh://git@gitlab.example.com:2222/org/repo.git",
            "git@github.com:org/repo.git",
            "https://10.0.0.5/org/repo",
        ] {
            assert!(validate_git_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "file:///etc",
            "git://github.com/a/b",
            "ext::sh -c touch% /tmp/pwned",
            "-uhttps://x",
            "https://user:pass@github.com/a/b",
            "https://localhost/a",
            "https://127.0.0.1/a",
            "https://169.254.169.254/latest",
            "https://[::1]/a",
            "https://github.com/a b",
            "github.com/org/repo",
        ] {
            assert!(validate_git_url(bad).is_err(), "{bad}");
        }
        assert_eq!(
            git_url_host("git@GitHub.com:o/r.git").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            git_url_host("ssh://git@h.example:2222/o/r").as_deref(),
            Some("h.example")
        );
    }

    #[test]
    fn refs_and_paths() {
        for ok in ["main", "release/1.2", "feature-x", "v1.0.0"] {
            assert!(validate_git_ref(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "-x", "a..b", "a b", "a~1", "x.lock", "/a", "a//b", "a:b",
        ] {
            assert!(validate_git_ref(bad).is_err(), "{bad}");
        }
        assert!(validate_commit_sha("0123abc").is_ok());
        assert!(validate_commit_sha("0123ABC").is_err());
        for ok in [".", "Dockerfile", "docker/prod.Dockerfile", "apps/web"] {
            assert!(validate_repo_path(ok).is_ok(), "{ok}");
        }
        for bad in ["", "/etc/passwd", "../x", "a/../../b", "-f", "a//b", "a\\b"] {
            assert!(validate_repo_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn mounts() {
        for ok in ["/data", "/var/lib/postgresql/data", "/app/uploads"] {
            assert!(validate_mount_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/",
            "data",
            "/etc",
            "/proc/self",
            "/a/../b",
            "/a:/b",
            "/a/",
        ] {
            assert!(validate_mount_path(bad).is_err(), "{bad}");
        }
        assert_eq!(
            app_volume_name("12345678-aaaa-bbbb", "data"),
            "ambi-v-12345678aaaa-data"
        );
    }
}
