//! Source checkout and image builds.
//!
//! `git` and `docker` are run as subprocesses with argument arrays (never a
//! shell), a scrubbed environment, a private `HOME` and `DOCKER_CONFIG`
//! per build, and are killed when the caller goes away (deployment
//! cancelled or timed out). Credentials are written to 0600 files inside the
//! per-build directory, or passed through environment variables, never on
//! the command line, and the directory is removed afterwards.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use ambideploy_core::model::{APP_LABEL, OWNER_LABEL};
use ambideploy_core::worker_api::{
    BuildEvent, BuildRequest, BuildSource, GitAuth, GitSource, RegistryAuth,
};

/// Host keys trusted for SSH clones without extra configuration, as
/// published by GitHub (api.github.com/meta) and GitLab.
pub const BUILTIN_KNOWN_HOSTS: &str = "\
github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
github.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=
gitlab.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf
gitlab.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFSMqzJeV9rUzU4kWitGjeR4PWSa29SPqJ1fVkhtj3Hw9xjLVXVYrU9QlYWrOLXBpQ6KWjbjTDTdDkoohFzgbEY=
";

const MAX_LOG_LINE: usize = 4096;
const CLONE_TIMEOUT: Duration = Duration::from_secs(600);
const BUILD_TIMEOUT: Duration = Duration::from_secs(3600);

/// Where builds happen and which binaries to run.
#[derive(Debug, Clone)]
pub struct BuildEnv {
    /// Worker-private directory; each build gets a subdirectory.
    pub work_dir: PathBuf,
    pub docker_socket: PathBuf,
    pub git_bin: String,
    pub docker_bin: String,
    /// Docker CLI plugin directories of the worker's own user (buildx,
    /// compose). System plugin directories are found by the CLI itself.
    pub plugin_dirs: Vec<PathBuf>,
}

impl BuildEnv {
    pub fn new(work_dir: PathBuf, docker_socket: PathBuf) -> Self {
        Self {
            work_dir,
            docker_socket,
            git_bin: std::env::var("AMBIDEPLOY_GIT").unwrap_or_else(|_| "git".into()),
            docker_bin: std::env::var("AMBIDEPLOY_DOCKER").unwrap_or_else(|_| "docker".into()),
            plugin_dirs: user_plugin_dirs(),
        }
    }
}

fn user_plugin_dirs() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(c) = std::env::var_os("DOCKER_CONFIG") {
        v.push(PathBuf::from(c).join("cli-plugins"));
    }
    if let Some(h) = std::env::var_os("HOME") {
        v.push(PathBuf::from(h).join(".docker/cli-plugins"));
    }
    v.retain(|d| d.is_dir());
    v
}

pub type Events = mpsc::Sender<BuildEvent>;

pub async fn log(tx: &Events, line: impl Into<String>) {
    let mut l: String = line.into();
    if l.len() > MAX_LOG_LINE {
        let mut cut = MAX_LOG_LINE;
        while !l.is_char_boundary(cut) {
            cut -= 1;
        }
        l.truncate(cut);
    }
    let _ = tx.send(BuildEvent::Log(l)).await;
}

/// A per-operation scratch directory, removed on drop.
pub struct Scratch {
    pub root: PathBuf,
}

impl Scratch {
    pub fn create(env: &BuildEnv, name: &str) -> std::io::Result<Self> {
        let root = env.work_dir.join(name);
        if root.exists() {
            std::fs::remove_dir_all(&root)?;
        }
        std::fs::create_dir_all(root.join("home"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&env.work_dir, std::fs::Permissions::from_mode(0o700))?;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { root })
    }

    pub fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    pub fn src(&self) -> PathBuf {
        self.root.join("src")
    }

    /// Write a secret file readable only by the worker.
    pub fn secret_file(&self, name: &str, content: &str) -> std::io::Result<PathBuf> {
        let p = self.root.join(name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        let mut f = opts.open(&p)?;
        f.write_all(content.as_bytes())?;
        Ok(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Base command with a minimal, explicit environment.
fn command(bin: &str, home: &Path) -> Command {
    let mut c = Command::new(bin);
    c.env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", home)
        .env("LANG", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    c
}

/// Run a command, forwarding stdout and stderr line by line. Lines are
/// passed through `filter` (to redact secrets) before they are logged.
pub async fn run_logged(
    tx: &Events,
    mut cmd: Command,
    timeout: Duration,
    filter: &(dyn Fn(&str) -> String + Sync),
) -> Result<(), String> {
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot start command: {e}"))?;
    let out = child.stdout.take();
    let err = child.stderr.take();
    let (ltx, mut lrx) = mpsc::channel::<String>(256);
    let pump = |r: Option<Box<dyn AsyncRead + Unpin + Send>>, ltx: mpsc::Sender<String>| async move {
        if let Some(r) = r {
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                if ltx.send(l).await.is_err() {
                    break;
                }
            }
        }
    };
    let a = tokio::spawn(pump(
        out.map(|o| Box::new(o) as Box<dyn AsyncRead + Unpin + Send>),
        ltx.clone(),
    ));
    let b = tokio::spawn(pump(
        err.map(|o| Box::new(o) as Box<dyn AsyncRead + Unpin + Send>),
        ltx,
    ));
    let work = async {
        while let Some(l) = lrx.recv().await {
            if tx.is_closed() {
                return Err("caller went away".to_string());
            }
            log(tx, filter(&l)).await;
        }
        child
            .wait()
            .await
            .map_err(|e| format!("command failed: {e}"))
    };
    let status = match tokio::time::timeout(timeout, work).await {
        Ok(r) => r?,
        Err(_) => return Err(format!("timed out after {}s", timeout.as_secs())),
    };
    let _ = a.await;
    let _ = b.await;
    if status.success() {
        Ok(())
    } else {
        Err(format!("exited with {status}"))
    }
}

/// Run a command and capture stdout (small outputs only).
async fn capture(mut cmd: Command) -> Result<String, String> {
    let out = tokio::time::timeout(Duration::from_secs(60), cmd.output())
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| format!("cannot start command: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_command(env: &BuildEnv, scratch: &Scratch) -> Command {
    let mut c = command(&env.git_bin, &scratch.home());
    c.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GCM_INTERACTIVE", "never");
    c
}

/// Hardening config passed through `GIT_CONFIG_*` variables (not visible
/// in the process list): only https and ssh transports, also for
/// submodules and redirects; no hooks; no credential helpers.
fn git_config(c: &mut Command, extra: &[(&str, String)]) {
    let mut pairs: Vec<(&str, String)> = vec![
        ("protocol.allow", "never".into()),
        ("protocol.https.allow", "always".into()),
        ("protocol.ssh.allow", "always".into()),
        ("core.hooksPath", "/dev/null".into()),
        ("credential.helper", String::new()),
        ("http.followRedirects", "initial".into()),
        ("advice.detachedHead", "false".into()),
    ];
    pairs.extend(extra.iter().cloned());
    c.env("GIT_CONFIG_COUNT", pairs.len().to_string());
    for (i, (k, v)) in pairs.iter().enumerate() {
        c.env(format!("GIT_CONFIG_KEY_{i}"), k);
        c.env(format!("GIT_CONFIG_VALUE_{i}"), v);
    }
}

/// What to check after a failed clone, for the deployment log.
fn clone_hint(src: &GitSource) -> &'static str {
    match (&src.auth, src.url.starts_with("https://")) {
        (None, true) => {
            "No Git credential is selected: if the repository is private, add one under Registries -> Add Git credential and choose it in the application. Also check the repository URL and branch"
        }
        (None, false) => {
            "No SSH key is selected: add a deploy key under Registries -> Add Git credential and choose it in the application"
        }
        (Some(GitAuth::Token { .. }), _) => {
            "Check that the token is not expired and can read this repository (GitHub: Contents read-only), and that the URL and branch are right"
        }
        (Some(GitAuth::Ssh { .. }), _) => {
            "Check that the deploy key is added to this repository and that the URL and branch are right"
        }
    }
}

/// Clone `src` into `scratch.src()` and return the checked-out commit.
pub async fn checkout(
    env: &BuildEnv,
    scratch: &Scratch,
    src: &GitSource,
    tx: &Events,
) -> Result<String, String> {
    src.validate().map_err(|e| e.to_string())?;
    let mut extra: Vec<(&str, String)> = Vec::new();
    let mut secrets: Vec<String> = Vec::new();
    let mut ssh_cmd: Option<String> = None;
    match &src.auth {
        Some(GitAuth::Token { username, token }) => {
            use base64::Engine;
            let user = if username.is_empty() {
                "x-access-token"
            } else {
                username
            };
            let basic = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"));
            extra.push(("http.extraHeader", format!("Authorization: Basic {basic}")));
            secrets.push(token.clone());
            secrets.push(basic);
        }
        Some(GitAuth::Ssh {
            private_key,
            known_hosts,
        }) => {
            let mut key = private_key.replace("\r\n", "\n");
            if !key.ends_with('\n') {
                key.push('\n');
            }
            let key_file = scratch
                .secret_file("deploy_key", &key)
                .map_err(|e| format!("cannot write deploy key: {e}"))?;
            let kh = scratch
                .secret_file(
                    "known_hosts",
                    &format!("{BUILTIN_KNOWN_HOSTS}{}\n", known_hosts.trim()),
                )
                .map_err(|e| format!("cannot write known_hosts: {e}"))?;
            ssh_cmd = Some(format!(
                "ssh -F /dev/null -i {} -o IdentitiesOnly=yes -o UserKnownHostsFile={} -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=20",
                shq(&key_file)?,
                shq(&kh)?
            ));
        }
        None => {
            if src.url.starts_with("ssh://") || !src.url.starts_with("https://") {
                // SSH without a key still verifies host keys.
                let kh = scratch
                    .secret_file("known_hosts", BUILTIN_KNOWN_HOSTS)
                    .map_err(|e| format!("cannot write known_hosts: {e}"))?;
                ssh_cmd = Some(format!(
                    "ssh -F /dev/null -o UserKnownHostsFile={} -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=20",
                    shq(&kh)?
                ));
            }
        }
    }
    let filter = move |l: &str| {
        let mut out = l.to_string();
        for s in &secrets {
            if !s.is_empty() {
                out = out.replace(s.as_str(), "********");
            }
        }
        out
    };

    let dest = scratch.src();
    let mut c = git_command(env, scratch);
    git_config(&mut c, &extra);
    if let Some(s) = &ssh_cmd {
        // Paths are worker-generated (no user input), so this is safe for
        // the `sh -c` git uses to run GIT_SSH_COMMAND.
        c.env("GIT_SSH_COMMAND", s);
    }
    c.arg("clone").arg("--no-tags").arg("--progress");
    match (&src.commit, &src.branch) {
        // A specific commit needs history; keep it bounded with a filter.
        (Some(_), Some(b)) => {
            c.args(["--filter=blob:none", "--single-branch", "--branch"])
                .arg(b);
        }
        (Some(_), None) => {
            c.arg("--filter=blob:none");
        }
        (None, Some(b)) => {
            c.args(["--depth", "1", "--single-branch", "--branch"])
                .arg(b);
        }
        (None, None) => {
            c.args(["--depth", "1", "--single-branch"]);
        }
    }
    c.arg("--").arg(&src.url).arg(&dest);
    log(
        tx,
        format!(
            "$ git clone {}{}",
            src.url,
            src.branch
                .as_ref()
                .map(|b| format!(" (branch {b})"))
                .unwrap_or_default()
        ),
    )
    .await;
    run_logged(tx, c, CLONE_TIMEOUT, &filter)
        .await
        .map_err(|e| format!("git clone failed: {e}. {}", clone_hint(src)))?;

    if let Some(commit) = &src.commit {
        let mut c = git_command(env, scratch);
        git_config(&mut c, &extra);
        if let Some(s) = &ssh_cmd {
            c.env("GIT_SSH_COMMAND", s);
        }
        c.current_dir(&dest)
            .args(["-c", "advice.detachedHead=false", "checkout", "--detach"])
            .arg(commit)
            .arg("--");
        log(tx, format!("$ git checkout {commit}")).await;
        run_logged(tx, c, CLONE_TIMEOUT, &filter)
            .await
            .map_err(|e| format!("commit {commit} not found on the branch: {e}"))?;
    }

    let mut c = git_command(env, scratch);
    c.current_dir(&dest).args(["rev-parse", "HEAD"]);
    let sha = capture(c)
        .await
        .map_err(|e| format!("git rev-parse failed: {e}"))?;
    ambideploy_core::source::validate_commit_sha(&sha).map_err(|e| e.to_string())?;
    let mut c = git_command(env, scratch);
    c.current_dir(&dest)
        .args(["log", "-1", "--format=%h %s (%an)"]);
    if let Ok(summary) = capture(c).await {
        log(tx, format!("checked out {summary}")).await;
    }
    Ok(sha)
}

/// Single-quote a worker-generated path for `GIT_SSH_COMMAND`, which git
/// runs through `sh -c`.
fn shq(p: &Path) -> Result<String, String> {
    let s = p.to_string_lossy();
    if s.contains('\'') {
        return Err("work directory path must not contain quotes".into());
    }
    Ok(format!("'{s}'"))
}

/// Resolve `rel` inside `root`, following symlinks, and refuse anything
/// that escapes the repository.
pub fn resolve_inside(root: &Path, rel: &str) -> Result<PathBuf, String> {
    ambideploy_core::source::validate_repo_path(rel).map_err(|e| e.to_string())?;
    let root = root
        .canonicalize()
        .map_err(|e| format!("cannot resolve checkout: {e}"))?;
    let p = root
        .join(rel)
        .canonicalize()
        .map_err(|_| format!("'{rel}' does not exist in the repository"))?;
    if !p.starts_with(&root) {
        return Err(format!("'{rel}' points outside the repository"));
    }
    Ok(p)
}

/// Write a Docker client config with registry credentials (for private
/// base images). Returns the directory to use as `DOCKER_CONFIG`.
pub fn docker_config(
    env: &BuildEnv,
    scratch: &Scratch,
    regs: &[RegistryAuth],
) -> Result<PathBuf, String> {
    use base64::Engine;
    let dir = scratch.root.join("docker");
    std::fs::create_dir_all(dir.join("cli-plugins")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    for pd in &env.plugin_dirs {
        if let Ok(rd) = std::fs::read_dir(pd) {
            for e in rd.flatten() {
                let target = dir.join("cli-plugins").join(e.file_name());
                if !target.exists() {
                    let _ = std::os::unix::fs::symlink(e.path(), target);
                }
            }
        }
    }
    let mut auths = serde_json::Map::new();
    for r in regs {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", r.username, r.password));
        auths.insert(r.server.clone(), serde_json::json!({ "auth": token }));
    }
    let cfg = serde_json::json!({ "auths": auths });
    let p = dir.join("config.json");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    opts.open(&p)
        .and_then(|mut f| f.write_all(cfg.to_string().as_bytes()))
        .map_err(|e| format!("cannot write docker config: {e}"))?;
    Ok(dir)
}

pub fn docker_command(env: &BuildEnv, scratch: &Scratch, config_dir: &Path) -> Command {
    let mut c = command(&env.docker_bin, &scratch.home());
    c.env(
        "DOCKER_HOST",
        format!("unix://{}", env.docker_socket.display()),
    )
    .env("DOCKER_CONFIG", config_dir)
    .env("DOCKER_BUILDKIT", "1")
    .env("BUILDKIT_PROGRESS", "plain")
    .env("DOCKER_CLI_HINTS", "false");
    c
}

/// Clone (if needed) and build. Sends log events and returns the final
/// event (never `Log`).
pub async fn build(env: &BuildEnv, req: BuildRequest, tx: Events) -> BuildEvent {
    match build_inner(env, &req, &tx).await {
        Ok(ev) => ev,
        Err(e) => BuildEvent::Error(e),
    }
}

async fn build_inner(
    env: &BuildEnv,
    req: &BuildRequest,
    tx: &Events,
) -> Result<BuildEvent, String> {
    req.validate().map_err(|e| e.to_string())?;
    let scratch = Scratch::create(env, &format!("build-{}", req.deployment_id))
        .map_err(|e| format!("cannot create build directory: {e}"))?;
    let (commit, context, dockerfile) = match &req.source {
        BuildSource::Git(g) => {
            let sha = checkout(env, &scratch, g, tx).await?;
            let root = scratch.src();
            let ctx = resolve_inside(&root, &req.context)?;
            let df = resolve_inside(&root, &req.dockerfile)?;
            if !df.is_file() {
                return Err(format!("{} is not a file", req.dockerfile));
            }
            (Some(sha), ctx, df)
        }
        BuildSource::Inline { dockerfile } => {
            let ctx = scratch.src();
            std::fs::create_dir_all(&ctx).map_err(|e| e.to_string())?;
            let df = ctx.join("Dockerfile");
            std::fs::write(&df, dockerfile).map_err(|e| e.to_string())?;
            (None, ctx, df)
        }
    };
    let cfg_dir = docker_config(env, &scratch, &req.registries)?;
    let tag = req.image_tag();
    let mut c = docker_command(env, &scratch, &cfg_dir);
    c.args(["build", "--progress=plain", "--pull"])
        .arg("--file")
        .arg(&dockerfile)
        .arg("--tag")
        .arg(&tag)
        .arg("--label")
        .arg(format!("{OWNER_LABEL}=true"))
        .arg("--label")
        .arg(format!("{APP_LABEL}={}", req.app_id));
    if let Some(sha) = &commit {
        c.arg("--label")
            .arg(format!("org.opencontainers.image.revision={sha}"));
    }
    for (k, v) in &req.build_args {
        c.arg("--build-arg").arg(format!("{k}={v}"));
    }
    c.arg("--").arg(&context);
    let secrets: Vec<String> = req
        .build_args
        .iter()
        .map(|(_, v)| v.clone())
        .filter(|v| v.len() >= 6)
        .collect();
    let filter = move |l: &str| {
        let mut out = l.to_string();
        for s in &secrets {
            out = out.replace(s.as_str(), "********");
        }
        out
    };
    log(
        tx,
        format!(
            "$ docker build --tag {tag} ({} build args)",
            req.build_args.len()
        ),
    )
    .await;
    run_logged(tx, c, BUILD_TIMEOUT, &filter)
        .await
        .map_err(|e| format!("docker build failed: {e}"))?;

    let mut c = docker_command(env, &scratch, &cfg_dir);
    c.args(["image", "inspect", "--format", "{{.Id}}", "--"])
        .arg(&tag);
    let image_id = capture(c)
        .await
        .map_err(|e| format!("cannot inspect built image: {e}"))?;
    if !image_id.starts_with("sha256:") {
        return Err(format!("unexpected image id '{image_id}'"));
    }
    log(tx, format!("built {tag} ({image_id})")).await;
    Ok(BuildEvent::Built {
        image_id,
        image: tag,
        commit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_refuses_escapes() {
        let dir = std::env::temp_dir().join(format!("ambi-build-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("repo/app")).unwrap();
        std::fs::write(dir.join("repo/app/Dockerfile"), "FROM scratch\n").unwrap();
        std::fs::write(dir.join("secret"), "x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("repo/link")).unwrap();
        let root = dir.join("repo");
        assert!(resolve_inside(&root, "app/Dockerfile").is_ok());
        assert!(resolve_inside(&root, ".").is_ok());
        assert!(resolve_inside(&root, "../secret").is_err());
        assert!(resolve_inside(&root, "missing").is_err());
        #[cfg(unix)]
        assert!(resolve_inside(&root, "link").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
