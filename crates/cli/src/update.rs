//! `ambideploy update`, `rollback` and `uninstall` for native installations,
//! plus the release tooling (`ambideploy release ...`) used by the release
//! workflow.
//!
//! Update:
//! 1. Fetch `release-manifest.json` and `release-manifest.sig`. The
//!    signature is Ed25519 over the manifest bytes and must come from a
//!    trusted key: the one built into this binary or one listed in
//!    `[update] public_keys`.
//! 2. Download the tarball for this architecture and check its SHA-256
//!    against the manifest.
//! 3. Unpack the binary and check that it runs and reports the expected
//!    version.
//! 4. Stop core and worker. Take a control-plane backup with the master
//!    key. This runs while the old version is still installed, so the
//!    backup has the old database schema.
//! 5. Keep the old binary as `bin/ambideploy.previous`, install the new one,
//!    and start the services. The new core applies database migrations.
//! 6. If core does not become healthy, roll back automatically: reinstall the
//!    old binary and restore the backup with it.
//!
//! The proxy keeps serving applications from its cached routes while core is
//! stopped. It is restarted last, which interrupts new connections for a
//! few seconds. Application containers are never touched.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use ambideploy_core::config::Config;

pub const MANIFEST: &str = "release-manifest.json";
pub const SIGNATURE: &str = "release-manifest.sig";
/// Release keys built into this binary (hex Ed25519 public keys, comma
/// separated), set by the release workflow.
const BUILTIN_KEYS: Option<&str> = option_env!("AMBIDEPLOY_RELEASE_PUBKEY");
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_TARBALL: u64 = 512 * 1024 * 1024;
const MAX_BINARY: u64 = 256 * 1024 * 1024;

const UNITS: [&str; 3] = [
    "ambideploy-worker.service",
    "ambideploy-core.service",
    "ambideploy-proxy.service",
];
const SYSTEMD_DIR: &str = "/etc/systemd/system";
const TMPFILES: &str = "/etc/tmpfiles.d/ambideploy.conf";
const SYMLINK: &str = "/usr/local/bin/ambideploy";
const MANAGED_LABEL: &str = "io.ambideploy.managed=true";

// ------------------------------------------------------------------ versions

/// A release version: `MAJOR.MINOR.PATCH` with an optional pre-release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: (u64, u64, u64),
    pre: Vec<String>,
}

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().strip_prefix('v').unwrap_or(s.trim());
        let (main, pre) = match s.split_once('-') {
            Some((m, p)) => (m, Some(p)),
            None => (s, None),
        };
        let mut it = main.split('.');
        let mut num = || -> Option<u64> {
            let p = it.next()?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse().ok()
        };
        let core = (num()?, num()?, num()?);
        if it.next().is_some() {
            return None;
        }
        let pre = match pre {
            Some(p) => {
                let ids: Vec<String> = p.split('.').map(String::from).collect();
                if ids.iter().any(|i| {
                    i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }) {
                    return None;
                }
                ids
            }
            None => Vec::new(),
        };
        Some(Self { core, pre })
    }
}

impl Ord for Version {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        self.core
            .cmp(&o.core)
            .then_with(|| match (self.pre.is_empty(), o.pre.is_empty()) {
                (true, true) => Equal,
                (true, false) => Greater,
                (false, true) => Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(&o.pre) {
                        let c = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(x), Ok(y)) => x.cmp(&y),
                            (Ok(_), Err(_)) => Less,
                            (Err(_), Ok(_)) => Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if c != Equal {
                            return c;
                        }
                    }
                    self.pre.len().cmp(&o.pre.len())
                }
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

/// `v1.2.3` from `1.2.3` or `v1.2.3`.
fn tag_of(v: &str) -> String {
    format!("v{}", v.trim().trim_start_matches('v'))
}

// ------------------------------------------------------------------ manifest

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    /// Release tag, `vX.Y.Z`.
    pub version: String,
    #[serde(default)]
    pub commit: String,
    /// Container image by digest (`ghcr.io/...@sha256:...`).
    #[serde(default)]
    pub image: String,
    /// File name -> `sha256:<hex>`.
    pub files: BTreeMap<String, String>,
}

impl Manifest {
    pub fn sha256_of(&self, file: &str) -> Result<String, String> {
        let v = self
            .files
            .get(file)
            .ok_or_else(|| format!("the release manifest does not list {file}"))?;
        let hex = v
            .strip_prefix("sha256:")
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| format!("invalid checksum for {file} in the manifest"))?;
        Ok(hex.to_ascii_lowercase())
    }
}

fn parse_key(hex_key: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(hex_key.trim()).map_err(|_| format!("invalid public key '{hex_key}'"))?;
    b.try_into()
        .map_err(|_| format!("public key '{hex_key}' is not 32 bytes"))
}

/// Keys trusted to sign releases: the built-in ones and `[update] public_keys`.
pub fn trusted_keys(cfg: &Config) -> Result<Vec<[u8; 32]>, String> {
    let mut keys = Vec::new();
    for k in BUILTIN_KEYS
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        keys.push(parse_key(k)?);
    }
    for k in &cfg.update.public_keys {
        keys.push(parse_key(k)?);
    }
    Ok(keys)
}

/// Verify `sig_text` (hex Ed25519 signature) over `manifest` and parse it.
pub fn verify_manifest(
    manifest: &[u8],
    sig_text: &str,
    keys: &[[u8; 32]],
) -> Result<Manifest, String> {
    use ring::signature::{ED25519, UnparsedPublicKey};
    if keys.is_empty() {
        return Err(
            "no release signing key is trusted: this binary was built without one. Add the \
             release public key to [update] public_keys in the configuration"
                .into(),
        );
    }
    let sig = hex::decode(sig_text.trim()).map_err(|_| "the signature is not hex".to_string())?;
    if !keys.iter().any(|k| {
        UnparsedPublicKey::new(&ED25519, k)
            .verify(manifest, &sig)
            .is_ok()
    }) {
        return Err("the release manifest signature does not verify with a trusted key".into());
    }
    serde_json::from_slice(manifest).map_err(|e| format!("invalid release manifest: {e}"))
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

// ------------------------------------------------------------ release tools

/// Generate a release signing key. Writes the PKCS#8 private key (0600) and
/// returns the hex public key.
pub fn keygen(out: &Path) -> Result<String, String> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    if out.exists() {
        return Err(format!("{} already exists", out.display()));
    }
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "key generation failed")?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "key generation failed")?;
    ambideploy_security::write_secret_file(out, pkcs8.as_ref()).map_err(|e| e.to_string())?;
    Ok(hex::encode(pair.public_key().as_ref()))
}

fn load_signing_key(key: &[u8]) -> Result<ring::signature::Ed25519KeyPair, String> {
    use base64::Engine;
    // Raw PKCS#8, or base64 of it (as stored in a CI secret).
    let raw = match ring::signature::Ed25519KeyPair::from_pkcs8(key) {
        Ok(k) => return Ok(k),
        Err(_) => base64::engine::general_purpose::STANDARD
            .decode(String::from_utf8_lossy(key).trim())
            .map_err(|_| "the signing key is neither PKCS#8 nor base64 PKCS#8".to_string())?,
    };
    ring::signature::Ed25519KeyPair::from_pkcs8(&raw)
        .map_err(|_| "the signing key is not an Ed25519 PKCS#8 key".into())
}

/// Write `release-manifest.json` for `files` and sign it with the key from
/// `key_env` (or `key_file`). Returns the manifest path.
pub fn write_release(
    dir: &Path,
    version: &str,
    commit: &str,
    image: &str,
    files: &[String],
    key: &[u8],
) -> Result<(), String> {
    use ring::signature::KeyPair;
    if Version::parse(version).is_none() {
        return Err(format!("'{version}' is not a release version"));
    }
    let pair = load_signing_key(key)?;
    let mut m = Manifest {
        version: tag_of(version),
        commit: commit.into(),
        image: image.into(),
        files: BTreeMap::new(),
    };
    for f in files {
        if f.contains('/') || f.starts_with('.') {
            return Err(format!("'{f}': give file names inside {}", dir.display()));
        }
        m.files
            .insert(f.clone(), format!("sha256:{}", sha256_file(&dir.join(f))?));
    }
    let mut body = serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?;
    body.push(b'\n');
    let sig = pair.sign(&body);
    std::fs::write(dir.join(MANIFEST), &body).map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join(SIGNATURE),
        format!("{}\n", hex::encode(sig.as_ref())),
    )
    .map_err(|e| e.to_string())?;
    println!(
        "Signed {MANIFEST} ({} files) with key {}",
        m.files.len(),
        hex::encode(pair.public_key().as_ref())
    );
    Ok(())
}

// ------------------------------------------------------------- downloading

/// Where release files come from: a directory (offline updates, tests) or
/// an HTTPS base URL.
#[derive(Debug, Clone)]
pub enum Source {
    Dir(PathBuf),
    Url(String),
}

impl Source {
    pub fn parse(s: &str) -> Result<Self, String> {
        if s.starts_with("https://") {
            url::Url::parse(s).map_err(|e| format!("{s}: {e}"))?;
            return Ok(Self::Url(s.trim_end_matches('/').to_string()));
        }
        if s.contains("://") {
            return Err("release URLs must use https://".into());
        }
        let p = PathBuf::from(s);
        if !p.is_dir() {
            return Err(format!("{s} is not a directory or an https:// URL"));
        }
        Ok(Self::Dir(p))
    }

    fn github(repo: &str, tag: &str) -> Self {
        Self::Url(format!("https://github.com/{repo}/releases/download/{tag}"))
    }

    fn fetch(&self, name: &str, dest: &Path, max: u64) -> Result<(), String> {
        match self {
            Self::Dir(d) => {
                let src = d.join(name);
                let len = std::fs::metadata(&src)
                    .map_err(|e| format!("{}: {e}", src.display()))?
                    .len();
                if len > max {
                    return Err(format!("{name} is larger than {max} bytes"));
                }
                std::fs::copy(&src, dest).map_err(|e| format!("{}: {e}", src.display()))?;
                Ok(())
            }
            Self::Url(base) => {
                let rt = rt()?;
                rt.block_on(download(&format!("{base}/{name}"), dest, max))
            }
        }
    }
}

fn rt() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

type HttpsClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    http_body_util::Empty<bytes::Bytes>,
>;

fn client() -> Result<HttpsClient, String> {
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_native_roots()
        .map_err(|e| format!("cannot load trusted CA roots: {e}"))?
        .https_only()
        .enable_http1()
        .build();
    Ok(
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(connector),
    )
}

/// GET over HTTPS following up to 5 redirects (HTTPS only), streaming to
/// `dest` with a size cap.
async fn get(
    url: &str,
    max: u64,
    mut sink: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    use http_body_util::BodyExt;
    let client = client()?;
    let mut url = url::Url::parse(url).map_err(|e| e.to_string())?;
    for _ in 0..6 {
        if url.scheme() != "https" {
            return Err(format!("refusing non-HTTPS URL {url}"));
        }
        let req = hyper::Request::get(url.as_str())
            .header(
                "user-agent",
                concat!("ambideploy-updater/", env!("CARGO_PKG_VERSION")),
            )
            .header("accept", "application/octet-stream, application/json")
            .body(http_body_util::Empty::new())
            .map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(Duration::from_secs(30), client.request(req))
            .await
            .map_err(|_| format!("{url}: timed out"))?
            .map_err(|e| format!("{url}: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("{url}: redirect without a location"))?;
            url = url.join(loc).map_err(|e| e.to_string())?;
            continue;
        }
        if !status.is_success() {
            return Err(format!("{url}: HTTP {status}"));
        }
        let mut body = resp.into_body();
        let mut total = 0u64;
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(60), body.frame())
            .await
            .map_err(|_| format!("{url}: download stalled"))?
        {
            let frame = frame.map_err(|e| e.to_string())?;
            if let Some(d) = frame.data_ref() {
                total += d.len() as u64;
                if total > max {
                    return Err(format!("{url}: larger than {max} bytes"));
                }
                sink(d)?;
            }
        }
        return Ok(());
    }
    Err("too many redirects".into())
}

async fn download(url: &str, dest: &Path, max: u64) -> Result<(), String> {
    let part = dest.with_extension("part");
    let mut f = std::fs::File::create(&part).map_err(|e| e.to_string())?;
    let r = get(url, max, |d| f.write_all(d).map_err(|e| e.to_string())).await;
    drop(f);
    match r {
        Ok(()) => std::fs::rename(&part, dest).map_err(|e| e.to_string()),
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(e)
        }
    }
}

/// The newest published release tag of `repo` on GitHub.
fn latest_tag(repo: &str) -> Result<String, String> {
    let mut buf = Vec::new();
    rt()?.block_on(get(
        &format!("https://api.github.com/repos/{repo}/releases/latest"),
        MAX_MANIFEST,
        |d| {
            buf.extend_from_slice(d);
            Ok(())
        },
    ))?;
    let v: serde_json::Value =
        serde_json::from_slice(&buf).map_err(|e| format!("GitHub API: {e}"))?;
    v["tag_name"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "GitHub API: no tag_name in the latest release".into())
}

/// Extract the `ambideploy` binary from a release tarball.
pub fn extract_binary(tarball: &Path, dest: &Path) -> Result<(), String> {
    let f = std::fs::File::open(tarball).map_err(|e| e.to_string())?;
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(f));
    for entry in ar.entries().map_err(|e| e.to_string())? {
        let mut e = entry.map_err(|e| e.to_string())?;
        let path = e.path().map_err(|e| e.to_string())?.into_owned();
        let name = path.strip_prefix(".").unwrap_or(&path);
        if name != Path::new("ambideploy") {
            continue;
        }
        if !e.header().entry_type().is_file() {
            return Err("the release's ambideploy entry is not a regular file".into());
        }
        if e.size() > MAX_BINARY {
            return Err("the release binary is unexpectedly large".into());
        }
        let mut out = std::fs::File::create(dest).map_err(|e| e.to_string())?;
        std::io::copy(&mut (&mut e).take(MAX_BINARY), &mut out).map_err(|e| e.to_string())?;
        set_mode(dest, 0o755)?;
        return Ok(());
    }
    Err("the release tarball does not contain the ambideploy binary".into())
}

fn set_mode(p: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (p, mode);
    Ok(())
}

fn arch_name() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        a => Err(format!("no releases for architecture {a}")),
    }
}

/// Fetch, verify and unpack a release into `stage`. Returns the manifest
/// and the path of the verified binary.
pub fn stage_release(
    source: &Source,
    tag: &str,
    keys: &[[u8; 32]],
    arch: &str,
    stage: &Path,
) -> Result<(Manifest, PathBuf), String> {
    std::fs::create_dir_all(stage).map_err(|e| e.to_string())?;
    set_mode(stage, 0o700)?;
    let mpath = stage.join(MANIFEST);
    let spath = stage.join(SIGNATURE);
    source.fetch(MANIFEST, &mpath, MAX_MANIFEST)?;
    source.fetch(SIGNATURE, &spath, 4096)?;
    let bytes = std::fs::read(&mpath).map_err(|e| e.to_string())?;
    let sig = std::fs::read_to_string(&spath).map_err(|e| e.to_string())?;
    let m = verify_manifest(&bytes, &sig, keys)?;
    if tag_of(&m.version) != tag_of(tag) {
        return Err(format!(
            "the signed manifest is for {}, not {tag}",
            m.version
        ));
    }
    println!("     manifest signature verified ({})", m.version);
    let tarball = format!("ambideploy-linux-{arch}.tar.gz");
    let want = m.sha256_of(&tarball)?;
    let tpath = stage.join(&tarball);
    source.fetch(&tarball, &tpath, MAX_TARBALL)?;
    let got = sha256_file(&tpath)?;
    if got != want {
        return Err(format!(
            "{tarball}: checksum mismatch (expected {want}, got {got})"
        ));
    }
    println!("     {tarball} checksum verified");
    let bin = stage.join("ambideploy");
    extract_binary(&tpath, &bin)?;
    Ok((m, bin))
}

// ----------------------------------------------------- service management

fn run(prog: &str, args: &[&str]) -> Result<(), String> {
    let st = Command::new(prog)
        .args(args)
        .status()
        .map_err(|e| format!("{prog}: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("{prog} {} failed ({st})", args.join(" ")))
    }
}

fn output(prog: &str, args: &[&str]) -> Result<String, String> {
    let o = Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "{prog} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn unit_installed(u: &str) -> bool {
    Path::new(SYSTEMD_DIR).join(u).exists()
}

fn installed_units() -> Vec<&'static str> {
    UNITS.into_iter().filter(|u| unit_installed(u)).collect()
}

fn require_root() -> Result<(), String> {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        return Err("run this command as root (sudo)".into());
    }
    Ok(())
}

/// Native installation check. Docker Compose installs update by changing
/// the image tag.
fn require_native(cfg: &Config) -> Result<PathBuf, String> {
    let bin = cfg.base_dir.join("bin/ambideploy");
    if !unit_installed(UNITS[1]) || !bin.exists() {
        return Err(format!(
            "no native installation found ({} and {SYSTEMD_DIR}/{}).\n\
             Docker Compose installations update by setting AMBIDEPLOY_IMAGE to the new \
             version tag and running `docker compose up -d` (see INSTALL.md).",
            bin.display(),
            UNITS[1]
        ));
    }
    Ok(bin)
}

fn confirm(question: &str, yes: bool) -> Result<(), String> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(format!("{question} Re-run with --yes to confirm."));
    }
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if matches!(line.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err("cancelled".into())
    }
}

fn core_healthy(cfg: &Config, secs: u64) -> bool {
    let Ok(rt) = rt() else {
        return false;
    };
    rt.block_on(async {
        for _ in 0..secs * 2 {
            if ambideploy_core::ipc::http_probe(
                cfg.core.listen,
                "localhost",
                Some("/api/v1/health"),
                Duration::from_secs(2),
            )
            .await
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        false
    })
}

fn proxy_listening(cfg: &Config) -> bool {
    let addr = std::net::SocketAddr::new(
        std::net::Ipv4Addr::LOCALHOST.into(),
        cfg.proxy.http_listen.port(),
    );
    for _ in 0..20 {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

/// Stop core and worker (the proxy keeps serving from its cached routes).
fn stop_control_plane() -> Result<(), String> {
    for u in [UNITS[1], UNITS[0]] {
        if unit_installed(u) {
            run("systemctl", &["stop", u])?;
        }
    }
    Ok(())
}

/// Start worker and core, wait for core, then restart the proxy.
fn start_all(cfg: &Config) -> Result<(), String> {
    for u in [UNITS[0], UNITS[1]] {
        if unit_installed(u) {
            run("systemctl", &["start", u])?;
        }
    }
    if !core_healthy(cfg, 90) {
        return Err("the control plane did not become healthy within 90 seconds".into());
    }
    if unit_installed(UNITS[2]) && cfg.proxy.enabled {
        run("systemctl", &["restart", UNITS[2]])?;
        if !proxy_listening(cfg) {
            return Err("the proxy did not start listening again".into());
        }
    }
    Ok(())
}

/// Replace `dest` with `src` atomically (copy to a temporary name in the
/// same directory, then rename).
fn install_file(src: &Path, dest: &Path) -> Result<(), String> {
    let tmp = dest.with_extension("installing");
    std::fs::copy(src, &tmp).map_err(|e| format!("{} -> {}: {e}", src.display(), tmp.display()))?;
    set_mode(&tmp, 0o755)?;
    std::fs::rename(&tmp, dest).map_err(|e| e.to_string())
}

// ------------------------------------------------------------- update state

#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateState {
    pub from: String,
    pub to: String,
    pub backup: PathBuf,
    pub at: i64,
}

fn state_path(cfg: &Config) -> PathBuf {
    cfg.base_dir.join("update/state.json")
}

fn previous_bin(cfg: &Config) -> PathBuf {
    cfg.base_dir.join("bin/ambideploy.previous")
}

fn read_state(cfg: &Config) -> Option<UpdateState> {
    serde_json::from_slice(&std::fs::read(state_path(cfg)).ok()?).ok()
}

fn write_state(cfg: &Config, s: &UpdateState) -> Result<(), String> {
    let p = state_path(cfg);
    let tmp = p.with_extension("tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &p).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ update

pub struct UpdateOptions {
    pub version: Option<String>,
    pub from: Option<String>,
    pub dry_run: bool,
    pub yes: bool,
    /// Reinstall even if the version is the same.
    pub force: bool,
}

pub fn update(cfg: &Config, o: UpdateOptions) -> Result<(), String> {
    let current = ambideploy_core::VERSION;
    println!(
        "AmbiDeploy {current}: update{}",
        if o.dry_run { " (dry run)" } else { "" }
    );
    if !o.dry_run {
        require_root()?;
    }
    let bin = require_native(cfg)?;
    let keys = trusted_keys(cfg)?;
    let tag = match &o.version {
        Some(v) => tag_of(v),
        None => {
            println!(
                "  Looking up the latest release of {}",
                cfg.update.repository
            );
            latest_tag(&cfg.update.repository)?
        }
    };
    let (cur_v, new_v) = (
        Version::parse(current).ok_or("this build has no release version")?,
        Version::parse(&tag).ok_or_else(|| format!("'{tag}' is not a release version"))?,
    );
    if new_v < cur_v {
        return Err(format!(
            "{tag} is older than the installed {current}. Downgrades are not supported by \
             `update` because database migrations only go forward; use `ambideploy rollback` \
             right after an update instead."
        ));
    }
    if new_v == cur_v && !o.force {
        println!("Already at {tag}. Use --force to reinstall it.");
        return Ok(());
    }
    let source = match &o.from {
        Some(s) => Source::parse(s)?,
        None => Source::github(&cfg.update.repository, &tag),
    };

    println!("  Fetching and verifying {tag}");
    let stage = cfg.base_dir.join("update").join(&tag);
    let _ = std::fs::remove_dir_all(&stage);
    let staged = (|| {
        let (manifest, new_bin) = stage_release(&source, &tag, &keys, arch_name()?, &stage)?;
        let reported = output(&new_bin.display().to_string(), &["version"])?;
        let want = tag.trim_start_matches('v');
        if !reported.starts_with(&format!("ambideploy {want} ")) {
            return Err(format!(
                "the new binary reports '{}', expected {want}",
                reported.trim()
            ));
        }
        println!("     new binary runs: {}", reported.trim());
        Ok((manifest, new_bin))
    })();
    let (manifest, new_bin) = match staged {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(e);
        }
    };
    if !manifest.image.is_empty() {
        println!("     container image: {}", manifest.image);
    }
    if o.dry_run {
        println!("\nDry run: the release verified. Nothing was changed.");
        let _ = std::fs::remove_dir_all(&stage);
        return Ok(());
    }
    if let Err(e) = confirm(
        &format!(
            "Update {current} -> {tag}? Core and worker stop briefly (applications keep running) \
             and the proxy restarts at the end."
        ),
        o.yes,
    ) {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(e);
    }

    println!("  Stopping the control plane (applications keep running)");
    stop_control_plane()?;
    let ts = ambideploy_database::now();
    let backup_dir = cfg.backups_dir().join("pre-update");
    std::fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    set_mode(&backup_dir, 0o700)?;
    let backup = backup_dir.join(format!("ambideploy-{current}-to-{tag}-{ts}.tar.gz.ambibak"));
    println!("  Backing up the control plane");
    if let Err(e) = crate::backup_cmd::backup(cfg, Some(backup.clone()), None) {
        let _ = start_all(cfg);
        return Err(format!(
            "pre-update backup failed, nothing was changed: {e}"
        ));
    }

    println!("  Installing {tag}");
    let prev = previous_bin(cfg);
    // Keep the rollback point of the previous update until this one
    // succeeds: a failed update must leave `rollback` working as before.
    let old_state = read_state(cfg);
    let kept_prev = prev.with_file_name("ambideploy.previous.keep");
    let _ = std::fs::remove_file(&kept_prev);
    if prev.exists() {
        std::fs::rename(&prev, &kept_prev).map_err(|e| e.to_string())?;
    }
    install_file(&bin, &prev)?;
    install_file(&new_bin, &bin)?;
    write_state(
        cfg,
        &UpdateState {
            from: current.into(),
            to: tag.clone(),
            backup: backup.clone(),
            at: ts,
        },
    )?;

    println!("  Starting services and checking health");
    match start_all(cfg) {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(&stage);
            let _ = std::fs::remove_file(&kept_prev);
            // The new binary knows its own units (dashboard updates).
            let cfgp = cfg.base_dir.join("config/ambideploy.toml");
            if let Err(e) = run(
                &bin.display().to_string(),
                &[
                    "update",
                    "--refresh-units",
                    "--config",
                    &cfgp.display().to_string(),
                ],
            ) {
                println!("  warning: could not refresh the update units: {e}");
            }
            println!("\nUpdated to {tag}.");
            println!("  Pre-update backup: {}", backup.display());
            println!("  To go back: sudo ambideploy rollback");
            Ok(())
        }
        Err(e) => {
            println!("  {e}\n  Rolling back to {current}");
            match restore_previous(cfg, &bin, &prev, &backup, true) {
                Ok(()) => {
                    let _ = std::fs::remove_dir_all(&stage);
                    match old_state {
                        Some(s) if kept_prev.exists() => {
                            let _ = std::fs::rename(&kept_prev, &prev);
                            let _ = write_state(cfg, &s);
                        }
                        _ => {
                            let _ = std::fs::remove_file(state_path(cfg));
                        }
                    }
                    Err(format!(
                        "the update to {tag} failed ({e}); {current} was restored. \
                         See `journalctl -u ambideploy-core`."
                    ))
                }
                Err(r) => Err(format!(
                    "the update to {tag} failed ({e}) and the automatic rollback failed too \
                     ({r}). The pre-update backup is {}",
                    backup.display()
                )),
            }
        }
    }
}

// ------------------------------------------------- dashboard-requested update

/// Read and delete the request core wrote. The file lives in core's data
/// directory, so it is opened without following symlinks, must be a small
/// regular file, and its contents are never echoed back.
fn take_request(path: &Path) -> Result<String, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let read = (|| {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("cannot open the update request: {e}"))?;
        let meta = f.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err("the update request is not a regular file".to_string());
        }
        let mut buf = Vec::new();
        Read::by_ref(&mut f)
            .take(ambideploy_core::selfupdate::MAX_REQUEST as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.len() > ambideploy_core::selfupdate::MAX_REQUEST {
            return Err("the update request is too long".to_string());
        }
        let text = String::from_utf8(buf).map_err(|_| "the update request is not text")?;
        ambideploy_core::selfupdate::parse_version(&text)
            .map(ambideploy_core::selfupdate::tag)
            .ok_or_else(|| "the update request does not name a release version".to_string())
    })();
    // Always consume the request, so the path unit does not trigger again.
    let _ = std::fs::remove_file(path);
    read
}

fn write_status(cfg: &Config, st: &ambideploy_core::selfupdate::UpdateStatus) {
    let path = ambideploy_core::selfupdate::status_path(cfg);
    let res = (|| {
        let dir = path.parent().ok_or("no status directory")?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        set_mode(dir, 0o755)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(st).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        set_mode(&tmp, 0o644)?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
    })();
    if let Err(e) = res {
        eprintln!("cannot write the update status: {e}");
    }
}

/// `ambideploy update --from-request`, run as root by
/// `ambideploy-update.service` when core asks for an update.
pub fn update_from_request(cfg: &Config) -> Result<(), String> {
    use ambideploy_core::selfupdate::{UpdateStatus, request_path};
    require_root()?;
    let current = ambideploy_core::VERSION.to_string();
    let status = |state: &str, to: &str, message: String| UpdateStatus {
        state: state.into(),
        from: current.clone(),
        to: to.into(),
        message,
        at: ambideploy_database::now(),
    };
    let tag = match take_request(&request_path(cfg)) {
        Ok(t) => t,
        Err(e) => {
            write_status(cfg, &status("failed", "", e.clone()));
            return Err(e);
        }
    };
    println!("Update to {tag} requested from the dashboard");
    write_status(cfg, &status("running", &tag, String::new()));
    let res = update(
        cfg,
        UpdateOptions {
            version: Some(tag.clone()),
            from: None,
            dry_run: false,
            yes: true,
            force: false,
        },
    );
    match &res {
        Ok(()) => write_status(
            cfg,
            &status("succeeded", &tag, format!("Updated to {tag}.")),
        ),
        Err(e) => write_status(cfg, &status("failed", &tag, e.clone())),
    }
    res
}

/// Put `prev` back in place of `bin`, restore `backup` with that binary,
/// and start everything. `in_process`: this process *is* the previous
/// version, so it restores the backup itself.
fn restore_previous(
    cfg: &Config,
    bin: &Path,
    prev: &Path,
    backup: &Path,
    in_process: bool,
) -> Result<(), String> {
    stop_control_plane()?;
    let failed = bin.with_file_name("ambideploy.rolled-back");
    install_file(bin, &failed)?;
    install_file(prev, bin)?;
    if in_process {
        crate::backup_cmd::restore(cfg, backup, None, false)?;
    } else {
        // The restored database must be opened by the previous version:
        // the newer one would migrate it forward again.
        let st = Command::new(bin)
            .arg("restore")
            .arg(backup)
            .env(
                "AMBIDEPLOY_CONFIG",
                cfg.base_dir.join("config/ambideploy.toml"),
            )
            .status()
            .map_err(|e| e.to_string())?;
        if !st.success() {
            return Err(format!("restoring {} failed", backup.display()));
        }
    }
    start_all(cfg)
}

// ---------------------------------------------------------------- rollback

pub fn rollback(cfg: &Config, dry_run: bool, yes: bool) -> Result<(), String> {
    if !dry_run {
        require_root()?;
    }
    let bin = require_native(cfg)?;
    let state = read_state(cfg).ok_or(
        "there is no update to roll back (no update/state.json). Rollback is available after \
         `ambideploy update` until the next update.",
    )?;
    let prev = previous_bin(cfg);
    if !prev.exists() {
        return Err(format!("{} is missing", prev.display()));
    }
    if !state.backup.exists() {
        return Err(format!(
            "the pre-update backup {} is missing",
            state.backup.display()
        ));
    }
    let prev_version = output(&prev.display().to_string(), &["version"])?;
    println!(
        "Rollback {} -> {} ({}), updated {}",
        state.to,
        state.from,
        prev_version.trim(),
        ambideploy_dashboard::fmt_time(state.at)
    );
    println!("  Restores the database from {}", state.backup.display());
    println!(
        "  Changes made in the control plane since the update (new apps, domains, \
         deployments, settings) are lost. Running application containers are not touched."
    );
    if dry_run {
        println!("Dry run: nothing was changed.");
        return Ok(());
    }
    confirm("Roll back now?", yes)?;
    restore_previous(cfg, &bin, &prev, &state.backup, false)?;
    let _ = std::fs::remove_file(state_path(cfg));
    println!("\nRolled back to {}.", state.from);
    Ok(())
}

// --------------------------------------------------------------- uninstall

pub struct UninstallOptions {
    pub remove_containers: bool,
    pub remove_volumes: bool,
    pub purge: bool,
    pub purge_backups: bool,
    pub dry_run: bool,
    pub yes: bool,
}

/// What `uninstall` removes and keeps, in order.
pub fn uninstall_plan(cfg: &Config, o: &UninstallOptions) -> (Vec<String>, Vec<String>) {
    let mut remove = vec![
        "stop and disable the AmbiDeploy systemd services".to_string(),
        format!("{SYSTEMD_DIR}/ambideploy-{{worker,core,proxy}}.service, {TMPFILES}, {SYMLINK}"),
        format!("{}", cfg.base_dir.join("bin").display()),
    ];
    let mut keep = Vec::new();
    if o.remove_containers || o.remove_volumes {
        remove.push(format!(
            "application containers and networks labelled {MANAGED_LABEL}"
        ));
    } else {
        keep.push(format!(
            "application containers (label {MANAGED_LABEL}), which keep running"
        ));
    }
    if o.remove_volumes {
        remove.push(format!(
            "application and database volumes labelled {MANAGED_LABEL}"
        ));
    } else {
        keep.push("application and database volumes".into());
    }
    let state_dirs = [
        cfg.data_dir(),
        cfg.secrets_dir(),
        cfg.certs_dir(),
        cfg.proxy_state_dir(),
        cfg.worker_dir(),
        cfg.logs_dir(),
        cfg.base_dir.join("config"),
        cfg.base_dir.join("update"),
    ];
    let names = state_dirs
        .iter()
        .map(|d| d.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if o.purge {
        remove.push(format!("control-plane state: {names}"));
        remove.push(
            "system users ambideploy, ambideploy-proxy, ambideploy-worker and group ambideploy-ipc"
                .into(),
        );
    } else {
        keep.push(format!(
            "control-plane state (database, master key, certificates, configuration): {names}"
        ));
    }
    if o.purge_backups {
        remove.push(format!("backups: {}", cfg.backups_dir().display()));
    } else {
        keep.push(format!("backups: {}", cfg.backups_dir().display()));
    }
    (remove, keep)
}

fn docker_ids(args: &[&str]) -> Result<Vec<String>, String> {
    Ok(output("docker", args)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

pub fn uninstall(cfg: &Config, o: UninstallOptions) -> Result<(), String> {
    if o.purge_backups && !o.purge {
        return Err("--purge-backups needs --purge".into());
    }
    if !o.dry_run {
        require_root()?;
    }
    let (remove, keep) = uninstall_plan(cfg, &o);
    println!(
        "AmbiDeploy uninstall{}",
        if o.dry_run { " (dry run)" } else { "" }
    );
    println!("Will remove:");
    for r in &remove {
        println!("  - {r}");
    }
    println!("Will keep:");
    for k in &keep {
        println!("  - {k}");
    }
    if o.dry_run {
        println!("Dry run: nothing was changed.");
        return Ok(());
    }
    let destructive = o.remove_volumes || o.purge;
    confirm(
        if destructive {
            "This deletes data that cannot be recovered without a backup. Continue?"
        } else {
            "Continue?"
        },
        o.yes,
    )?;

    for u in [
        ambideploy_core::selfupdate::PATH_UNIT,
        ambideploy_core::selfupdate::SERVICE_UNIT,
    ] {
        if unit_installed(u) {
            let _ = run("systemctl", &["disable", "--now", u]);
            let _ = std::fs::remove_file(Path::new(SYSTEMD_DIR).join(u));
        }
    }
    for u in installed_units().into_iter().rev() {
        let _ = run("systemctl", &["disable", "--now", u]);
        let _ = std::fs::remove_file(Path::new(SYSTEMD_DIR).join(u));
    }
    let _ = std::fs::remove_file(TMPFILES);
    let _ = run("systemctl", &["daemon-reload"]);
    if std::fs::read_link(SYMLINK).is_ok_and(|t| t.starts_with(&cfg.base_dir)) {
        let _ = std::fs::remove_file(SYMLINK);
    }
    let _ = std::fs::remove_dir_all("/run/ambideploy");

    if o.remove_containers || o.remove_volumes {
        let filter = format!("label={MANAGED_LABEL}");
        let ids = docker_ids(&["ps", "-aq", "--filter", &filter])?;
        if !ids.is_empty() {
            let mut args = vec!["rm", "-f"];
            args.extend(ids.iter().map(String::as_str));
            run("docker", &args)?;
        }
        println!("  removed {} containers", ids.len());
        let nets = docker_ids(&["network", "ls", "-q", "--filter", &filter])?;
        for n in &nets {
            let _ = run("docker", &["network", "rm", n]);
        }
        println!("  removed {} networks", nets.len());
    }
    if o.remove_volumes {
        let filter = format!("label={MANAGED_LABEL}");
        let vols = docker_ids(&["volume", "ls", "-q", "--filter", &filter])?;
        for v in &vols {
            run("docker", &["volume", "rm", v])?;
        }
        println!("  removed {} volumes", vols.len());
    }

    let _ = std::fs::remove_dir_all(cfg.base_dir.join("bin"));
    if o.purge {
        for d in [
            cfg.data_dir(),
            cfg.secrets_dir(),
            cfg.certs_dir(),
            cfg.proxy_state_dir(),
            cfg.worker_dir(),
            cfg.logs_dir(),
            cfg.base_dir.join("config"),
            cfg.base_dir.join("update"),
        ] {
            let _ = std::fs::remove_dir_all(&d);
        }
        for user in ["ambideploy", "ambideploy-proxy", "ambideploy-worker"] {
            let _ = run("userdel", &[user]);
        }
        let _ = run("groupdel", &["ambideploy-ipc"]);
    }
    if o.purge_backups {
        let _ = std::fs::remove_dir_all(cfg.backups_dir());
        let _ = std::fs::remove_dir(&cfg.base_dir);
    }
    println!("\nAmbiDeploy was removed.");
    for k in &keep {
        println!("  kept: {k}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_requests_are_consumed_and_validated() {
        let dir = std::env::temp_dir().join(format!("ambi-req-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let req = dir.join("request");

        std::fs::write(&req, "v0.2.2\n").unwrap();
        assert_eq!(take_request(&req).unwrap(), "v0.2.2");
        assert!(!req.exists(), "request is consumed");

        std::fs::write(&req, "latest; rm -rf /").unwrap();
        assert!(take_request(&req).is_err());
        assert!(!req.exists());

        std::fs::write(&req, "v".repeat(500)).unwrap();
        assert!(take_request(&req).is_err());

        // A symlink planted by core is never followed.
        let secret = dir.join("secret");
        std::fs::write(&secret, "v9.9.9").unwrap();
        std::os::unix::fs::symlink(&secret, &req).unwrap();
        let e = take_request(&req).unwrap_err();
        assert!(!e.contains("9.9.9"), "{e}");
        assert!(!req.exists() && secret.exists());

        assert!(take_request(&req).is_err(), "missing request");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn version_ordering() {
        assert!(v("v0.2.0") > v("0.1.9"));
        assert!(v("1.0.0") > v("1.0.0-rc.2"));
        assert!(v("1.0.0-rc.10") > v("1.0.0-rc.2"));
        assert!(v("1.0.0-beta") > v("1.0.0-alpha.1"));
        assert!(v("1.0.0-alpha.1") > v("1.0.0-alpha"));
        assert_eq!(v("v1.2.3"), v("1.2.3"));
        for bad in [
            "1.2",
            "1.2.3.4",
            "x.1.2",
            "1.2.3-",
            "1.2.3-a..b",
            "",
            "1.02a.3",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
        assert_eq!(tag_of("0.1.0"), "v0.1.0");
        assert_eq!(tag_of("v0.1.0"), "v0.1.0");
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ambi-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A release directory with a tarball containing `binary`.
    fn make_release(dir: &Path, version: &str, binary: &[u8], key: &[u8]) {
        let arch = arch_name().unwrap();
        let tarball = format!("ambideploy-linux-{arch}.tar.gz");
        let f = std::fs::File::create(dir.join(&tarball)).unwrap();
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(f, Default::default()));
        for (name, data) in [
            ("./README.md", b"readme".as_slice()),
            ("./ambideploy", binary),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o755);
            h.set_cksum();
            b.append_data(&mut h, name, data).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap();
        write_release(
            dir,
            version,
            "abc",
            "ghcr.io/x/y@sha256:00",
            &[tarball],
            key,
        )
        .unwrap();
    }

    fn signing_key(dir: &Path) -> (Vec<u8>, [u8; 32]) {
        let kf = dir.join("release.key");
        let pk = keygen(&kf).unwrap();
        assert!(keygen(&kf).is_err(), "no overwrite");
        (std::fs::read(&kf).unwrap(), parse_key(&pk).unwrap())
    }

    #[test]
    fn signed_release_is_staged_and_verified() {
        let dir = tmp("ok");
        let (key, pk) = signing_key(&dir);
        let rel = dir.join("rel");
        std::fs::create_dir_all(&rel).unwrap();
        make_release(&rel, "0.9.0", b"#!new-binary", &key);
        let stage = dir.join("stage");
        let (m, bin) = stage_release(
            &Source::parse(rel.to_str().unwrap()).unwrap(),
            "0.9.0",
            &[pk],
            arch_name().unwrap(),
            &stage,
        )
        .unwrap();
        assert_eq!(m.version, "v0.9.0");
        assert_eq!(std::fs::read(&bin).unwrap(), b"#!new-binary");

        // Base64 keys (CI secrets) sign identically.
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&key);
        let rel2 = dir.join("rel2");
        std::fs::create_dir_all(&rel2).unwrap();
        make_release(&rel2, "0.9.0", b"#!new-binary", b64.as_bytes());
        assert!(
            stage_release(
                &Source::Dir(rel2),
                "v0.9.0",
                &[pk],
                arch_name().unwrap(),
                &dir.join("s2")
            )
            .is_ok()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tampering_and_untrusted_keys_are_refused() {
        let dir = tmp("bad");
        let (key, pk) = signing_key(&dir);
        let other = parse_key(&keygen(&dir.join("other.key")).unwrap()).unwrap();
        let arch = arch_name().unwrap();
        let stage = |rel: &Path, tag: &str, keys: &[[u8; 32]]| {
            stage_release(
                &Source::Dir(rel.to_path_buf()),
                tag,
                keys,
                arch,
                &dir.join("stage"),
            )
        };
        let fresh = |name: &str| {
            let rel = dir.join(name);
            std::fs::create_dir_all(&rel).unwrap();
            make_release(&rel, "1.0.0", b"bin", &key);
            rel
        };

        // Untrusted key, or no key at all.
        let rel = fresh("a");
        let e = stage(&rel, "v1.0.0", &[other]).unwrap_err();
        assert!(e.contains("does not verify"), "{e}");
        assert!(
            stage(&rel, "v1.0.0", &[])
                .unwrap_err()
                .contains("no release signing key")
        );

        // A valid manifest replayed for another version.
        let e = stage(&rel, "v1.0.1", &[pk]).unwrap_err();
        assert!(e.contains("not v1.0.1"), "{e}");

        // Edited manifest.
        let rel = fresh("b");
        let m = std::fs::read_to_string(rel.join(MANIFEST)).unwrap();
        std::fs::write(
            rel.join(MANIFEST),
            m.replace("\"commit\": \"abc\"", "\"commit\": \"evil\""),
        )
        .unwrap();
        assert!(
            stage(&rel, "v1.0.0", &[pk])
                .unwrap_err()
                .contains("does not verify")
        );

        // Replaced tarball.
        let rel = fresh("c");
        let tb = rel.join(format!("ambideploy-linux-{arch}.tar.gz"));
        let mut bytes = std::fs::read(&tb).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&tb, bytes).unwrap();
        assert!(
            stage(&rel, "v1.0.0", &[pk])
                .unwrap_err()
                .contains("checksum mismatch")
        );

        // Garbage signature.
        let rel = fresh("d");
        std::fs::write(rel.join(SIGNATURE), "zz").unwrap();
        assert!(stage(&rel, "v1.0.0", &[pk]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tarball_without_a_regular_binary_is_refused() {
        let dir = tmp("tar");
        let tb = dir.join("x.tar.gz");
        let f = std::fs::File::create(&tb).unwrap();
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(f, Default::default()));
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_cksum();
        b.append_link(&mut h, "ambideploy", "/etc/shadow").unwrap();
        b.into_inner().unwrap().finish().unwrap();
        assert!(extract_binary(&tb, &dir.join("out")).is_err());
        assert!(!dir.join("out").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sources_and_uninstall_plan() {
        assert!(Source::parse("http://example.com/x").is_err());
        assert!(Source::parse("ftp://example.com/x").is_err());
        assert!(Source::parse("/definitely/not/here").is_err());
        assert!(matches!(
            Source::parse("https://example.com/rel/").unwrap(),
            Source::Url(u) if u == "https://example.com/rel"
        ));

        let cfg = Config::default();
        let opts = |c, v, p, b| UninstallOptions {
            remove_containers: c,
            remove_volumes: v,
            purge: p,
            purge_backups: b,
            dry_run: true,
            yes: false,
        };
        let (remove, keep) = uninstall_plan(&cfg, &opts(false, false, false, false));
        let all = |l: &[String]| l.join("\n");
        assert!(all(&keep).contains("containers") && all(&keep).contains("volumes"));
        assert!(all(&keep).contains("backups") && all(&keep).contains("master key"));
        assert!(!all(&remove).contains("state"));
        let (remove, keep) = uninstall_plan(&cfg, &opts(true, true, true, false));
        assert!(all(&remove).contains("volumes") && all(&remove).contains("control-plane state"));
        assert!(all(&keep).contains("backups"));
        assert!(
            uninstall(&cfg, opts(false, false, false, true)).is_err(),
            "backups need --purge"
        );
    }
}
