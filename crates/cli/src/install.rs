//! Native installer (`ambideploy install`). Linux + systemd only.
//!
//! Idempotent: existing users, directories, secrets and the database are
//! kept. Never stops or replaces an existing reverse proxy: if ports 80/443
//! are taken the install aborts (or use `--external-proxy`).
//! All subprocesses use fixed argument arrays; no shell is ever invoked.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use ambideploy_core::config::Config;

pub struct InstallOptions {
    pub install_docker: bool,
    /// Docker Engine only, no build tooling: for small servers.
    pub lite: bool,
    pub port: u16,
    pub http_port: u16,
    pub https_port: u16,
    pub domain: Option<String>,
    /// Port of the HTTPS dashboard for other machines.
    pub remote_port: u16,
    pub local_only: bool,
    pub external_proxy: bool,
    pub dry_run: bool,
    pub non_interactive: bool,
    pub base_dir: PathBuf,
}

const CORE_USER: &str = "ambideploy";
const PROXY_USER: &str = "ambideploy-proxy";
const WORKER_USER: &str = "ambideploy-worker";
const IPC_GROUP: &str = "ambideploy-ipc";

struct Plan {
    dry: bool,
    steps: usize,
}

impl Plan {
    fn step(&mut self, msg: &str) {
        self.steps += 1;
        println!("[{:>2}] {msg}", self.steps);
    }
    /// Run a command (fixed argv). In dry-run mode only print it.
    fn run(&self, prog: &str, args: &[&str]) -> Result<(), String> {
        if self.dry {
            println!("     would run: {prog} {}", args.join(" "));
            return Ok(());
        }
        let out = Command::new(prog)
            .args(args)
            .output()
            .map_err(|e| format!("{prog}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "{prog} {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }
    fn write(&self, path: &Path, content: &str, mode: u32) -> Result<(), String> {
        if self.dry {
            println!(
                "     would write {} ({} bytes, mode {:o})",
                path.display(),
                content.len(),
                mode
            );
            return Ok(());
        }
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        std::fs::write(path, content).map_err(|e| format!("{}: {e}", path.display()))?;
        set_mode(path, mode)
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn ok(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn os_release() -> (String, String) {
    let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(|v| v.trim_matches('"').to_string())
            .unwrap_or_default()
    };
    (get("ID"), get("VERSION_ID"))
}

fn port_free(port: u16) -> bool {
    TcpListener::bind(("0.0.0.0", port)).is_ok()
}

pub fn run(o: InstallOptions) -> Result<(), String> {
    let mut p = Plan {
        dry: o.dry_run,
        steps: 0,
    };
    println!(
        "AmbiDeploy {} installer{}",
        ambideploy_core::VERSION,
        if o.dry_run { " (dry run)" } else { "" }
    );

    // 1. platform
    p.step("Detecting platform");
    if !cfg!(target_os = "linux") {
        return Err(
            "the native installer supports Linux only (use `ambideploy dev` on macOS)".into(),
        );
    }
    let (distro, version) = os_release();
    let arch = std::env::consts::ARCH;
    println!("     {distro} {version} / {arch}");
    if !matches!(distro.as_str(), "ubuntu" | "debian") {
        println!(
            "     warning: {distro} is not a tested distribution (Ubuntu 22.04/24.04, Debian 12)"
        );
    }
    if !matches!(arch, "x86_64" | "aarch64") {
        return Err(format!("unsupported architecture {arch}"));
    }

    // 2. privileges
    p.step("Checking privileges");
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 && !o.dry_run {
        return Err("run the installer as root (sudo ambideploy install)".into());
    }
    if !Path::new("/run/systemd/system").exists() && !o.dry_run {
        return Err(
            "systemd is required for the native installation. Plain Docker \
                    containers do not run systemd: use a VM or VPS, or the Docker Compose \
                    installation (INSTALL.md)"
                .into(),
        );
    }

    // 3. resources
    p.step("Checking memory and disk space");
    let mem_mb = sysinfo::System::new()
        .map(|mut s| {
            s.refresh_memory();
            s.total_memory() / 1024 / 1024
        })
        .map_err(|e| format!("cannot read memory information: {e}"))?;
    println!("     memory: {mem_mb} MiB");
    check_memory(mem_mb, o.lite)?;
    let free_gb = sysinfo::Disks::new_with_refreshed_list()
        .ok()
        .and_then(|d| {
            d.iter()
                .find(|d| d.mount_point() == Path::new("/"))
                .map(|d| d.available_space() / 1_073_741_824)
        })
        .unwrap_or(0);
    println!("     free disk on /: {free_gb} GiB");
    if !o.dry_run {
        check_disk(free_gb, o.lite)?;
    }

    // 4-6. docker
    p.step("Detecting Docker Engine, Compose and BuildKit");
    let docker = ok("docker", &["version", "--format", "{{.Server.Version}}"]);
    let compose = ok("docker", &["compose", "version"]);
    let buildx = ok("docker", &["buildx", "version"]);
    println!("     docker: {docker}, compose: {compose}, buildx: {buildx}");
    if !docker {
        if !o.install_docker {
            return Err("Docker Engine not found. Re-run with --install-docker to install it from Docker's official repository".into());
        }
        install_docker(&p, &distro, o.lite)?;
    } else if (!compose || !buildx) && o.install_docker && !o.lite {
        // Docker from Docker's repository: add the missing plugins.
        p.run(
            "apt-get",
            &[
                "install",
                "-y",
                "docker-buildx-plugin",
                "docker-compose-plugin",
            ],
        )?;
    }
    let git = ok("git", &["--version"]);
    let ssh = ok("ssh", &["-V"]);
    println!("     git: {git}, ssh: {ssh}");
    if (!git || !ssh) && o.install_docker && !o.lite {
        p.run("apt-get", &["install", "-y", "git", "openssh-client"])?;
    }
    if o.lite {
        println!(
            "     lite: only Docker Engine is installed. Deploy prebuilt images (Docker Hub, GHCR); \
             Git, Dockerfile and Compose applications need `ambideploy install --install-docker` without --lite"
        );
    } else if (!o.install_docker || o.dry_run) && (!compose || !buildx) {
        println!(
            "     warning: without the buildx and compose plugins, Dockerfile and Compose applications cannot be deployed (image applications work)"
        );
    }
    if !o.lite && !o.install_docker && (!git || !ssh) {
        println!(
            "     warning: git and ssh are needed to deploy from Git repositories (apt-get install git openssh-client)"
        );
    }

    // 7. ports
    p.step("Checking ports");
    let mut busy = Vec::new();
    if !port_free(o.port) && !Path::new("/etc/systemd/system/ambideploy-core.service").exists() {
        busy.push(o.port);
    }
    if !o.local_only
        && !port_free(o.remote_port)
        && !Path::new("/etc/systemd/system/ambideploy-core.service").exists()
    {
        busy.push(o.remote_port);
    }
    let reinstall = Path::new("/etc/systemd/system/ambideploy-proxy.service").exists();
    if !o.external_proxy && !reinstall {
        for port in [o.http_port, o.https_port] {
            if !port_free(port) {
                busy.push(port);
            }
        }
    }
    if !busy.is_empty() {
        return Err(format!(
            "port(s) {busy:?} are in use. AmbiDeploy never stops existing services. Free the ports, choose others (--http-port/--https-port/--port/--remote-port) or use --external-proxy"
        ));
    }

    // 8-9. directories
    p.step(&format!("Creating {}", o.base_dir.display()));
    let mut cfg = Config {
        base_dir: o.base_dir.clone(),
        ..Config::default()
    };
    cfg.core.listen = format!("127.0.0.1:{}", o.port)
        .parse()
        .map_err(|e| format!("{e}"))?;
    cfg.proxy.http_listen = format!("0.0.0.0:{}", o.http_port)
        .parse()
        .map_err(|e| format!("{e}"))?;
    cfg.proxy.https_listen = format!("0.0.0.0:{}", o.https_port)
        .parse()
        .map_err(|e| format!("{e}"))?;
    cfg.proxy.enabled = !o.external_proxy;
    cfg.core.public_url = o.domain.as_ref().map(|d| format!("https://{d}"));
    // With --domain the proxy also serves the dashboard there.
    cfg.core.public_domain = o.domain.clone();
    cfg.core.public_dashboard = o.domain.is_some() && !o.local_only;
    if !o.local_only {
        cfg.core.remote_listen = Some(std::net::SocketAddr::from(([0, 0, 0, 0], o.remote_port)));
    }
    for d in [
        cfg.data_dir(),
        cfg.secrets_dir(),
        cfg.certs_dir(),
        cfg.backups_dir(),
        cfg.logs_dir(),
        cfg.proxy_state_dir(),
        cfg.worker_dir(),
        o.base_dir.join("bin"),
        o.base_dir.join("config"),
    ] {
        if o.dry_run {
            println!("     would create {}", d.display());
        } else {
            std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
    }

    // 12. users and groups
    p.step("Creating system users");
    if !ok("getent", &["group", IPC_GROUP]) {
        p.run("groupadd", &["--system", IPC_GROUP])?;
    }
    for user in [CORE_USER, PROXY_USER, WORKER_USER] {
        if !ok("id", &["-u", user]) {
            p.run(
                "useradd",
                &[
                    "--system",
                    "--no-create-home",
                    "--home-dir",
                    "/nonexistent",
                    "--shell",
                    "/usr/sbin/nologin",
                    user,
                ],
            )?;
        }
        p.run("usermod", &["-aG", IPC_GROUP, user])?;
    }
    // Docker socket access == root. Only the worker gets it.
    p.run("usermod", &["-aG", "docker", WORKER_USER])?;

    // 10. secrets
    p.step("Generating encryption key and IPC tokens (existing ones are kept)");
    if !o.dry_run {
        for c in crate::secrets::ensure(&cfg)? {
            println!("     created {c}");
        }
    }
    let s = cfg.secrets_dir();
    let sd = s.display().to_string();
    p.run("chown", &[&format!("root:{CORE_USER}"), &sd])?;
    p.run("chmod", &["0750", &sd])?;
    let mk = cfg.master_key_path().display().to_string();
    p.run("chown", &[&format!("{CORE_USER}:{CORE_USER}"), &mk])?;
    p.run("chmod", &["0600", &mk])?;
    let wt = cfg.worker_token_path().display().to_string();
    p.run("chown", &[&format!("{WORKER_USER}:{CORE_USER}"), &wt])?;
    p.run("chmod", &["0640", &wt])?;
    let pt = cfg.proxy_token_path().display().to_string();
    p.run("chown", &[&format!("{PROXY_USER}:{CORE_USER}"), &pt])?;
    p.run("chmod", &["0640", &pt])?;
    // proxy and worker need to traverse the secrets dir for their own token
    p.run("chmod", &["0751", &sd])?;

    // binary
    p.step("Installing binary");
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let target = o.base_dir.join("bin/ambideploy");
    if exe != target {
        if o.dry_run {
            println!("     would copy {} -> {}", exe.display(), target.display());
        } else {
            let tmp = target.with_extension("new");
            std::fs::copy(&exe, &tmp).map_err(|e| e.to_string())?;
            set_mode(&tmp, 0o755)?;
            std::fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
        }
    }
    if !Path::new("/usr/local/bin/ambideploy").exists() {
        p.run(
            "ln",
            &[
                "-s",
                &target.display().to_string(),
                "/usr/local/bin/ambideploy",
            ],
        )?;
    }

    // config
    let cfg_path = o.base_dir.join("config/ambideploy.toml");
    if cfg_path.exists() {
        println!("     keeping existing {}", cfg_path.display());
        cfg = Config::load(Some(&cfg_path))?;
    } else {
        p.write(&cfg_path, &cfg.to_toml(), 0o644)?;
    }

    // 13. systemd
    p.step("Configuring systemd services");
    p.write(
        Path::new("/etc/tmpfiles.d/ambideploy.conf"),
        // setgid: sockets created inside inherit the IPC group, so core,
        // worker and proxy can reach each other's sockets (and nothing else).
        &format!("d /run/ambideploy 2770 root {IPC_GROUP} -\n"),
        0o644,
    )?;
    p.run(
        "systemd-tmpfiles",
        &["--create", "/etc/tmpfiles.d/ambideploy.conf"],
    )?;
    let bin = target.display().to_string();
    let cfgp = cfg_path.display().to_string();
    let base = o.base_dir.display().to_string();
    p.write(
        Path::new("/etc/systemd/system/ambideploy-worker.service"),
        &unit_worker(&bin, &cfgp, &base),
        0o644,
    )?;
    p.write(
        Path::new("/etc/systemd/system/ambideploy-core.service"),
        &unit_core(&bin, &cfgp, &base),
        0o644,
    )?;
    if cfg.proxy.enabled {
        p.write(
            Path::new("/etc/systemd/system/ambideploy-proxy.service"),
            &unit_proxy(&bin, &cfgp, &base),
            0o644,
        )?;
    }

    // ownership of state. The database and backups belong to core alone:
    // other local users must not read them (0700).
    for d in [cfg.data_dir(), cfg.backups_dir()] {
        let d = d.display().to_string();
        p.run("chown", &["-R", &format!("{CORE_USER}:{CORE_USER}"), &d])?;
        p.run("chmod", &["0700", &d])?;
    }
    p.run(
        "chown",
        &[
            "-R",
            &format!("{PROXY_USER}:{PROXY_USER}"),
            &cfg.proxy_state_dir().display().to_string(),
        ],
    )?;
    // Git checkouts and builds: worker only.
    let wd = cfg.worker_dir().display().to_string();
    p.run(
        "chown",
        &["-R", &format!("{WORKER_USER}:{WORKER_USER}"), &wd],
    )?;
    p.run("chmod", &["0700", &wd])?;

    // Updates requested from the dashboard (see core::selfupdate).
    install_update_units(&p, &cfg, &bin, &cfgp)?;

    // 15-18. database + services
    p.step("Initializing database and starting services");
    p.run("systemctl", &["daemon-reload"])?;
    // enable + restart (not `enable --now`) so that re-running the installer
    // applies a new binary, units or runtime-directory permissions. Order:
    // worker, then core, then proxy. Application containers keep running.
    let mut units = vec!["ambideploy-worker.service", "ambideploy-core.service"];
    if cfg.proxy.enabled {
        units.push("ambideploy-proxy.service");
    }
    for u in units {
        p.run("systemctl", &["enable", u])?;
        p.run("systemctl", &["restart", u])?;
    }
    if o.dry_run {
        println!("\nDry run complete. No changes were made.");
        return Ok(());
    }

    // 19. health
    p.step("Verifying service health");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let healthy = rt.block_on(async {
        for _ in 0..60 {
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
    });
    if !healthy {
        return Err(
            "control plane did not become healthy; check `journalctl -u ambideploy-core`".into(),
        );
    }
    if cfg.proxy.enabled {
        let proxy_up = rt.block_on(async {
            let addr = format!("127.0.0.1:{}", o.http_port).parse().expect("addr");
            for _ in 0..20 {
                if ambideploy_core::ipc::http_probe(addr, "localhost", None, Duration::from_secs(1))
                    .await
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            false
        });
        println!("     proxy listening on :{}: {proxy_up}", o.http_port);
    }
    // 20. first administrator. The database is written as root, then
    // everything in the data directory goes back to the control plane.
    let admin = create_first_admin(&cfg)?;
    p.run(
        "chown",
        &[
            "-R",
            &format!("{CORE_USER}:{CORE_USER}"),
            &cfg.data_dir().display().to_string(),
        ],
    )?;

    // 21. result
    println!("\nAmbiDeploy is installed.\n");
    print_access(&cfg, o.port);
    match admin {
        Some(password) => {
            println!("\n  Username:  {FIRST_ADMIN}\n  Password:  {password}");
            println!("\n  The password is shown only now. Change it under Account.");
        }
        None => println!("\n  Accounts already exist; sign in with yours."),
    }
    if o.non_interactive {
        println!("  (non-interactive mode)");
    }
    Ok(())
}

const FIRST_ADMIN: &str = "admin";

/// Smallest supported server: a "512 MB" VPS reports about 450-490 MiB.
const MIN_MEMORY_MB: u64 = 440;
/// Below this, server-side builds are likely to run out of memory.
const BUILD_MEMORY_MB: u64 = 900;

fn check_memory(mem_mb: u64, lite: bool) -> Result<(), String> {
    if mem_mb < MIN_MEMORY_MB {
        return Err(format!(
            "at least 512 MB of RAM is required (found {mem_mb} MiB)"
        ));
    }
    if mem_mb < BUILD_MEMORY_MB && !lite {
        println!(
            "     note: under 1 GiB of RAM, building on this server may run out of memory. \
             Deploy prebuilt images, consider --lite, and add swap"
        );
    }
    Ok(())
}

/// Free disk on `/` in GiB. Docker Engine alone needs about 0.5 GiB; images
/// and databases need the rest.
fn check_disk(free_gb: u64, lite: bool) -> Result<(), String> {
    let min = if lite { 2 } else { 3 };
    if free_gb < min {
        return Err(format!(
            "at least {min} GiB of free disk space is required (found {free_gb} GiB)"
        ));
    }
    if free_gb < 5 {
        println!(
            "     note: under 5 GiB free, keep images small and remove unused ones; \
             builds and database backups need space too"
        );
    }
    Ok(())
}

/// Create the owner account with a random password, if there is no account.
fn create_first_admin(cfg: &Config) -> Result<Option<String>, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let db = ambideploy_database::Db::open(&cfg.database_path())
            .await
            .map_err(|e| e.to_string())?;
        if db.count_users().await.map_err(|e| e.to_string())? > 0 {
            return Ok(None);
        }
        let password = ambideploy_security::random_token(15);
        let hash = ambideploy_security::hash_password(&password).map_err(|e| e.to_string())?;
        db.create_user(FIRST_ADMIN, &hash, "owner")
            .await
            .map_err(|e| e.to_string())?;
        Ok(Some(password))
    })
}

fn print_access(cfg: &Config, local_port: u16) {
    if cfg.core.public_dashboard
        && let Some(d) = &cfg.core.public_domain
    {
        println!("  Dashboard:  https://{d}   (needs DNS pointing here for its certificate)");
    }
    let Some(remote) = cfg.core.remote_listen else {
        println!(
            "  Dashboard (this machine only): http://{}",
            cfg.core.listen
        );
        println!(
            "  From your computer: ssh -L {local_port}:127.0.0.1:{local_port} <user>@<server>"
        );
        return;
    };
    let ip = ambideploy_api::remote_dashboard::primary_ip()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "<server-ip>".into());
    println!("  Dashboard:  https://{ip}:{}", remote.port());
    println!("  Behind NAT, use the server's public IP. Open the port in your firewall.");
    println!("  The browser warns because the certificate is self-signed.");
    let file = cfg
        .data_dir()
        .join(ambideploy_api::remote_dashboard::IDENTITY_FILE);
    let print = std::fs::read_to_string(file).ok().and_then(|pem| {
        let cert = &pem[pem.find("-----BEGIN CERTIFICATE")?..];
        ambideploy_security::pki::fingerprint(cert).ok()
    });
    if let Some(f) = print {
        println!("  Certificate SHA-256: {f}");
    }
}

fn install_docker(p: &Plan, distro: &str, lite: bool) -> Result<(), String> {
    println!("     installing Docker Engine from download.docker.com ({distro})");
    let (id, codename) = {
        let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let cn = text
            .lines()
            .find_map(|l| l.strip_prefix("VERSION_CODENAME="))
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
        (distro.to_string(), cn)
    };
    if !matches!(id.as_str(), "ubuntu" | "debian") || codename.is_empty() {
        return Err("automatic Docker installation supports Ubuntu and Debian only".into());
    }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => return Err(format!("unsupported architecture {a}")),
    };
    p.run("apt-get", &["update"])?;
    p.run("apt-get", &["install", "-y", "ca-certificates", "curl"])?;
    p.run("install", &["-m", "0755", "-d", "/etc/apt/keyrings"])?;
    let key_url = format!("https://download.docker.com/linux/{id}/gpg");
    p.run(
        "curl",
        &["-fsSL", &key_url, "-o", "/etc/apt/keyrings/docker.asc"],
    )?;
    p.run("chmod", &["a+r", "/etc/apt/keyrings/docker.asc"])?;
    let line = format!(
        "deb [arch={arch} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/{id} {codename} stable\n"
    );
    p.write(
        Path::new("/etc/apt/sources.list.d/docker.list"),
        &line,
        0o644,
    )?;
    p.run("apt-get", &["update"])?;
    let packages: &[&str] = if lite {
        // No rootless extras, Buildx or Compose: image applications only.
        &[
            "install",
            "-y",
            "--no-install-recommends",
            "docker-ce",
            "docker-ce-cli",
            "containerd.io",
        ]
    } else {
        &[
            "install",
            "-y",
            "docker-ce",
            "docker-ce-cli",
            "containerd.io",
            "docker-buildx-plugin",
            "docker-compose-plugin",
        ]
    };
    p.run("apt-get", packages)?;
    p.run("systemctl", &["enable", "--now", "docker"])?;
    Ok(())
}

fn hardening(base: &str) -> String {
    format!(
        "NoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\nProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\nRestrictSUIDSGID=true\nLockPersonality=true\nReadOnlyPaths={base}\n"
    )
}

pub fn unit_worker(bin: &str, cfg: &str, base: &str) -> String {
    format!(
        "[Unit]\nDescription=AmbiDeploy privileged Docker worker\nAfter=docker.service network-online.target\nRequires=docker.service\n\n[Service]\nType=simple\nUser={WORKER_USER}\nGroup={IPC_GROUP}\nSupplementaryGroups=docker\nExecStart={bin} serve worker --config {cfg}\nRestart=always\nRestartSec=2\nUMask=0007\nMemoryMax=1G\n{}ReadWritePaths=/run/ambideploy /var/run/docker.sock {base}/worker\n\n[Install]\nWantedBy=multi-user.target\n",
        hardening(base)
    )
}

/// Watches for update requests written by core.
pub fn unit_update_path(request: &str) -> String {
    format!(
        "[Unit]\nDescription=AmbiDeploy update requests from the dashboard\n\n[Path]\nPathExists={request}\nUnit={}\n\n[Install]\nWantedBy=multi-user.target\n",
        ambideploy_core::selfupdate::SERVICE_UNIT
    )
}

/// Runs the signed update as root. Not hardened: it replaces the binary and
/// restarts the other units, exactly like `sudo ambideploy update`.
pub fn unit_update_service(bin: &str, cfg: &str) -> String {
    format!(
        "[Unit]\nDescription=AmbiDeploy update requested from the dashboard\n\n[Service]\nType=oneshot\nExecStart={bin} update --from-request --config {cfg}\nTimeoutStartSec=1800\n"
    )
}

fn install_update_units(p: &Plan, cfg: &Config, bin: &str, cfgp: &str) -> Result<(), String> {
    use ambideploy_core::selfupdate::{PATH_UNIT, SERVICE_UNIT, request_path};
    let req = request_path(cfg);
    if let Some(dir) = req.parent() {
        let d = dir.display().to_string();
        p.run(
            "install",
            &["-d", "-m", "0700", "-o", CORE_USER, "-g", CORE_USER, &d],
        )?;
    }
    p.write(
        &Path::new("/etc/systemd/system").join(SERVICE_UNIT),
        &unit_update_service(bin, cfgp),
        0o644,
    )?;
    p.write(
        &Path::new("/etc/systemd/system").join(PATH_UNIT),
        &unit_update_path(&req.display().to_string()),
        0o644,
    )?;
    p.run("systemctl", &["daemon-reload"])?;
    p.run("systemctl", &["enable", "--now", PATH_UNIT])
}

/// `ambideploy update --refresh-units`: (re)write the dashboard update
/// units of an existing installation.
pub fn write_update_units(cfg: &Config) -> Result<(), String> {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        return Err("run as root".into());
    }
    let p = Plan {
        dry: false,
        steps: 0,
    };
    let bin = cfg.base_dir.join("bin/ambideploy").display().to_string();
    let cfgp = cfg
        .base_dir
        .join("config/ambideploy.toml")
        .display()
        .to_string();
    install_update_units(&p, cfg, &bin, &cfgp)
}

pub fn unit_core(bin: &str, cfg: &str, base: &str) -> String {
    format!(
        "[Unit]\nDescription=AmbiDeploy control plane\nAfter=ambideploy-worker.service\nWants=ambideploy-worker.service\n\n[Service]\nType=simple\nUser={CORE_USER}\nGroup={CORE_USER}\nSupplementaryGroups={IPC_GROUP}\nExecStart={bin} serve core --config {cfg}\nRestart=always\nRestartSec=2\nUMask=0007\nMemoryMax=512M\n{}ReadWritePaths={base}/data {base}/backups {base}/certs /run/ambideploy\n\n[Install]\nWantedBy=multi-user.target\n",
        hardening(base)
    )
}

pub fn unit_proxy(bin: &str, cfg: &str, base: &str) -> String {
    format!(
        "[Unit]\nDescription=AmbiDeploy Pingora reverse proxy\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nUser={PROXY_USER}\nGroup={PROXY_USER}\nSupplementaryGroups={IPC_GROUP}\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nExecStart={bin} serve proxy --config {cfg}\nRestart=always\nRestartSec=1\nUMask=0007\nLimitNOFILE=65536\nMemoryMax=256M\n{}ReadWritePaths={base}/proxy /run/ambideploy\n\n[Install]\nWantedBy=multi-user.target\n",
        hardening(base)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_units_run_only_the_request_handler() {
        let p = unit_update_path("/opt/ambideploy/data/update/request");
        assert!(p.contains("PathExists=/opt/ambideploy/data/update/request"));
        assert!(p.contains("Unit=ambideploy-update.service"));
        let s = unit_update_service("/opt/ambideploy/bin/ambideploy", "/c.toml");
        assert!(s.contains(
            "ExecStart=/opt/ambideploy/bin/ambideploy update --from-request --config /c.toml"
        ));
        assert!(s.contains("Type=oneshot"));
    }

    #[test]
    fn small_servers_pass_the_resource_checks() {
        // A "512 MB" VPS reports less than 512 MiB.
        assert!(check_memory(470, true).is_ok());
        assert!(check_memory(470, false).is_ok());
        assert!(check_memory(300, true).is_err());
        assert!(check_disk(2, true).is_ok());
        assert!(check_disk(2, false).is_err());
        assert!(check_disk(3, false).is_ok());
        assert!(check_disk(1, true).is_err());
    }

    #[test]
    fn units_are_hardened_and_scoped() {
        let w = unit_worker(
            "/opt/ambideploy/bin/ambideploy",
            "/c.toml",
            "/opt/ambideploy",
        );
        assert!(w.contains("SupplementaryGroups=docker"));
        assert!(w.contains("NoNewPrivileges=true"));
        let p = unit_proxy("/b", "/c", "/opt/ambideploy");
        assert!(p.contains("CAP_NET_BIND_SERVICE"));
        assert!(!p.contains("docker"), "proxy must never get Docker access");
        let c = unit_core("/b", "/c", "/opt/ambideploy");
        assert!(
            !c.contains("SupplementaryGroups=docker"),
            "core must never get Docker access"
        );
        assert!(c.contains("User=ambideploy\n"));
    }
}
