//! `ambideploy`: the single AmbiDeploy executable.
//!
//! One file contains every component. Each service runs as its own process
//! and system user: `serve worker` (Docker access), `serve core` (API +
//! dashboard, no Docker access), `serve proxy` (Pingora, no Docker or DB
//! access).

mod backup_cmd;
mod client;
mod dev;
mod docker_init;
mod install;
mod secrets;
mod serve;
mod update;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use ambideploy_core::config::{Config, DEFAULT_BASE_DIR};

#[derive(Parser)]
#[command(
    name = "ambideploy",
    version = ambideploy_core::VERSION,
    about = "Self-hosted PaaS with a native Pingora reverse proxy"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Role {
    Core,
    Worker,
    Proxy,
}

#[derive(Subcommand)]
enum Cmd {
    /// Install AmbiDeploy on this server (Linux, systemd, run as root)
    Install {
        /// Install Docker Engine from Docker's official apt repository if missing
        #[arg(long)]
        install_docker: bool,
        /// Small servers: install only Docker Engine (no Buildx, Compose or
        /// Git), without recommended packages. Image applications only
        #[arg(long)]
        lite: bool,
        /// Dashboard port (bound to 127.0.0.1)
        #[arg(long, default_value_t = 8000)]
        port: u16,
        #[arg(long, default_value_t = 80)]
        http_port: u16,
        #[arg(long, default_value_t = 443)]
        https_port: u16,
        /// Public domain for the dashboard
        #[arg(long)]
        domain: Option<String>,
        /// HTTPS port of the dashboard for other machines
        #[arg(long, default_value_t = 8443)]
        remote_port: u16,
        /// Keep the dashboard reachable only from this machine
        #[arg(long)]
        local_only: bool,
        /// Do not run the built-in Pingora proxy (use an existing reverse proxy)
        #[arg(long)]
        external_proxy: bool,
        /// Print what would be done without changing anything
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        non_interactive: bool,
        /// Installation directory
        #[arg(long, default_value = DEFAULT_BASE_DIR)]
        base_dir: PathBuf,
    },
    /// Run one service (used by systemd)
    Serve {
        #[arg(value_enum)]
        role: Role,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Run worker, core and proxy locally for development
    Dev {
        #[arg(long, default_value = "./dev-data")]
        dir: PathBuf,
        #[arg(long, default_value_t = 8080)]
        http_port: u16,
        #[arg(long, default_value_t = 8000)]
        dashboard_port: u16,
        /// Publish containers on 127.0.0.1 ports instead of using container IPs
        #[arg(long)]
        host_loopback: bool,
    },
    /// Generate a one-time administrator setup link (only before the first account exists)
    SetupToken {
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Show service and component status
    Status,
    /// Start all AmbiDeploy services
    Start,
    /// Stop all AmbiDeploy services (application containers keep running)
    Stop,
    /// Restart all AmbiDeploy services
    Restart,
    /// Follow service logs (journald)
    Logs {
        #[arg(value_enum)]
        role: Option<Role>,
    },
    /// Check the local environment for problems
    Doctor {
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Back up the control plane (database, configuration) to a file
    Backup {
        /// Output file (default: ./ambideploy-control-plane-<time>.tar.gz.ambibak)
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Protect with this passphrase (file) and include the master key, so
        /// the backup can rebuild the installation on a new server
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Restore a control-plane backup (stop AmbiDeploy first)
    Restore {
        file: PathBuf,
        /// Passphrase file for portable backups
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Verify the backup and show its contents without changing anything
        #[arg(long)]
        dry_run: bool,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Update a native installation to a newer signed release
    Update {
        /// Release to install, e.g. v0.2.0 (default: the latest release)
        #[arg(long)]
        version: Option<String>,
        /// Take release files from this directory or https:// base URL
        /// instead of the GitHub release
        #[arg(long)]
        from: Option<String>,
        /// Download and verify the release without changing anything
        #[arg(long)]
        dry_run: bool,
        /// Do not ask for confirmation
        #[arg(long, short)]
        yes: bool,
        /// Reinstall the same version
        #[arg(long)]
        force: bool,
        /// Install the release the dashboard asked for (run by the
        /// ambideploy-update service, not by hand)
        #[arg(long, hide = true, conflicts_with_all = ["version", "from", "dry_run", "force"])]
        from_request: bool,
        /// Write the systemd units for dashboard updates and exit (run by
        /// `update` with the new binary)
        #[arg(long, hide = true)]
        refresh_units: bool,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Undo the last update: previous binary and pre-update database
    Rollback {
        #[arg(long)]
        dry_run: bool,
        #[arg(long, short)]
        yes: bool,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Remove AmbiDeploy. Keeps application containers, volumes, data and
    /// backups unless told otherwise
    Uninstall {
        /// Also remove application containers and networks
        #[arg(long)]
        remove_containers: bool,
        /// Also remove application and database volumes (implies containers)
        #[arg(long)]
        remove_volumes: bool,
        /// Also delete the database, master key, certificates, configuration
        /// and system users
        #[arg(long)]
        purge: bool,
        /// With --purge: also delete backups
        #[arg(long)]
        purge_backups: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, short)]
        yes: bool,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Release tooling for maintainers (signing keys and manifests)
    #[command(hide = true)]
    Release {
        #[command(subcommand)]
        cmd: ReleaseCmd,
    },
    /// Account recovery, run on the server itself
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Run this server as a remote agent of another AmbiDeploy
    Agent {
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// Print the version
    Version,
    /// Exit 0 if the given local service answers (container health checks)
    #[command(hide = true)]
    Healthcheck {
        #[arg(value_enum)]
        role: Role,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Initialise secrets for the Docker Compose installation (run by the
    /// compose `init` service as root; not needed for native installs)
    #[command(hide = true)]
    DockerInit {
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long, default_value = "/export/worker")]
        worker_secrets: PathBuf,
        #[arg(long, default_value = "/export/proxy")]
        proxy_secrets: PathBuf,
        #[arg(long, default_value_t = 10001)]
        uid: u32,
        #[arg(long, default_value_t = 10001)]
        gid: u32,
    },
    /// Manage applications (needs AMBIDEPLOY_TOKEN)
    App {
        #[command(subcommand)]
        cmd: AppCmd,
    },
    /// Inspect and control the Pingora proxy (needs AMBIDEPLOY_TOKEN)
    Proxy {
        #[command(subcommand)]
        cmd: ProxyCmd,
    },
    /// HTTPS certificates (needs AMBIDEPLOY_TOKEN)
    Ssl {
        #[command(subcommand)]
        cmd: SslCmd,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Enroll with a join code from the Servers page
    Join {
        #[arg(env = "AMBIDEPLOY_JOIN_CODE")]
        code: String,
        #[arg(long, default_value = "/opt/ambideploy/agent")]
        dir: PathBuf,
    },
    /// Report to the control plane until stopped
    Run {
        #[arg(long, default_value = "/opt/ambideploy/agent")]
        dir: PathBuf,
        /// Also run deployments on this server's Docker Engine. Access to
        /// Docker is equivalent to root: the control plane gets that power.
        #[arg(long)]
        docker: bool,
        #[arg(long, default_value = "/var/run/docker.sock")]
        docker_socket: PathBuf,
        /// Where `agent proxy` gets its configuration from (with --docker)
        #[arg(long, default_value = "/opt/ambideploy/agent-proxy")]
        proxy_dir: PathBuf,
    },
    /// Run this server's reverse proxy for applications deployed to it
    Proxy {
        #[arg(long, default_value = "/opt/ambideploy/agent-proxy")]
        dir: PathBuf,
        #[arg(long, default_value_t = 80)]
        http_port: u16,
        #[arg(long, default_value_t = 443)]
        https_port: u16,
    },
}

#[derive(Subcommand)]
enum UserCmd {
    /// Give a user a new random password and end their sessions and tokens
    ResetPassword {
        username: String,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Turn off two-factor authentication for someone who lost their device
    Disable2fa {
        username: String,
        #[arg(long, env = "AMBIDEPLOY_CONFIG")]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ReleaseCmd {
    /// Generate an Ed25519 release signing key (PKCS#8); prints the public key
    Keygen { out: PathBuf },
    /// Write and sign release-manifest.json for files in a directory
    Sign {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long, default_value = "")]
        commit: String,
        #[arg(long, default_value = "")]
        image: String,
        /// Signing key file; otherwise AMBIDEPLOY_RELEASE_SIGNING_KEY (base64 PKCS#8)
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// File names inside --dir to list in the manifest
        #[arg(required = true)]
        files: Vec<String>,
    },
    /// Verify a release directory against a public key (hex)
    Verify {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        version: String,
    },
}

#[derive(Subcommand)]
enum SslCmd {
    /// List stored certificates
    List,
    /// HTTPS status of every domain with HTTPS enabled
    Status,
    /// Request renewal now (all names, or one domain)
    Renew { domain: Option<String> },
    /// Show the certificate that covers a domain
    Inspect { domain: String },
}

#[derive(Subcommand)]
enum AppCmd {
    /// List applications
    List,
    /// Deploy an application by id
    Deploy { id: String },
    /// Roll back to a previous successful deployment id
    Rollback { deployment_id: String },
    /// Show recent deployments of an application
    Deployments { id: String },
    /// Print a deployment's logs
    Logs { deployment_id: String },
}

#[derive(Subcommand)]
enum ProxyCmd {
    /// Proxy status: routing table version, routes and upstream health
    Status,
    /// Active route snapshot
    Routes,
    /// Rebuild and republish routes from the database
    Reload,
    /// Validate the stored routes exactly as the proxy would
    Validate,
}

/// Needs read/write access to the database, i.e. root on a native install.
fn disable_2fa(cfg: &Config, username: &str) -> Result<(), String> {
    let path = cfg.database_path();
    if !path.exists() {
        return Err(format!("no database at {}", path.display()));
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let db = ambideploy_database::Db::open(&path)
            .await
            .map_err(|e| e.to_string())?;
        let user = db
            .get_user_by_username(username)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no user named {username}"))?;
        db.disable_totp(&user.id).await.map_err(|e| e.to_string())?;
        db.audit(
            None,
            "auth.2fa_disabled_cli",
            Some(&user.username),
            None,
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
        println!("Two-factor authentication is off for {}.", user.username);
        Ok(())
    })
}

/// Returns the new password.
fn reset_password(cfg: &Config, username: &str) -> Result<String, String> {
    let path = cfg.database_path();
    if !path.exists() {
        return Err(format!("no database at {}", path.display()));
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let db = ambideploy_database::Db::open(&path)
            .await
            .map_err(|e| e.to_string())?;
        let user = db
            .get_user_by_username(username)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no user named {username}"))?;
        let password = ambideploy_security::random_token(15);
        let hash = ambideploy_security::hash_password(&password).map_err(|e| e.to_string())?;
        db.set_password(&user.id, &hash, "", true)
            .await
            .map_err(|e| e.to_string())?;
        db.audit(
            None,
            "auth.password_reset_cli",
            Some(&user.username),
            None,
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(password)
    })
}

fn agent(cmd: AgentCmd) -> Result<(), String> {
    // Pingora runs its own runtime, so this one cannot be inside another.
    if let AgentCmd::Proxy {
        dir,
        http_port,
        https_port,
    } = &cmd
    {
        init_tracing();
        return serve::agent_proxy(dir, *http_port, *https_port);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        match cmd {
            AgentCmd::Join { code, dir } => {
                ambideploy_api::agent_client::join(&code, &dir).await?;
                println!("Joined. Start the agent with: ambideploy agent run");
                Ok(())
            }
            AgentCmd::Run {
                dir,
                docker,
                docker_socket,
                proxy_dir,
            } => {
                init_tracing();
                let executor = if docker {
                    Some(agent_executor(&dir, &docker_socket).await?)
                } else {
                    None
                };
                if docker {
                    let (agent_dir, proxy_dir) = (dir.clone(), proxy_dir);
                    tokio::spawn(async move {
                        if let Err(e) =
                            ambideploy_api::agent_proxy::serve(agent_dir, proxy_dir).await
                        {
                            tracing::error!(error = %e, "proxy relay failed");
                        }
                    });
                }
                ambideploy_api::agent_client::run(&dir, executor).await
            }
            AgentCmd::Proxy { .. } => unreachable!("handled above"),
        }
    })
}

/// The worker, in the agent's own process.
async fn agent_executor(
    dir: &std::path::Path,
    docker_socket: &std::path::Path,
) -> Result<ambideploy_api::agent_exec::Executor, String> {
    use ambideploy_core::config::UpstreamMode;
    let docker =
        ambideploy_worker::docker::DockerOps::connect(docker_socket, UpstreamMode::ContainerIp)
            .map_err(|e| e.to_string())?
            .negotiate()
            .await
            .map_err(|e| format!("cannot reach Docker: {e}"))?;
    let token = ambideploy_security::random_token(32);
    let state = ambideploy_worker::WorkerState::new(
        docker,
        token.clone(),
        ambideploy_worker::build::BuildEnv::new(dir.join("work"), docker_socket.to_path_buf()),
        1,
    );
    Ok(ambideploy_api::agent_exec::Executor::new(
        ambideploy_worker::router(state),
        token,
    ))
}

const UNITS: [&str; 3] = [
    "ambideploy-worker.service",
    "ambideploy-core.service",
    "ambideploy-proxy.service",
];

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("AMBIDEPLOY_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info,pingora=warn"));
    let json = std::env::var("AMBIDEPLOY_LOG_FORMAT").is_ok_and(|v| v == "json");
    let b = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true);
    if json { b.json().init() } else { b.init() }
}

/// Probe one local service: core over HTTP, worker and proxy over their
/// authenticated Unix sockets.
fn healthcheck(cfg: &Config, role: Role) -> Result<(), String> {
    use std::time::Duration;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let t = Duration::from_secs(4);
    let ok = rt.block_on(async {
        match role {
            Role::Core => Ok(ambideploy_core::ipc::http_probe(
                cfg.core.listen,
                "localhost",
                Some("/api/v1/health"),
                t,
            )
            .await),
            Role::Worker => {
                let token = secrets::read_token(&cfg.worker_token_path())?;
                ambideploy_core::ipc::request(
                    &cfg.worker.socket,
                    "GET",
                    "/v1/system",
                    &token,
                    None,
                    t,
                )
                .await
                .map(|r| r.is_success())
                .map_err(|e| e.to_string())
            }
            Role::Proxy => {
                let token = secrets::read_token(&cfg.proxy_token_path())?;
                ambideploy_core::ipc::request(
                    &cfg.proxy.admin_socket,
                    "GET",
                    "/status",
                    &token,
                    None,
                    t,
                )
                .await
                .map(|r| r.is_success())
                .map_err(|e| e.to_string())
            }
        }
    })?;
    if ok {
        Ok(())
    } else {
        Err("service is not healthy".into())
    }
}

/// Create a setup token if no user exists yet; returns the setup URL.
pub fn setup_token_url(cfg: &Config) -> Result<Option<String>, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        std::fs::create_dir_all(cfg.data_dir()).map_err(|e| e.to_string())?;
        let db = ambideploy_database::Db::open(&cfg.database_path())
            .await
            .map_err(|e| e.to_string())?;
        if db.count_users().await.map_err(|e| e.to_string())? > 0 {
            return Ok(None);
        }
        let token = ambideploy_security::random_token(24);
        db.create_setup_token(&ambideploy_security::sha256_hex(token.as_bytes()), 3600)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Some(format!(
            "http://{}/setup?token={token}",
            cfg.core.listen
        )))
    })
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let st = std::process::Command::new("systemctl")
        .args(args)
        .status()
        .map_err(|e| format!("systemctl: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("systemctl {} failed", args.join(" ")))
    }
}

fn installed_units() -> Vec<&'static str> {
    UNITS
        .into_iter()
        .filter(|u| std::path::Path::new(&format!("/etc/systemd/system/{u}")).exists())
        .collect()
}

fn doctor(cfg: &Config) -> Result<(), String> {
    let mut problems = 0;
    let mut check = |name: &str, ok: bool, hint: &str| {
        println!("{} {name}", if ok { "✔" } else { "✘" });
        if !ok {
            println!("    {hint}");
            problems += 1;
        }
    };
    let docker = std::process::Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .output();
    check(
        "Docker Engine reachable",
        docker.as_ref().is_ok_and(|o| o.status.success()),
        "install Docker or start the daemon",
    );
    check(
        "Docker Compose v2",
        std::process::Command::new("docker")
            .args(["compose", "version"])
            .output()
            .is_ok_and(|o| o.status.success()),
        "install the docker-compose-plugin package",
    );
    check(
        "configuration readable",
        Config::load(None).is_ok(),
        "fix the TOML syntax in the config file",
    );
    check(
        "encryption key present",
        cfg.master_key_path().exists(),
        "run `ambideploy install` to generate it",
    );
    check(
        "worker socket present",
        cfg.worker.socket.exists(),
        "is ambideploy-worker running?",
    );
    check(
        "route sync socket present",
        cfg.proxy.routes_socket.exists(),
        "is ambideploy-core running?",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dir_gid = cfg
            .worker
            .socket
            .parent()
            .and_then(|d| std::fs::metadata(d).ok())
            .map(|m| m.gid());
        let ok = [
            &cfg.worker.socket,
            &cfg.proxy.routes_socket,
            &cfg.proxy.admin_socket,
        ]
        .iter()
        .filter_map(|s| std::fs::metadata(s).ok())
        .all(|m| Some(m.gid()) == dir_gid);
        check(
            "IPC sockets share the runtime directory's group",
            ok,
            "the runtime directory must be setgid (mode 2770): re-run `ambideploy install`, then `ambideploy restart`",
        );
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let core = rt.block_on(ambideploy_core::ipc::http_probe(
        cfg.core.listen,
        "localhost",
        Some("/api/v1/health"),
        std::time::Duration::from_secs(2),
    ));
    check("control plane healthy", core, "see `ambideploy logs core`");
    if cfg.proxy.enabled {
        let addr = std::net::SocketAddr::new(
            "127.0.0.1".parse().expect("ip"),
            cfg.proxy.http_listen.port(),
        );
        let proxy = rt.block_on(ambideploy_core::ipc::http_probe(
            addr,
            "localhost",
            None,
            std::time::Duration::from_secs(2),
        ));
        check(
            "Pingora proxy accepting connections",
            proxy,
            "see `ambideploy logs proxy`",
        );
    }
    if problems == 0 {
        Ok(())
    } else {
        Err(format!("{problems} problem(s) found"))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::Healthcheck { role, config } => {
            Config::load(config.as_deref()).and_then(|cfg| healthcheck(&cfg, role))
        }
        Cmd::DockerInit {
            config,
            worker_secrets,
            proxy_secrets,
            uid,
            gid,
        } => Config::load(config.as_deref()).and_then(|cfg| {
            docker_init::run(
                &cfg,
                &docker_init::Options {
                    worker_secrets,
                    proxy_secrets,
                    service_uid: uid,
                    service_gid: gid,
                },
            )
        }),
        Cmd::User {
            cmd: UserCmd::ResetPassword { username, config },
        } => Config::load(config.as_deref()).and_then(|c| {
            let password = reset_password(&c, &username)?;
            println!("New password for {username} (shown only now): {password}");
            Ok(())
        }),
        Cmd::User {
            cmd: UserCmd::Disable2fa { username, config },
        } => Config::load(config.as_deref()).and_then(|c| disable_2fa(&c, &username)),
        Cmd::Agent { cmd } => agent(cmd),
        Cmd::Version => {
            println!(
                "ambideploy {} ({}/{})",
                ambideploy_core::VERSION,
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            Ok(())
        }
        Cmd::Serve { role, config } => {
            init_tracing();
            match Config::load(config.as_deref()) {
                Ok(cfg) => match role {
                    Role::Core => serve::core(cfg),
                    Role::Worker => serve::worker(cfg),
                    Role::Proxy => serve::proxy(cfg),
                },
                Err(e) => Err(e),
            }
        }
        Cmd::Install {
            install_docker,
            lite,
            port,
            http_port,
            https_port,
            domain,
            remote_port,
            local_only,
            external_proxy,
            dry_run,
            non_interactive,
            base_dir,
        } => install::run(install::InstallOptions {
            install_docker,
            lite,
            port,
            http_port,
            https_port,
            domain,
            remote_port,
            local_only,
            external_proxy,
            dry_run,
            non_interactive,
            base_dir,
        }),
        Cmd::Dev {
            dir,
            http_port,
            dashboard_port,
            host_loopback,
        } => dev::run(dev::DevOptions {
            dir,
            http_port,
            dashboard_port,
            host_loopback,
        }),
        Cmd::SetupToken { config } => {
            Config::load(config.as_deref()).and_then(|cfg| match setup_token_url(&cfg)? {
                Some(u) => {
                    println!("Setup link (valid for 60 minutes):\n  {u}");
                    Ok(())
                }
                None => Err("an administrator account already exists".into()),
            })
        }
        Cmd::Status => {
            for u in installed_units() {
                let active = std::process::Command::new("systemctl")
                    .args(["is-active", u])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_else(|_| "unknown".into());
                println!("{u:32} {active}");
            }
            Config::load(None).and_then(|c| doctor(&c))
        }
        Cmd::Start => installed_units()
            .into_iter()
            .try_for_each(|u| systemctl(&["start", u])),
        Cmd::Stop => installed_units()
            .into_iter()
            .rev()
            .try_for_each(|u| systemctl(&["stop", u])),
        Cmd::Restart => installed_units()
            .into_iter()
            .try_for_each(|u| systemctl(&["restart", u])),
        Cmd::Logs { role } => {
            let mut args = vec!["-f", "-n", "200"];
            let units: Vec<&str> = match role {
                Some(Role::Core) => vec![UNITS[1]],
                Some(Role::Worker) => vec![UNITS[0]],
                Some(Role::Proxy) => vec![UNITS[2]],
                None => UNITS.to_vec(),
            };
            for u in &units {
                args.push("-u");
                args.push(u);
            }
            std::process::Command::new("journalctl")
                .args(&args)
                .status()
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        Cmd::Update {
            refresh_units: true,
            config,
            ..
        } => Config::load(config.as_deref()).and_then(|c| install::write_update_units(&c)),
        Cmd::Update {
            from_request: true,
            config,
            ..
        } => Config::load(config.as_deref()).and_then(|c| update::update_from_request(&c)),
        Cmd::Update {
            version,
            from,
            dry_run,
            yes,
            force,
            config,
            ..
        } => Config::load(config.as_deref()).and_then(|c| {
            update::update(
                &c,
                update::UpdateOptions {
                    version,
                    from,
                    dry_run,
                    yes,
                    force,
                },
            )
        }),
        Cmd::Rollback {
            dry_run,
            yes,
            config,
        } => Config::load(config.as_deref()).and_then(|c| update::rollback(&c, dry_run, yes)),
        Cmd::Uninstall {
            remove_containers,
            remove_volumes,
            purge,
            purge_backups,
            dry_run,
            yes,
            config,
        } => Config::load(config.as_deref()).and_then(|c| {
            update::uninstall(
                &c,
                update::UninstallOptions {
                    remove_containers,
                    remove_volumes,
                    purge,
                    purge_backups,
                    dry_run,
                    yes,
                },
            )
        }),
        Cmd::Release { cmd } => match cmd {
            ReleaseCmd::Keygen { out } => update::keygen(&out).map(|pk| {
                println!("Private key written to {} (keep it secret).", out.display());
                println!("Public key: {pk}");
            }),
            ReleaseCmd::Sign {
                dir,
                version,
                commit,
                image,
                key_file,
                files,
            } => {
                let key = match key_file {
                    Some(f) => std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display())),
                    None => std::env::var("AMBIDEPLOY_RELEASE_SIGNING_KEY")
                        .map(String::into_bytes)
                        .map_err(|_| {
                            "give --key-file or set AMBIDEPLOY_RELEASE_SIGNING_KEY".to_string()
                        }),
                };
                key.and_then(|k| update::write_release(&dir, &version, &commit, &image, &files, &k))
            }
            ReleaseCmd::Verify {
                dir,
                public_key,
                version,
            } => {
                let mut c = Config::default();
                c.update.public_keys = vec![public_key];
                update::trusted_keys(&c).and_then(|keys| {
                    let stage = std::env::temp_dir()
                        .join(format!("ambideploy-verify-{}", std::process::id()));
                    let r = ["amd64", "arm64"].into_iter().try_for_each(|arch| {
                        update::stage_release(
                            &update::Source::Dir(dir.clone()),
                            &version,
                            &keys,
                            arch,
                            &stage.join(arch),
                        )
                        .map(|_| ())
                    });
                    let _ = std::fs::remove_dir_all(&stage);
                    r.map(|()| println!("Release {version} verified (amd64 and arm64)."))
                })
            }
        },
        Cmd::Backup {
            output,
            passphrase_file,
            config,
        } => Config::load(config.as_deref())
            .and_then(|c| backup_cmd::backup(&c, output, passphrase_file.as_deref())),
        Cmd::Restore {
            file,
            passphrase_file,
            dry_run,
            config,
        } => Config::load(config.as_deref())
            .and_then(|c| backup_cmd::restore(&c, &file, passphrase_file.as_deref(), dry_run)),
        Cmd::Doctor { config } => Config::load(config.as_deref()).and_then(|c| doctor(&c)),
        Cmd::App { cmd } => client::app(cmd),
        Cmd::Proxy { cmd } => client::proxy(cmd),
        Cmd::Ssl { cmd } => client::ssl(cmd),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod user_tests {
    use super::*;

    #[test]
    fn disable_2fa_from_the_server() {
        let base =
            std::env::temp_dir().join(format!("ambi-2fa-{}", ambideploy_security::random_token(6)));
        let cfg = Config {
            base_dir: base.clone(),
            ..Config::default()
        };
        assert!(disable_2fa(&cfg, "alice").is_err(), "no database yet");
        std::fs::create_dir_all(cfg.data_dir()).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let db = rt.block_on(async {
            let db = ambideploy_database::Db::open(&cfg.database_path())
                .await
                .unwrap();
            let u = db.create_user("alice", "x", "owner").await.unwrap();
            db.set_totp_pending(&u.id, Some("enc")).await.unwrap();
            assert!(db.enable_totp(&u.id, "enc", 1, &[], "").await.unwrap());
            db
        });
        assert!(disable_2fa(&cfg, "nobody").is_err());
        disable_2fa(&cfg, "Alice").unwrap();
        rt.block_on(async {
            let u = db.get_user_by_username("alice").await.unwrap().unwrap();
            assert!(u.totp_secret_enc.is_none());
        });
        let password = reset_password(&cfg, "alice").unwrap();
        rt.block_on(async {
            let u = db.get_user_by_username("alice").await.unwrap().unwrap();
            assert!(ambideploy_security::verify_password(
                &password,
                &u.password_hash
            ));
        });
        let _ = std::fs::remove_dir_all(&base);
    }
}
