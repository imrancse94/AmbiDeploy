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

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use ambideploy_core::config::{Config, DEFAULT_BASE_DIR};

#[derive(Parser)]
#[command(
    name = "ambideploy",
    version,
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
            port,
            http_port,
            https_port,
            domain,
            external_proxy,
            dry_run,
            non_interactive,
            base_dir,
        } => install::run(install::InstallOptions {
            install_docker,
            port,
            http_port,
            https_port,
            domain,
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
