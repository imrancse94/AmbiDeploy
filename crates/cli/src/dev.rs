//! `ambideploy dev`: run worker, core and proxy as three separate local
//! processes (same security boundaries as production) for development.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use ambideploy_core::config::{Config, UpstreamMode};

pub struct DevOptions {
    pub dir: PathBuf,
    pub http_port: u16,
    pub dashboard_port: u16,
    pub host_loopback: bool,
}

pub fn config_for(opts: &DevOptions) -> Result<(Config, PathBuf), String> {
    std::fs::create_dir_all(&opts.dir).map_err(|e| e.to_string())?;
    let base = opts.dir.canonicalize().map_err(|e| e.to_string())?;
    let run = base.join("run");
    std::fs::create_dir_all(&run).map_err(|e| e.to_string())?;
    let mut cfg = Config {
        base_dir: base.clone(),
        ..Config::default()
    };
    cfg.core.listen = format!("127.0.0.1:{}", opts.dashboard_port)
        .parse()
        .map_err(|e| format!("{e}"))?;
    cfg.proxy.http_listen = format!("127.0.0.1:{}", opts.http_port)
        .parse()
        .map_err(|e| format!("{e}"))?;
    cfg.proxy.https_listen = "127.0.0.1:8443".parse().expect("static");
    // Development never requests production certificates.
    cfg.acme.directory = "staging".into();
    cfg.proxy.routes_socket = run.join("routes.sock");
    cfg.proxy.admin_socket = run.join("proxy.sock");
    cfg.worker.socket = run.join("worker.sock");
    if let Ok(h) = std::env::var("DOCKER_HOST")
        && let Some(p) = h.strip_prefix("unix://")
    {
        cfg.worker.docker_socket = PathBuf::from(p);
    }
    cfg.worker.upstream_mode = if opts.host_loopback {
        UpstreamMode::HostLoopback
    } else {
        UpstreamMode::ContainerIp
    };
    let path = base.join("ambideploy.toml");
    std::fs::write(&path, cfg.to_toml()).map_err(|e| e.to_string())?;
    Ok((cfg, path))
}

fn spawn(exe: &Path, role: &str, config: &Path) -> Result<Child, String> {
    Command::new(exe)
        .args(["serve", role, "--config"])
        .arg(config)
        .spawn()
        .map_err(|e| format!("cannot start {role}: {e}"))
}

pub fn run(opts: DevOptions) -> Result<(), String> {
    let (cfg, path) = config_for(&opts)?;
    let created = crate::secrets::ensure(&cfg)?;
    for c in created {
        println!("created {c}");
    }
    if let Some(url) = crate::setup_token_url(&cfg)? {
        println!("\n  First-time setup: {url}\n");
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut children = vec![("worker", spawn(&exe, "worker", &path)?)];
    std::thread::sleep(Duration::from_millis(300));
    children.push(("core", spawn(&exe, "core", &path)?));
    children.push(("proxy", spawn(&exe, "proxy", &path)?));
    println!("AmbiDeploy dev environment");
    println!("  dashboard : http://{}", cfg.core.listen);
    println!(
        "  proxy     : http://{}  https://{}  (Pingora)",
        cfg.proxy.http_listen, cfg.proxy.https_listen
    );
    println!("  data      : {}", cfg.base_dir.display());
    println!("Press Ctrl-C to stop.");

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            rt.block_on(async {
                let _ = tokio::signal::ctrl_c().await;
            });
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        });
    }
    loop {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        for (name, child) in children.iter_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                eprintln!("{name} exited ({status}); stopping dev environment");
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    for (_, child) in children.iter_mut().rev() {
        #[cfg(unix)]
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
    }
    std::thread::sleep(Duration::from_secs(1));
    for (_, child) in children.iter_mut() {
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok(())
}
