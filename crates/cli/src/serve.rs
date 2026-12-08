//! `ambideploy serve <role>`: run one AmbiDeploy service process.

use ambideploy_core::config::Config;
use ambideploy_proxy::{ProxyState, build_server, sync::SyncConfig};

use crate::secrets::read_token;

pub fn core(cfg: Config) -> Result<(), String> {
    let worker_token = read_token(&cfg.worker_token_path())?;
    let proxy_token = read_token(&cfg.proxy_token_path())?;
    let secret_box =
        ambideploy_security::SecretBox::load(&cfg.master_key_path()).map_err(|e| e.to_string())?;
    runtime(2)?.block_on(async move {
        ambideploy_api::serve(ambideploy_api::CoreOptions {
            config: cfg,
            worker_token,
            proxy_token,
            secret_box,
        })
        .await
        .map_err(|e| e.to_string())
    })
}

pub fn worker(cfg: Config) -> Result<(), String> {
    let token = read_token(&cfg.worker_token_path())?;
    runtime(2)?.block_on(async move {
        let docker = ambideploy_worker::docker::DockerOps::connect(
            &cfg.worker.docker_socket,
            cfg.worker.upstream_mode,
        )
        .map_err(|e| {
            format!(
                "cannot connect to Docker at {}: {e}",
                cfg.worker.docker_socket.display()
            )
        })?
        .negotiate()
        .await
        .map_err(|e| format!("Docker API negotiation failed: {e}"))?
        .with_ingress(cfg.worker.ingress_containers.clone());
        tokio::spawn(docker.clone().watch_ingress());
        let state = ambideploy_worker::WorkerState::new(
            docker,
            token,
            ambideploy_worker::build::BuildEnv::new(
                cfg.worker_dir(),
                cfg.worker.docker_socket.clone(),
            ),
            cfg.worker.build_concurrency,
        );
        ambideploy_worker::serve(&cfg.worker.socket, state)
            .await
            .map_err(|e| e.to_string())
    })
}

pub fn proxy(cfg: Config) -> Result<(), String> {
    if !cfg.proxy.enabled {
        return Err(
            "the built-in proxy is disabled in the configuration (external proxy mode)".into(),
        );
    }
    let token = read_token(&cfg.proxy_token_path())?;
    let state = ProxyState::new(cfg.proxy.clone());
    let sync = SyncConfig {
        socket: cfg.proxy.routes_socket.clone(),
        token: token.clone(),
        cache_file: cfg.proxy_state_dir().join("routes.json"),
        tls_cache_file: cfg.proxy_state_dir().join("tls.json"),
    };
    // Serve the last known good routes and certificates immediately,
    // before the first sync.
    ambideploy_proxy::sync::load_cache(&state, &sync.cache_file);
    ambideploy_proxy::sync::load_tls_cache(&state, &sync.tls_cache_file);
    let server = build_server(
        state,
        Some(sync),
        Some((cfg.proxy.admin_socket.clone(), token)),
    );
    tracing::info!(http = %cfg.proxy.http_listen, https = %cfg.proxy.https_listen, "pingora proxy starting");
    server.run_forever()
}

/// The proxy of a remote server, configured through the agent's socket.
pub fn agent_proxy(dir: &std::path::Path, http_port: u16, https_port: u16) -> Result<(), String> {
    use ambideploy_api::agent_proxy::{SOCKET, TOKEN};
    let token = std::fs::read_to_string(dir.join(TOKEN)).map_err(|e| {
        format!(
            "{}: {e} (start `ambideploy agent run --docker` first)",
            dir.join(TOKEN).display()
        )
    })?;
    let mut cfg = Config::default().proxy;
    cfg.http_listen = std::net::SocketAddr::from(([0, 0, 0, 0], http_port));
    cfg.https_listen = std::net::SocketAddr::from(([0, 0, 0, 0], https_port));
    // Upstreams here are container addresses, never this host's services.
    cfg.allow_loopback_upstreams = false;
    let sync = SyncConfig {
        socket: dir.join(SOCKET),
        token: token.trim().to_string(),
        cache_file: dir.join("routes.json"),
        tls_cache_file: dir.join("tls.json"),
    };
    let state = ProxyState::new(cfg);
    ambideploy_proxy::sync::load_cache(&state, &sync.cache_file);
    ambideploy_proxy::sync::load_tls_cache(&state, &sync.tls_cache_file);
    tracing::info!(http_port, https_port, "pingora proxy starting");
    build_server(state, Some(sync), None).run_forever()
}

fn runtime(threads: usize) -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}
