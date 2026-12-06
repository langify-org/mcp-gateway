#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use mcp_gateway::config::{self, CliError};
use mcp_gateway::{mcp_http, proxy, serve, ui};
use oauth_server::{AuthServer, StaticBearerGate};
use token_vault::UiPublicInfo;
use tokio::net::TcpListener;
use tokio::sync::watch;

const HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const REFRESH_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Parser)]
#[command(
    name = "mcp-gateway",
    version,
    about = "Single-binary Rust MCP gateway with OAuth 2.1 AS, MCP 2026-07-28 mux, and upstream token vault"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the MCP, operator UI, and optional proxy HTTP/1.1 listeners.
    Serve {
        #[arg(short, long, env = "MCP_GATEWAY_CONFIG")]
        config: PathBuf,
    },
    /// Validate configuration (use --offline at build time to skip secret file checks).
    Check {
        #[arg(short, long, env = "MCP_GATEWAY_CONFIG")]
        config: PathBuf,
        #[arg(long)]
        offline: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let res = match Cli::parse().command {
        Command::Check { config, offline } => run_check(config, offline),
        Command::Serve { config } => run_serve(config).await,
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_check(config_path: PathBuf, offline: bool) -> Result<(), CliError> {
    let cfg = config::load_config(&config_path)?;
    let summary = config::check_config(cfg, config::credentials_directory().as_deref(), offline)?;
    let mode = if offline { "offline" } else { "online" };
    println!(
        "ok ({mode}): {} credentials, {} routes, {} mcp_clients, {} mcp_endpoints, {} proxy_clients",
        summary.credentials,
        summary.routes,
        summary.mcp_clients,
        summary.mcp_endpoints,
        summary.proxy_clients,
    );
    Ok(())
}

async fn bind(addr: SocketAddr, label: &str) -> Result<TcpListener, CliError> {
    TcpListener::bind(addr)
        .await
        .map_err(|source| CliError::Io {
            context: format!("bind {label} listener {addr}"),
            source,
        })
}

type ServerTask = tokio::task::JoinHandle<std::io::Result<()>>;

fn spawn_server(
    listener: TcpListener,
    router: axum::Router,
    rx: watch::Receiver<bool>,
) -> ServerTask {
    tokio::spawn(serve::serve(
        listener,
        router,
        rx,
        serve::HEADER_READ_TIMEOUT,
    ))
}

fn warn_about_exposure(
    mcp_listen: SocketAddr,
    ui_listen: SocketAddr,
    proxy_listen: Option<SocketAddr>,
    ui: &UiPublicInfo,
    mcp_base_path: &str,
) {
    if mcp_listen.ip().is_unspecified() {
        tracing::warn!(
            %mcp_listen,
            "MCP listener binds every interface over plain HTTP; place behind a TLS-terminating reverse proxy"
        );
    } else if !mcp_listen.ip().is_loopback() {
        tracing::info!(
            %mcp_listen,
            "MCP listener binds a non-loopback address over plain HTTP; transport security is delegated to the network"
        );
    }
    if !ui_listen.ip().is_loopback() {
        tracing::warn!(
            %ui_listen,
            "operator UI listens on a non-loopback address over plain HTTP; sit behind a TLS-terminating reverse proxy"
        );
    }
    if let Some(proxy) = proxy_listen
        && proxy.ip().is_unspecified()
    {
        tracing::warn!(
            %proxy,
            "proxy listener binds every interface over plain HTTP; restrict via loopback, private overlay, or firewall"
        );
    }
    if !ui.public_base_url.base_path().is_empty() {
        tracing::warn!(
            public_base_url = %ui.public_base_url,
            "operator UI is mounted under a subpath; prefer a dedicated hostname"
        );
    }
    if !mcp_base_path.is_empty() {
        tracing::info!(
            mcp_base_path,
            "MCP/OAuth endpoints are mounted under a subpath"
        );
    }
}

async fn run_serve(config_path: PathBuf) -> Result<(), CliError> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cfg = config::load_config(&config_path)?;
    let creds_dir = config::credentials_directory();
    let (parts, _summary) = cfg.into_validated_parts(creds_dir.as_deref())?;

    let (mcp_listen, ui_listen, proxy_listen) = (
        parts.server.mcp_listen,
        parts.server.ui_listen,
        parts.server.proxy_listen,
    );

    let (vault_client, operator, shutdown_handle) =
        token_vault::open(parts.vault, creds_dir.as_deref())?;
    let auth_server = Arc::new(AuthServer::open(parts.oauth, creds_dir.as_deref())?);
    let static_gate = match parts.static_gate {
        Some(gate_spec) => Some(Arc::new(StaticBearerGate::open(
            gate_spec,
            &parts.static_routes,
            creds_dir.as_deref(),
        )?)),
        None => None,
    };

    let ui_cfg = operator.ui_config().clone();
    if ui_cfg.is_unauthenticated {
        tracing::warn!(
            ui_listen = %ui_listen,
            "UI authentication is DISABLED (allow_unauthenticated = true); loopback-only"
        );
    }
    warn_about_exposure(
        mcp_listen,
        ui_listen,
        proxy_listen,
        &ui_cfg,
        auth_server.public_base_url().base_path(),
    );

    let mcp_listener = bind(mcp_listen, "MCP").await?;
    let ui_listener = bind(ui_listen, "UI").await?;
    let proxy_listener = match proxy_listen {
        Some(addr) => Some(bind(addr, "proxy").await?),
        None => None,
    };

    tracing::info!(
        mcp_listen = %mcp_listen,
        ui_listen = %ui_listen,
        proxy_listen = ?proxy_listen,
        mcp_public_base_url = %auth_server.issuer(),
        ui_public_base_url = %ui_cfg.public_base_url,
        "mcp-gateway listening"
    );

    let (tx, _) = watch::channel(false);

    // Strict listener separation:
    // - mcp_listen:   AuthServer + McpMux<VaultTransport>
    // - ui_listen:    Operator only
    // - proxy_listen: VaultClient + StaticBearerGate (optional)
    let mcp_router = mcp_http::router(
        Arc::clone(&auth_server),
        vault_client.clone(),
        parts.endpoint_upstreams,
        parts.mcp_http,
    );
    let mut mcp_task = spawn_server(mcp_listener, mcp_router, tx.subscribe());
    let mut ui_task = spawn_server(ui_listener, ui::router(operator), tx.subscribe());
    let mut proxy_task = match (proxy_listener, static_gate) {
        (Some(listener), Some(gate)) => Some(spawn_server(
            listener,
            proxy::router(vault_client, gate, parts.proxy_route_prefixes),
            tx.subscribe(),
        )),
        _ => None,
    };

    let outcome = tokio::select! {
        () = shutdown_signal() => {
            tracing::info!("shutdown signal received; draining HTTP listeners");
            let _ = tx.send(true);
            let drain = async {
                let (m, u) = tokio::join!(mcp_task, ui_task);
                log_server_result("mcp", m);
                log_server_result("ui", u);
                if let Some(p) = proxy_task {
                    log_server_result("proxy", p.await);
                }
            };
            if tokio::time::timeout(HTTP_SHUTDOWN_TIMEOUT, drain).await.is_err() {
                tracing::warn!(timeout_secs = HTTP_SHUTDOWN_TIMEOUT.as_secs(), "HTTP shutdown timed out");
            }
            Ok(())
        }
        res = &mut mcp_task => {
            abort_remaining(&tx, Some(ui_task), proxy_task, "mcp", res).await
        }
        res = &mut ui_task => {
            abort_remaining(&tx, Some(mcp_task), proxy_task, "ui", res).await
        }
        res = async {
            match proxy_task.as_mut() {
                Some(task) => task.await,
                None => std::future::pending().await,
            }
        } => {
            abort_remaining(&tx, Some(mcp_task), Some(ui_task), "proxy", res).await
        }
    };

    tracing::info!("draining in-flight token refresh tasks");
    shutdown_handle.drain(REFRESH_DRAIN_TIMEOUT).await;
    outcome
}

fn log_server_result(name: &'static str, res: Result<std::io::Result<()>, tokio::task::JoinError>) {
    if let Err(err) = res
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()))
    {
        tracing::error!(server = name, error = %err, "shutdown error");
    }
}

async fn abort_remaining(
    tx: &watch::Sender<bool>,
    other_a: Option<ServerTask>,
    other_b: Option<ServerTask>,
    server: &'static str,
    res: Result<std::io::Result<()>, tokio::task::JoinError>,
) -> Result<(), CliError> {
    let _ = tx.send(true);
    let drain = async {
        if let Some(t) = other_a {
            let _ = t.await;
        }
        if let Some(t) = other_b {
            let _ = t.await;
        }
    };
    let _ = tokio::time::timeout(HTTP_SHUTDOWN_TIMEOUT, drain).await;
    let detail = match res {
        Ok(Ok(())) => "stopped unexpectedly".into(),
        Ok(Err(e)) => e.to_string(),
        Err(e) => format!("task join error: {e}"),
    };
    Err(CliError::ServerExited { server, detail })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { () = ctrl_c => {} () = terminate => {} }
}
