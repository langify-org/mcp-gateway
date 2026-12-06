#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use mcp_gateway::config::{self, CliError, UiPublicSettings};
use mcp_gateway::{mcp_http, serve, state, ui};
use tokio::net::TcpListener;
use tokio::sync::watch;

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
    /// Start the public MCP/OAuth 2.1 and private operator UI HTTP/1.1 listeners.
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
    for warning in &summary.warnings {
        eprintln!("warning: {warning}");
    }
    let mode = if offline { "offline" } else { "online" };
    println!(
        "ok ({mode}): {} credentials, {} upstreams, {} clients, {} endpoints",
        summary.credentials, summary.upstreams, summary.clients, summary.endpoints,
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
    header_read_timeout: Duration,
    max_connections: usize,
) -> ServerTask {
    tokio::spawn(serve::serve(
        listener,
        router,
        rx,
        header_read_timeout,
        max_connections,
    ))
}

fn warn_about_exposure(
    mcp_listen: SocketAddr,
    ui_listen: SocketAddr,
    ui: &UiPublicSettings,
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
    if !ui.public_base_url.base_path_prefix().is_empty() {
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
    let (parts, summary) = cfg.into_validated_parts(creds_dir.as_deref())?;
    for w in &summary.warnings {
        tracing::warn!(code = w.code, "{}", w.message);
    }
    for w in config::collect_secret_permission_warnings(&parts, creds_dir.as_deref()) {
        tracing::warn!(code = w.code, "{}", w.message);
    }

    let (snapshot, runtime, shutdown_handle) =
        state::open_gateway(parts, creds_dir.as_deref(), state::unix_now())?;

    let mcp_listen = snapshot.server.mcp_listen;
    let ui_listen = snapshot.server.ui_listen;
    let header_timeout = Duration::from_secs(snapshot.server.header_read_timeout_secs);
    let drain_timeout = Duration::from_secs(snapshot.server.graceful_shutdown_secs);
    let max_mcp_conns = snapshot.server.max_mcp_connections;
    let max_ui_conns = snapshot.server.max_ui_connections;

    warn_about_exposure(
        mcp_listen,
        ui_listen,
        &snapshot.ui,
        snapshot.auth_config.public_base_url().base_path_prefix(),
    );

    let mcp_listener = bind(mcp_listen, "MCP").await?;
    let ui_listener = bind(ui_listen, "UI").await?;

    tracing::info!(
        mcp_listen = %mcp_listen,
        ui_listen = %ui_listen,
        max_mcp_connections = max_mcp_conns,
        max_ui_connections = max_ui_conns,
        mcp_public_base_url = %snapshot.auth_config.issuer(),
        ui_public_base_url = %snapshot.ui.public_base_url,
        "mcp-gateway listening"
    );

    let (tx, _) = watch::channel(false);

    // Strict listener separation with independent accept-loop connection semaphores (§6.2):
    // - mcp_listen: OAuth 2.1 AS + TV-Login + capability-gated EndpointTable<Arc<McpMux>>
    // - ui_listen:  OperatorProof-gated TV-Login approval + Guarded<VaultAdmin, OperatorProof>
    let mcp_router = mcp_http::router(Arc::clone(&snapshot), Arc::clone(&runtime));
    let ui_router = ui::router(Arc::clone(&snapshot), Arc::clone(&runtime));

    let mut mcp_task = spawn_server(
        mcp_listener,
        mcp_router,
        tx.subscribe(),
        header_timeout,
        max_mcp_conns,
    );
    let mut ui_task = spawn_server(
        ui_listener,
        ui_router,
        tx.subscribe(),
        header_timeout,
        max_ui_conns,
    );

    let outcome = tokio::select! {
        () = shutdown_signal() => {
            tracing::info!("shutdown signal received; closing active streams and draining HTTP listeners");
            runtime.trigger_shutdown();
            let _ = tx.send(true);
            let drain = async {
                let (m, u) = tokio::join!(mcp_task, ui_task);
                log_server_result("mcp", m);
                log_server_result("ui", u);
            };
            if tokio::time::timeout(drain_timeout, drain).await.is_err() {
                tracing::warn!(timeout_secs = drain_timeout.as_secs(), "HTTP shutdown timed out");
            }
            Ok(())
        }
        res = &mut mcp_task => {
            abort_remaining(&runtime, &tx, ui_task, "mcp", res, drain_timeout).await
        }
        res = &mut ui_task => {
            abort_remaining(&runtime, &tx, mcp_task, "ui", res, drain_timeout).await
        }
    };

    tracing::info!("draining in-flight token vault refresh tasks");
    shutdown_handle.drain(drain_timeout).await;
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
    runtime: &state::GatewayRuntimeState,
    tx: &watch::Sender<bool>,
    other: ServerTask,
    server: &'static str,
    res: Result<std::io::Result<()>, tokio::task::JoinError>,
    drain_timeout: Duration,
) -> Result<(), CliError> {
    runtime.trigger_shutdown();
    let _ = tx.send(true);
    let _ = tokio::time::timeout(drain_timeout, other).await;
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
