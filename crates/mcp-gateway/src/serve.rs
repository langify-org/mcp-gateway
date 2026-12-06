//! HTTP/1.1 accept loop with per-listener connection semaphores and graceful draining (§6.2).
//!
//! Each listener (`mcp_listen` and `ui_listen`) runs with its own independent connection
//! [`tokio::sync::Semaphore`] (`max_mcp_connections = 512`, `max_ui_connections = 64`) so
//! saturating public MCP sockets can never starve the private operator admin UI. Enforces
//! `header_read_timeout` (default 30 s) against slowloris peers and drains in-flight
//! connections cleanly on shutdown.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

/// Default maximum time a connection may remain open without delivering a complete HTTP request
/// head (initial request or idle keep-alive).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum size for buffered JSON and form request bodies (1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// Serves `router` over HTTP/1.1 on `listener` with a dedicated `max_connections` accept-loop
/// semaphore until `shutdown` becomes `true` (or its sender drops), then stops accepting new
/// connections and waits for in-flight requests to finish.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
    header_read_timeout: Duration,
    max_connections: usize,
) -> io::Result<()> {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    let graceful = GracefulShutdown::new();
    let conn_sem = Arc::new(Semaphore::new(max_connections.max(1)));

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown.wait_for(|&stop| stop) => break,
        };
        let stream = match accepted {
            Ok((stream, _peer)) => stream,
            Err(err) => {
                if !is_connection_error(&err) {
                    tracing::error!(error = %err, "accept failed; backing off");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            tracing::warn!(
                max_connections,
                "listener connection cap reached; closing excess connection"
            );
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let conn = http.serve_connection(
            TokioIo::new(stream),
            TowerToHyperService::new(router.clone()),
        );
        let conn = graceful.watch(conn);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "connection closed with error");
            }
        });
    }

    drop(listener);
    graceful.shutdown().await;
    Ok(())
}

fn is_connection_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test(start_paused = true)]
    async fn slowloris_connection_closed_after_header_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let router = Router::new().route("/healthz", get(|| async { "ok" }));
        let server = tokio::spawn(serve(listener, router, rx, HEADER_READ_TIMEOUT, 16));

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: x")
            .await
            .unwrap();

        tokio::time::advance(HEADER_READ_TIMEOUT + Duration::from_secs(1)).await;
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "server must close stalled slowloris connection");

        let _ = tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn connection_semaphore_caps_concurrency_and_recovers_on_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let router = Router::new().route("/healthz", get(|| async { "ok" }));
        let server = tokio::spawn(serve(listener, router, rx, HEADER_READ_TIMEOUT, 2));

        // Hold 2 live idle connections (saturates cap = 2).
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"GET /healthz HTTP/1.1\r\nHost: x")
            .await
            .unwrap();
        c2.write_all(b"GET /healthz HTTP/1.1\r\nHost: x")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 3rd connection must be closed immediately by the accept loop.
        let mut c3 = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut buf))
            .await
            .expect("excess connection closed promptly")
            .unwrap_or(0);
        assert_eq!(n, 0, "3rd connection must be rejected when cap=2 is full");

        // Drop c1 -> permit released -> new request succeeds!
        drop(c1);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut c4 = TcpStream::connect(addr).await.unwrap();
        c4.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        c4.read_to_end(&mut resp).await.unwrap();
        let resp_str = std::str::from_utf8(&resp).unwrap();
        assert!(resp_str.contains("200 OK"), "got: {resp_str}");

        drop(c2);
        let _ = tx.send(true);
        server.await.unwrap().unwrap();
    }
}
