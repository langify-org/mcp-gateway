//! HTTP/1.1 accept loop shared by all listeners (`mcp_listen`, `ui_listen`, `proxy_listen`).
//!
//! Enforces [`HEADER_READ_TIMEOUT`] (30 s) on every accepted connection so slowloris peers
//! cannot pin sockets indefinitely before delivering a complete request head, and drains
//! in-flight connections gracefully on shutdown.

use std::io;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Maximum time a connection may remain open without delivering a complete HTTP request
/// head (initial request or idle keep-alive).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum size for buffered JSON and form request bodies (1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// Serves `router` over HTTP/1.1 on `listener` until `shutdown` becomes `true` (or its
/// sender drops), then stops accepting new connections and waits for in-flight requests
/// to finish.
pub async fn serve(
    listener: TcpListener,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
    header_read_timeout: Duration,
) -> io::Result<()> {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    let graceful = GracefulShutdown::new();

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
        let _ = stream.set_nodelay(true);
        let conn = http.serve_connection(
            TokioIo::new(stream),
            TowerToHyperService::new(router.clone()),
        );
        let conn = graceful.watch(conn);
        tokio::spawn(async move {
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
        let server = tokio::spawn(serve(listener, router, rx, HEADER_READ_TIMEOUT));

        let mut client = TcpStream::connect(addr).await.unwrap();
        // Send an incomplete request head and stall.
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
}
