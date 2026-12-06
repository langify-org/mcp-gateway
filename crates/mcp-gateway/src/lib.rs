#![forbid(unsafe_code)]
//! `mcp-gateway` — CLI, HTTP/1.1 listeners, zero-JS Maud UIs, and wiring binary crate.
//!
//! This crate composes the three isolated workspace library crates (`token-vault`,
//! `oauth-server`, `mcp-mux`) without holding cryptographic primitives, upstream HTTP
//! clients, or secret values directly.
//!
//! # Theorem Ledger (`G1`–`G6`)
//!
//! Every gateway-level security and wiring invariant is stated explicitly below together
//! with its mechanical witness:
//!
//! - **G1 (`MemorySafetyAndDepFirewall`)**:
//!   `#![forbid(unsafe_code)]` is enforced crate-wide; `crates/mcp-gateway/Cargo.toml`
//!   has zero direct dependencies on cryptographic crates (`sha2`, `subtle`,
//!   `chacha20poly1305`, `zeroize`, `getrandom`, `hmac`, `ring`, `aws-lc-rs`, `aws-lc-sys`)
//!   or outbound TLS/HTTP client crates (`reqwest`, `hyper-rustls`, `rustls`, `tokio-rustls`,
//!   `webpki-roots`, `rustls-platform-verifier`), and cannot construct or inspect secret types
//!   from `token-vault` or `oauth-server`.
//!   *Witness*: `#![forbid(unsafe_code)]` in `lib.rs`/`main.rs`, `Cargo.toml` inspection
//!   unit test (`dep_firewall_no_direct_crypto_or_http_client`), and `cargo tree -p mcp-gateway --depth 1`.
//!
//! - **G2 (`HostIsolationCheckedOffline`)**:
//!   `check --offline` rejects any configuration where `ui.public_base_url` and
//!   `mcp.public_base_url` share the same hostname (case-insensitive RFC 3986 host
//!   comparison), guaranteeing browser cookie isolation between the operator admin UI and
//!   the downstream OAuth 2.1 / MCP origin.
//!   *Witness*: `config::GatewayConfig::into_validated_parts` / `config::check_config` +
//!   `nix/module.nix` assertion + offline check tests in `config::tests` and `tests/bin_test.rs`.
//!
//! - **G3 (`CrossRefIntegrityCheckedOffline`)**:
//!   `check --offline` rejects:
//!   1. missing route references in `[mcp.endpoints.*.upstreams]`,
//!   2. missing client references in `[mcp.endpoints.*.clients]`,
//!   3. duplicate or reserved endpoint paths (`/.well-known/*`, `/authorize`, `/token`, `/healthz`),
//!   4. `ui.allow_unauthenticated = true` when `server.ui_listen` is non-loopback, and
//!   5. unenforceable route carve-outs on optional `proxy_listen` static Bearer clients.
//!
//!   *Witness*: `config::GatewayConfig::into_validated_parts` / `config::check_config` +
//!   `config::tests` + `tests/bin_test.rs`.
//!
//! - **G4 (`NoUnauthedMcpAccess`)**:
//!   Every request to an MCP endpoint on `mcp_listen` verifies its `Authorization: Bearer`
//!   token via `oauth_server::AuthServer::verify_bearer` against that endpoint's canonical
//!   resource URI **before** entering `mcp_mux::McpMux`; missing, invalid, expired, or
//!   cross-endpoint tokens receive `401 Unauthorized` with an RFC 9728 `WWW-Authenticate`
//!   header pointing to `/.well-known/oauth-protected-resource<path>`.
//!   *Witness*: handler control flow in `mcp_http` + unauthenticated & cross-endpoint
//!   replay E2E tests in `tests/bin_test.rs`.
//!
//! - **G5 (`OriginAndCsrfGuards`)**:
//!   `ui_listen` and `/authorize` enforce fail-closed `Host` matching, `Sec-Fetch-Site`
//!   (with `Origin` fallback) CSRF validation on state-changing requests, zero-JS strict
//!   `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
//!   `Referrer-Policy: same-origin`, and `Cache-Control: no-store`. MCP endpoints validate
//!   the `Origin` header when present and return `403 Forbidden` on untrusted browser
//!   origins (DNS-rebinding defense).
//!   *Witness*: `http_guards::tests` + CSRF/Host/Origin E2E tests in `tests/bin_test.rs`.
//!
//! - **G6 (`SlowlorisAndBodyLimits`)**:
//!   All HTTP/1.1 listeners enforce a 30-second `header_read_timeout` (`serve::HEADER_READ_TIMEOUT`)
//!   and JSON/form endpoints bound buffered request bodies to `<= 1 MiB` (`serve::MAX_BODY_BYTES`)
//!   with a read timeout.
//!   *Witness*: paused-clock Slowloris test in `serve::tests` + oversized-body `413` E2E
//!   tests in `tests/bin_test.rs`.

pub mod auth_http;
pub mod config;
pub mod html;
pub mod http_guards;
pub mod mcp_http;
pub mod proxy;
pub mod serve;
pub mod transport;
pub mod ui;

#[cfg(test)]
mod firewall_tests {
    /// Mechanical witness for G1 (`MemorySafetyAndDepFirewall`): verifies at test time that
    /// `crates/mcp-gateway/Cargo.toml` declares zero direct dependencies on cryptographic
    /// crates or outbound TLS/HTTP client crates.
    #[test]
    fn dep_firewall_no_direct_crypto_or_http_client() {
        let manifest = include_str!("../Cargo.toml");
        let parsed: toml::Value = toml::from_str(manifest).expect("valid Cargo.toml");
        let forbidden = [
            "sha2",
            "subtle",
            "chacha20poly1305",
            "zeroize",
            "getrandom",
            "hmac",
            "ring",
            "aws-lc-rs",
            "aws-lc-sys",
            "reqwest",
            "hyper-rustls",
            "rustls",
            "tokio-rustls",
            "webpki-roots",
            "rustls-platform-verifier",
        ];
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(table) = parsed.get(section).and_then(|v| v.as_table()) {
                for crate_name in forbidden {
                    assert!(
                        !table.contains_key(crate_name),
                        "G1 violation: `{crate_name}` must not appear in [{section}] of mcp-gateway"
                    );
                }
            }
        }
    }
}
