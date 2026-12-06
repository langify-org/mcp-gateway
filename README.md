# mcp-gateway

English | [日本語](README.ja.md)

A single-binary Rust MCP gateway that aggregates multiple remote MCP servers and their upstream OAuth 2.1 credentials behind OAuth 2.1-protected endpoints. Inbound TLS, WAF, and rate limiting are delegated to a reverse proxy.

## Architecture

```text
MCP Clients (HTTPS via Reverse Proxy)              Operator Browser
        | OAuth 2.1 (PKCE S256, RFC 9207)                  | Zero-JS Admin UI (dedicated host)
        v                                                  v
+-----------------------------------------------------------------------------+
| mcp-gateway (bin: CLI / Axum + hyper / Maud zero-JS UI / wiring)            |
|   mcp_listen   : /.well-known/*, /authorize, /token, /mcp                   |
|   ui_listen    : /, /login, /logout, /auth/*, /api/status                   |
|   proxy_listen : optional raw HTTP passthrough (legacy compatibility)       |
+------------------+--------------------------+-------------------------------+
                   |                          |                               |
                   v                          v                               v
+-------------------------+  +-------------------------------+  +---------------------------+
| oauth-server (TCB)      |  | mcp-mux (zero secrets)        |  | token-vault (TCB)         |
| OAuth 2.1 AS / Bearer   |  | MCP 2026-07-28 + 2025-xx mux  |  | Upstream OAuth / AEAD     |
+-------------------------+  +-------------------------------+  +-------------+-------------+
                                                                              |
                                                                              v
                                                                    Upstream Remote MCPs
```

All crates enforce `#![forbid(unsafe_code)]` with zero lateral dependencies between the three library crates.

| Crate | Responsibility | Boundary |
|---|---|---|
| [`token-vault`](crates/token-vault/README.md) | Upstream OAuth 2.1, static tokens, refresh, RFC 7009 revocation, AEAD vault (`OBV1`), authenticated outbound | All secret types are `pub(crate)`; vault-compatible with `oauth-broker` |
| [`oauth-server`](crates/oauth-server/README.md) | OAuth 2.1 AS, signed AT/RT issuance & verification, static Bearer gate | All secret types are `pub(crate)`; no disk persistence |
| [`mcp-mux`](crates/mcp-mux/README.md) | MCP `2026-07-28` 1:N multiplexing and `2025-xx` compatibility | Zero secrets, no crypto crates, no outbound TLS/HTTP client crates |
| [`mcp-gateway`](crates/mcp-gateway/README.md) | CLI, HTTP listeners, zero-JS UI, wiring of the three library crates | No crypto crates or outbound TLS/HTTP client crates; no direct access to secret types |

## MCP Aggregation

`UpstreamId` is restricted to `[a-z0-9-]+`, giving two escape-free bijections:

| Mapping | Scope |
|---|---|
| `(u, id) <-> "{u}__{id}"` | Tools / Prompts / Tasks / `completion(ref/prompt)` / `Mcp-Name` (`tools/call`, `prompts/get`) |
| `(u, uri) <-> "mcp://{u}/{uri}"` | Resources / Templates / `subscriptions/listen` / `completion(ref/resource)` / `Mcp-Name` (`resources/read`) / embedded URIs |

Protocol handling by generation:

- **`2026-07-28` (primary)**: stateless aggregation for all primitives, MRTR (`input_required`), `subscriptions/listen`, Progress, and Cancellation
- **`2025-xx` upstreams**: in-memory `Mcp-Session-Id` cache with automatic re-`initialize` on expiry
- **`2025-xx` clients**: stateless compatibility mode without issuing `Mcp-Session-Id`

## Roadmap

### v0.1 (MVP)

- `token-vault`: upstream OAuth 2.1 vault and authenticated outbound client
- `mcp-mux`: full MCP `2026-07-28` aggregation and `2025-xx` compatibility adapters
- `oauth-server`: downstream OAuth 2.1 AS (RFC 9728 / 8414 / 8707 / 9207, PKCE `S256`, pre-registered clients, stateless signed tokens) and static Bearer gate for optional `proxy_listen`
- `mcp-gateway`: CLI, HTTP/1.1 listeners, zero-JS admin UI, and config-defined multiple downstream endpoints (`config.toml`)
- NixOS module (RFC 42, `LoadCredential=`, systemd hardening)

### v0.2+

| Phase | Additions |
|---|---|
| v0.2 | Dynamic downstream endpoints in admin UI (create/edit/revoke), per-endpoint auth mode (OAuth 2.1 / static Bearer) |
| v0.3 | Per-endpoint tool allowlists, tool-definition SHA-256 hash pinning |
| v0.4+ | Downstream CIMD (SEP-991), DCR (RFC 7591), refresh-token reuse detection, Passkey |

## Configuration (`config.toml`)

```toml
[server]
mcp_listen = "127.0.0.1:8080"
ui_listen = "127.0.0.1:8092"
# proxy_listen = "127.0.0.1:8090"

[storage]
dir = "/var/lib/mcp-gateway/vault"
key_file = "storage.key"

[ui]
public_base_url = "https://admin.example.com"
operator_token_file = "operator.token"

[credentials.google]
type = "oauth_static"
auth_server = "https://accounts.google.com"
client_id = "your-client-id.apps.googleusercontent.com"
client_secret_file = "google.client_secret"
scopes = ["https://www.googleapis.com/auth/calendar"]

[routes."/google/calendar"]
credential = "google"
upstream = "https://calendarmcp.googleapis.com/mcp/v1self"

[mcp]
public_base_url = "https://mcp.example.com"
signing_key_file = "mcp_signing.key"
approve_token_file = "mcp_approve.token"
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 2592000

[mcp.clients.example]
client_id = "my-mcp-client"
client_secret_file = "client.secret"
redirect_uri_prefixes = ["https://client.example.com/oauth/callback"]

[mcp.endpoints.default]
path = "/mcp"
clients = ["example"]
[mcp.endpoints.default.upstreams]
calendar = "/google/calendar"
```

## Documentation

- [v0.1 Design Specification (Japanese)](docs/design.ja.md)

## License

MIT — [`LICENSE`](LICENSE)
