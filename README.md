# mcp-gateway

English | [日本語](README.ja.md)

A single-binary, pure-MCP Rust gateway (`#![forbid(unsafe_code)]`) that aggregates multiple remote MCP servers and their upstream OAuth 2.1 / static credentials behind OAuth 2.1-protected endpoints. Inbound TLS termination, WAF, and IP rate limiting are delegated to a reverse proxy.

## Architecture

Five crates organized into a strict 3-layer DAG with zero horizontal dependencies across Layer 1:

```text
MCP Clients (HTTPS via Reverse Proxy)              Operator Browser
        | OAuth 2.1 + Stateless TV-Login                   | Zero-JS Admin UI (dedicated host)
        v                                                  v
+-----------------------------------------------------------------------------+
| Layer 2: mcp-gateway (CLI, HTTP/1.1 listeners, Maud zero-JS UI, wiring)     |
|   mcp_listen : /.well-known/*, /authorize, /authorize/poll, /token, /mcp    |
|   ui_listen  : /, /login, /logout, /approvals, /auth/*, /api/status         |
+------------------+--------------------------+-------------------------------+
                   |                          |                               |
                   v                          v                               v
+-------------------------+  +-------------------------------+  +---------------------------+
| Layer 1: gateway-auth   |  | Layer 1: mcp-mux              |  | Layer 1: token-vault      |
| Inbound TCB (no disk)   |  | Pure MCP 2026-07-28 + 2025-xx |  | Outbound TCB / OBV1 AEAD  |
+------------+------------+  +---------------+---------------+  +-------------+-------------+
             |                               |                                |
             +-------------------------------+--------------------------------+
                                             v
                              +-----------------------------+
                              | Layer 0: gateway-core       |
                              | Shared pure value kernel    |
                              +-----------------------------+
```

| Layer | Crate | Responsibility | Hard Boundaries |
|---|---|---|---|
| 0 | [`gateway-core`](crates/gateway-core/README.md) | Pure value kernel shared by >= 2 crates (`Refined`, `CleanPath`, `PublicBaseUrl`, `UpstreamId`, `EndpointName`, `ClientId`, `GrantId`, `Parsed`, `SecretPath`, `UnixSecs`, `Guarded<T, P>`, `TransportError`) | Zero workspace deps, zero async/crypto/HTTP; I/O, `std::env`, and wall-clock time banned via `clippy.toml` |
| 1 | [`gateway-auth`](crates/gateway-auth/README.md) | Inbound TCB: OAuth 2.1 AS, Token v2 (HKDF-SHA256 + `previous_signing_key_file`), stateless TV-Login + `ApprovedTable`, unified `OperatorProof`, capability-gated `EndpointTable<T>` | Zero Layer 1 deps, zero upstream/MCP/HTTP/HTML concepts, zero disk persistence, secret modules & `Loaded` are `pub(crate)` |
| 1 | [`mcp-mux`](crates/mcp-mux/README.md) | Pure MCP protocol: stateless `2026-07-28` core, isolated `compat2025/` driver, `ToolPolicy` extension port, exhaustive `TransportError` mapping | Zero Layer 1 deps, zero secrets, zero keyed-crypto crates, zero TLS/HTTP client or server crates |
| 1 | [`token-vault`](crates/token-vault/README.md) | Outbound TCB: upstream OAuth 2.1 (opaque `FlowNonce`) & static/unauthenticated upstreams, `OBV1` AEAD vault (`admin_epoch`), `hyper-util`+`hyper-rustls`, dual permit pools (`rpc_permits` / `stream_permits`), `Guarded<VaultAdmin, P>` | Zero Layer 1 deps, zero UI/cookie/downstream-auth/MCP concepts, zero HTTP server/HTML/`reqwest`, `!Clone VaultAdmin` |
| 2 | [`mcp-gateway`](crates/mcp-gateway/README.md) | CLI (`check --offline` / `check` / `serve`), unified config & topology validator, `GatewayConfigSnapshot` / `GatewayRuntimeState` split, zero-JS Maud UIs, per-listener connection semaphores, `nix/module.nix` | Zero direct secret access, zero direct keyed-crypto or TLS/HTTP client crates |

## MCP Aggregation

`UpstreamId` is restricted to `1..=32` ASCII `[a-z0-9-]` (alphanumeric ends), enabling two escape-free bijections:

| Codec | Bijection | Scope |
|---|---|---|
| `QualifiedName` | `(u, id) <-> "{u}__{id}"` | Tools, Prompts, Tasks (`taskId`), `completion(ref/prompt)`, `Mcp-Name` (`tools/call`, `prompts/get`) |
| `QualifiedUri` | `(u, uri) <-> "x-mcpgw:{u}/{uri}"` | Resources, Templates, `subscriptions/listen`, `completion(ref/resource)`, `Mcp-Name` (`resources/read`), embedded `resource`/`resource_link` URIs |

Protocol handling by generation:

- **`2026-07-28` (primary)**: stateless aggregation for `server/discover`, bounded-pagination/budget-capped `fan_out` (`4096` items / `8 MiB`), `dispatch_one` (MRTR `input_required`, SSE progress validation, grant-scoped cancel), and `subscriptions/listen` (per-caller/per-endpoint quotas, bounded reconnect with synthetic `list_changed`, `grant_exp` & graceful shutdown termination).
- **`2025-xx` upstreams (`compat2025/`)**: two-stage `AutoProbe` latch, empty `{}` client capabilities on shared session `initialize`, gateway-allocated monotonic `u64` upstream JSON-RPC IDs, bounded `(GrantId, ClientReqId)` cancel multimap, and 1x `404` auto re-initialize.
- **`2025-xx` clients**: opt-in (`allow_legacy_2025 = true`) stateless compatibility (`initialize` without `Mcp-Session-Id`, `subscribe: false`, `listChanged: false`, `GET 405`).

## Security & Verification

- **Stateless TV-Login**: `GET /authorize` writes zero server RAM, sets a per-flow cookie (`__Host-mcpgw_flow.<flow_id>`), and displays a 50-bit Crockford Base32 confirmation code (`XXXXX-XXXXX`) that the operator approves in the private Admin UI (`&OperatorProof`) against config-derived `(client_id, endpoint)` selectors. Prefetch requests (`Sec-Purpose: prefetch`) use read-only `peek_flow`.
- **Capability-Enforced Wiring**: `/mcp` accesses `McpMux` exclusively through `EndpointTable::enter(&EndpointGrant)`; Admin UI accesses `VaultAdmin` exclusively through `Guarded<VaultAdmin, OperatorProof>`. `POST /logout` persists `admin_epoch` in the `OBV1` vault to immediately revoke stolen UI sessions across restarts.
- **Three-Layer Verification**:
  - **(A) Mechanical Theorems**: `#![forbid(unsafe_code)]`, `compile_fail` doctests pinned to rustc error codes, exhaustive `match` proofs, algebraic laws, and production-driving BFS model checks (`token-vault` `Slot::step` and `gateway-auth` TV-Login).
  - **(B) Architectural Constraints**: automated `cargo metadata` DAG/dependency/feature checks (`arch_constraints.rs`) and `crates/gateway-core/clippy.toml` I/O/env/time bans.
  - **(C) Protocol Conformance & E2E**: offline validation against the vendored official MCP `2026-07-28` JSON Schema, RFC 7636/8252/8414/8707/9207/9728/6265bis tests, OBV1 golden binary compat, URL parser matrix, and cross-crate E2E tests.

## Configuration (`config.toml`)

Flat MCP-only topology (`[credentials]` [optional] -> `[upstreams]` -> `[endpoints]` <- `[clients]`):

```toml
[server]
mcp_listen = "127.0.0.1:8080"
ui_listen = "127.0.0.1:8092"
max_mcp_connections = 512
max_ui_connections = 64
max_concurrent_rpc = 256
max_concurrent_streams = 64

[storage]
dir = "/var/lib/mcp-gateway/vault"
vault_key_file = "storage.key"

[ui]
public_base_url = "https://admin.example.com"
operator_token_file = "operator.token"
title = "mcp-gateway"

[mcp]
public_base_url = "https://mcp.example.com"
signing_key_file = "mcp_signing.key"
# previous_signing_key_file = "mcp_signing_prev.key"
tv_login_ttl_secs = 300
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 2592000
max_grant_lifetime_secs = 7776000

[credentials.provider]
type = "oauth_static"
auth_server = "https://accounts.example.com"
client_id = "your-client-id"
client_secret_file = "provider.client_secret"
scopes = ["read"]

[upstreams.calendar]
url = "https://calendar.example.com/mcp"
credential = "provider"
protocol = "auto"

[upstreams.public-docs]
url = "https://docs.example.com/mcp"
protocol = "2026-07-28"

[clients.assistant]
client_secret_file = "assistant.secret"
redirect_uris = ["https://client.example.com/oauth/callback"]
revocation_epoch = 0

[endpoints.default]
path = "/mcp"
upstreams = ["calendar", "public-docs"]
clients = ["assistant"]
allow_legacy_2025 = true
max_concurrent_subscriptions = 16
max_subscriptions_per_caller = 4
```

Validate offline (build-time safe, zero secret reads) or online:

```bash
mcp-gateway check --config /etc/mcp-gateway/config.toml --offline
mcp-gateway check --config /etc/mcp-gateway/config.toml
mcp-gateway serve --config /etc/mcp-gateway/config.toml
```

## Roadmap

- **v0.1**: 5-crate pure-MCP gateway, MCP `2026-07-28` + isolated `2025-xx` compat, stateless TV-Login + Token v2, `OBV1` AEAD vault with `admin_epoch`, hardened NixOS module.
- **v0.2**: Non-disruptive `ArcSwap<GatewayConfigSnapshot>` hot reload.
- **v0.3**: Per-endpoint tool allowlists and SHA-256 tool-definition pinning via `mcp_mux::ToolPolicy`.
- **v1.0**: Retire legacy `OBV1` migration compatibility fields (`session_key` / `oauth-broker` `binding_hash`).

## Documentation

- [Contributing & Verification Gate](CONTRIBUTING.md)
- [v0.1 Design Specification (Japanese)](docs/design.ja.md)

## License

MIT — [`LICENSE`](LICENSE)
