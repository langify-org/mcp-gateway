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
| 0 | [`gateway-core`](crates/gateway-core/README.md) | Pure value kernel shared by >= 2 crates (`Refined`, `CleanPath`, `parse_http_url` / `PublicBaseUrl`, `hex_encode_lower` / `hex_nibble`, `UpstreamId`, `EndpointName`, `ClientId`, `GrantId`, `Parsed`, `SecretPath`, `UnixSecs`, `Guarded<T, P>`, `TransportError`) | Zero workspace deps, zero async/crypto/HTTP; I/O, `Path` FS queries, `std::env`, `std::thread`, and wall-clock time banned via `clippy.toml` |
| 1 | [`gateway-auth`](crates/gateway-auth/README.md) | Inbound TCB: OAuth 2.1 AS, `InboundRedirectUri`, Token v2 (HKDF-SHA256 + `previous_signing_key_file`), stateless TV-Login + `ApprovedTable`, unified `OperatorProof` (with failure throttling), capability-gated `EndpointTable<T>`, `AuthConfigSnapshot` / `AuthRuntimeState` | Zero Layer 1 deps, zero upstream/MCP/HTTP/HTML concepts, zero disk persistence, secret modules & `Loaded` are `pub(crate)` |
| 1 | [`mcp-mux`](crates/mcp-mux/README.md) | Pure MCP protocol: stateless `2026-07-28` core, `TaskOwnershipTable` (per-`GrantId` task isolation), isolated `compat2025/` driver, `ToolPolicy` extension port, `MuxConfigSnapshot` / `MuxRuntimeState`, exhaustive `TransportError` mapping | Zero Layer 1 deps, zero secrets, strict direct normal dep allowlist, zero keyed-crypto crates, zero TLS/HTTP client or server crates |
| 1 | [`token-vault`](crates/token-vault/README.md) | Outbound TCB: `UpstreamCallbackUrl`, upstream OAuth 2.1 (opaque `FlowNonce`) & static/unauthenticated upstreams, `OBV1` AEAD vault (`admin_epoch`), `hyper-util`+`hyper-rustls`, dual permit pools, `VaultConfigSnapshot` / `VaultRuntime` split, `Guarded<VaultAdmin, P>` | Zero Layer 1 deps, zero UI/cookie/downstream-auth/MCP concepts, zero HTTP server/HTML/`reqwest`, `!Clone VaultAdmin` |
| 2 | [`mcp-gateway`](crates/mcp-gateway/README.md) | CLI (`check --offline` / `check` / `serve`), unified config & topology validator, 3-pillar `GatewayConfigSnapshot` / `GatewayRuntimeState` split, zero-JS Maud UIs, per-listener connection semaphores, `nix/module.nix` | Zero direct secret access, strict direct dep allowlist (zero keyed-crypto or TLS/HTTP client crates), automated `open::<OperatorProof>` check |

## MCP Aggregation

`UpstreamId` is restricted to `1..=32` ASCII `[a-z0-9-]` (alphanumeric ends), enabling two escape-free bijections:

| Codec | Bijection | Scope |
|---|---|---|
| `QualifiedName` | `(u, id) <-> "{u}__{id}"` | Tools, Prompts, Tasks (`taskId`), `completion(ref/prompt)`, `Mcp-Name` (`tools/call`, `prompts/get`) |
| `QualifiedUri` | `(u, uri) <-> "x-mcpgw:{u}/{uri}"` | Resources, Templates, `subscriptions/listen`, `completion(ref/resource)`, `Mcp-Name` (`resources/read`), embedded `resource`/`resource_link` URIs |

Protocol handling by generation:

- **`2026-07-28` (primary)**: stateless aggregation for `server/discover`, bounded-pagination/budget-capped `fan_out` (`4096` items / `8 MiB`), `dispatch_one` (MRTR `input_required`, bounded SSE with priming-event handling, `TaskOwnershipTable` per-`GrantId` task isolation, grant-scoped cancel), and `subscriptions/listen` (per-caller/per-endpoint quotas, bounded reconnect with 60s stability window + 20 total cap + synthetic `list_changed`, `grant_exp` & graceful shutdown termination).
- **`2025-xx` upstreams (`compat2025/`)**: two-stage `AutoProbe` latch, empty `{}` client capabilities on per-`(endpoint, upstream)` `initialize` sessions, process-global monotonic `u64` upstream JSON-RPC IDs, bounded `(GrantId, ClientReqId)` cancel multimap (`in_flight`), and 1x `404` auto re-initialize.
- **`2025-xx` clients**: opt-in (`allow_legacy_2025 = true`) stateless compatibility (`initialize` without `Mcp-Session-Id`, `subscribe: false`, `listChanged: false`, `GET 405`).

## Security & Verification

- **Stateless TV-Login & POST-Only Redemption**: `GET /authorize` writes zero server RAM, sets a per-flow cookie (`__Host-mcpgw_flow.<flow_id>`, pruned to max 4 active cookies per browser), and displays a 50-bit Crockford Base32 confirmation code (`XXXXX-XXXXX`, derived via `HMAC(k_flow, "mcpgw/v2/user-code\0" || flow_token || "\0" || flow_nonce)`) that the operator approves in the private Admin UI (`&OperatorProof`, login throttled with HTTP `429` + `Retry-After`) against config-derived `(client_id, endpoint)` selectors. `GET /authorize/poll` is strictly read-only (`peek_flow` only); redemption happens exclusively via CSRF-protected `POST /authorize/poll` (`[Complete Authorization]`). Upstream OAuth flows use isolated per-credential cookies (`__Host-mcpgw_oauth_flow.<cred_id>`).
- **Capability-Enforced Wiring**: `/mcp` accesses `McpMux` exclusively through `EndpointTable::enter(&EndpointGrant)`; Admin UI accesses `VaultAdmin` exclusively through `Guarded<VaultAdmin, OperatorProof>` (verified mechanically via `open::<OperatorProof>` check). `POST /logout` persists `admin_epoch` in the `OBV1` vault and updates `AuthServer` inside a detached task to revoke stolen UI sessions immediately and across restarts (note: restoring an older `state.sealed` backup rolls back `admin_epoch` — rotate `operator_token_file` or `signing_key_file` on backup restore).
- **Three-Layer Verification**:
  - **(A) Mechanical Theorems**: `#![forbid(unsafe_code)]`, `compile_fail` doctests pinned to rustc error codes, exhaustive `match` proofs, algebraic laws, and production-driving BFS model checks (`token-vault` `Slot::step` and `gateway-auth` TV-Login).
  - **(B) Architectural Constraints**: automated `cargo metadata` DAG/allowlist/feature checks, `open::<OperatorProof>` & zero `find("://")` source checks, cross-crate URL differential corpus (`arch_constraints.rs`), `crates/gateway-core/clippy.toml` bans, and `flake.nix` `checks.{fmt,lint}` (`cargo fmt`, `nixfmt`, `clippy -D warnings`, `cargo doc -D warnings`).
  - **(C) Protocol Conformance & E2E**: offline validation against the vendored official MCP `2026-07-28` JSON Schema (SHA-256 pinned), RFC 7636/8252/8414/8707/9207/9728/6265bis tests, OBV1 golden binary compat, URL parser matrix, and cross-crate E2E tests.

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
- **v0.2**: Non-disruptive `ArcSwap<GatewayConfigSnapshot>` hot reload across all three pillars (`AuthConfigSnapshot`, `VaultConfigSnapshot`, `MuxConfigSnapshot`).
- **v0.3**: Per-endpoint tool allowlists and SHA-256 tool-definition pinning via evolved `mcp_mux::ToolPolicy` / `PolicyContext`.
- **v1.0**: Retire legacy `OBV1` migration compatibility fields (`session_key` / `oauth-broker` `binding_hash`).

## Documentation

- [Contributing & Verification Gate](CONTRIBUTING.md)
- [v0.1 Design Specification (Japanese)](docs/design.ja.md)

## License

MIT — [`LICENSE`](LICENSE)
