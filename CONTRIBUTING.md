# Contributing to `mcp-gateway`

`mcp-gateway` is a pure-MCP OAuth 2.1 gateway and 1:N multiplexer written in `#![forbid(unsafe_code)]` Rust. Every change must preserve the axioms, crate boundaries, and verification gate below.

## Design Axioms

1. **MCP-first, explicit protocol boundaries**: Deliver complete MCP `2026-07-28` primary fidelity plus stateless `2025-xx` compatibility with explicit exclusions (`subscribe: false`, `listChanged: false`, `GET 405`, empty upstream capabilities). Keep non-MCP scope out (no raw HTTP reverse proxy, no `proxy_listen`, no generic `routes`/`RoutePrefix`), and restrict inbound authentication strictly to OAuth 2.1 (no `StaticBearerGate`).
2. **Flat mappings, bijective codecs, minimum cognitive load**: Keep topology flat (`credentials` [optional] -> `upstreams` [global `UpstreamId`] -> `endpoints`), unify human authority into one `OperatorProof`, and keep three lifecycle-distinct gateway secret files (`vault_key_file`, `signing_key_file` [+ optional `previous_signing_key_file` during rotation], `operator_token_file`, plus per-client `client_secret_file`).
3. **Kernel + 3-pillar symmetry**: Organize 5 crates across 3 layers (`gateway-core` at Layer 0; `gateway-auth`, `mcp-mux`, `token-vault` at Layer 1 with **zero** horizontal dependencies; `mcp-gateway` at Layer 2). Only pure value types shared by **>= 2 crates** belong in `gateway-core`; single-pillar types stay in their owning pillar.
4. **Capabilities over strings**: Never downgrade auth proofs or transport faults to forgeable strings or in-band JSON. Gate endpoints via `gateway_auth::EndpointTable<T>::enter(&EndpointGrant)`, gate vault admin ops via `Guarded<VaultAdmin, OperatorProof>` returned directly by `token_vault::open::<P>()` (`VaultAdmin: !Clone`), and propagate faults via `gateway_core::TransportError`.
5. **Honest verification, zero theater**: Separate (A) Theorems with explicit mechanical witnesses and trust assumptions (type/visibility/exhaustiveness proofs, algebraic laws, production-driving BFS model checks), (B) Architectural Constraints (`cargo metadata` DAG/dependency/feature checks + `gateway-core` `clippy.toml` bans), and (C) Protocol Conformance & E2E (vendored official MCP `2026-07-28` JSON Schema, OAuth 2.1 RFC tests, OBV1 compat, URL parser matrix, resource-liveness E2E). Never write tautological `const _` checks or unbacked claims.

## Crate Placement

| Layer | Crate | Owns | Forbidden Dependencies / Hard Boundaries |
|---|---|---|---|
| 0 | `gateway-core` | Shared pure value kernel (>= 2 crates only: `Refined<T, P>`, `CleanPath`, `parse_http_url` / `HttpUrlPolicy` / `ParsedHttpUrl`, `PublicBaseUrl`, `hex_encode_lower` / `hex_nibble`, `UpstreamId`, `EndpointName`, `ClientId`, `GrantId`, `Parsed`, `SecretPath`, `UnixSecs`, `Guarded<T, P>`, `TransportError`) | Zero workspace deps, zero async (`tokio`), zero crypto, zero HTTP runtime (`hyper`/`axum`). Zero I/O, `Path` FS queries, `std::env`, `std::thread`, or wall-clock time (enforced via `clippy.toml` + `#![deny(clippy::disallowed_methods, clippy::disallowed_types)]`). |
| 1 | `gateway-auth` | Inbound TCB: OAuth 2.1 AS, `CanonicalResource`, `EndpointPath`, `InboundRedirectUri`, Token v2 (HKDF-SHA256), stateless TV-Login + `ApprovedTable`, Operator auth (with `OpAuthThrottle`), `EndpointTable<T>`, `OperatorProof`, `EndpointGrant`, `AuthConfigSnapshot` / `AuthRuntimeState`, local `Phase`/`Loaded` | Zero Layer 1 deps, zero upstream/MCP concepts, zero HTTP server/client/HTML (`axum`/`hyper`/`maud`/`rustls`), **zero disk persistence** (reads secret files only). |
| 1 | `mcp-mux` | Pure MCP protocol: stateless `2026-07-28` core, `in_flight` cancel table, `TaskOwnershipTable` (per-`GrantId` task isolation), isolated `compat2025/` driver, `ToolPolicy` port (v0.3 evolution), `MuxConfigSnapshot` / `MuxRuntimeState`, consumes `gateway_core::TransportError` | Zero Layer 1 deps, zero secrets, strict direct normal dep allowlist (`arch_constraints.rs`), **zero keyed-crypto crate dependencies** (`hmac`/`hkdf`/`chacha20poly1305`/`ring`), zero TLS/HTTP client or server (`rustls`/`hyper-rustls`/`axum`). Non-keyed `sha2` allowed for v0.3 tool pinning. |
| 1 | `token-vault` | Outbound TCB: `CredentialId`, `OutboundUrl`, `UpstreamCallbackUrl`, upstream OAuth 2.1 (opaque `FlowNonce`) & static auth, `OBV1` AEAD vault (neutral `admin_epoch`), `hyper-util`+`hyper-rustls`, dual permit pools, `VaultConfigSnapshot` / `VaultRuntime` split, `VaultClient`, `!Clone VaultAdmin` (inside `Guarded`), local `Phase`/`Loaded` | Zero Layer 1 deps, zero UI titles/cookies/downstream auth, zero HTTP server/HTML/`reqwest`. |
| 2 | `mcp-gateway` | CLI (`check --offline` / `check` / `serve`), unified config & topology checks, 3-pillar `GatewayConfigSnapshot` / `GatewayRuntimeState` split, Maud zero-JS UI & cookies (read-only `GET /authorize/poll`, POST-only redemption, 4-cookie pruning, per-credential upstream OAuth cookies), accept-loop caps, `nix/module.nix` | Zero secrets, strict direct dep allowlist (`arch_constraints.rs`) enforcing zero direct keyed-crypto or TLS/HTTP client crates (`rustls`/`hyper-rustls`/`reqwest`), automated `open::<OperatorProof>` wiring check. |

Layer 1 crates may depend **only** on `gateway-core` among workspace crates; cross-pillar wiring belongs in `mcp-gateway`. Keep `OBV1` `state.sealed` (`VAULT_VERSION = 2`) and `binding_hash` binary compatibility intact during the v0.x migration window.

## Pre-commit Verification Gate

Run every check before committing or opening a pull request:

```bash
# 1. Formatting, strict lints (includes crates/gateway-core/clippy.toml I/O & env bans), and rustdoc
cargo fmt --all -- --check
nixfmt --check flake.nix nix/module.nix
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# 2. Unit, production-driving BFS, architectural DAG/feature, schema & E2E tests
cargo test --workspace

# 3. Compile-time isolation & capability proofs (compile_fail doctests)
cargo test --workspace --doc

# 4. Nix build, offline config check, module evaluation, fmt, and lint (clippy + rustdoc) gates
nix flake check
```

Checklist before pushing:
- Every crate root begins with `#![forbid(unsafe_code)]`; secret types are `pub(crate)`, `!Clone`, `Zeroizing`, redact `Debug`, and never expose test-forging Cargo features.
- Do not add Layer 1 horizontal deps or move single-pillar types into `gateway-core`; wire cross-pillar capabilities in `mcp-gateway`.
- Every checked enum uses exhaustive `match` (never hand-maintained arrays), BFS tests drive production transition functions directly, and composition invariants state both their mechanical witness and explicit trust assumptions.
- Config schema or validation changes stay covered by `mcp-gateway check --offline` workspace tests (no duplicate Nix regex validators).
- No personal infrastructure names, hostnames, or secrets appear anywhere in code, tests, docs, or Nix examples.
- Spec changes update [`docs/design.ja.md`](docs/design.ja.md) in the same change set.
