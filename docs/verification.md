# What to trust in the Lean gateway

Start with [the example](../examples/local.toml). The `default` endpoint binds
the registered client `demo` to the upstream `local`. Authorization binds an
endpoint name and a canonical resource URL to the verified token. A tool name
then selects an upstream within the endpoint.

## What Lean checks

The statements below refer to the functions executed by the gateway.
[tests/Proofs.lean](../tests/Proofs.lean) collects the transitive axioms of
each named theorem and rejects any outside `propext`, `Quot.sound` and
`Classical.choice`. The statements have different scopes.

| Declaration | Guarantee | Where it is used |
| --- | --- | --- |
| [Mux.requestBody_roundtrip](../Gateway/Mux/Protocol.lean) | Weblib decodes the generated JSON value to the same ID and the call constructed by `namedCall`. | Upstream requests |
| [Mux.response_roundtrip](../Gateway/Mux/Protocol.lean) | Weblib recovers the encoded response ID and outcome. | Downstream JSON replies |
| [Mux.notification_spec](../Gateway/Mux/Protocol.lean) | The JSON value from `notification` satisfies `JsonRpc.Spec.notification`, including the absence of an ID. | Subscription invalidations before metadata changes |
| [Mux.roundtrip](../Gateway/Mux/Namespace.lean) | For each space and well-formed target, resolving its qualified representation recovers exactly that target. | List responses and dispatch |
| [Mux.injective](../Gateway/Mux/Namespace.lean) | Within one space, equal qualified strings imply equal targets. | Names and resource URIs |
| [Auth.Grant.uniqueResource](../Gateway/Auth/Grant.lean) | Any two grants for the same key ring, token kind and wire string agree on endpoint identity and URL. | [mcp](../Gateway/Serve.lean) passes an access grant indexed by the configured keys to [runCall](../Gateway/Web/Streams.lean). |
| [Auth.refresh_bound](../Gateway/Auth/Grant.lean) | Reissuing claims caps the expiry at original issue time plus the configured limit. | Access and refresh token issuance |
| [Auth.singleUse](../Gateway/Auth/Login.lean) | After burning a ticket digest, no matching ticket remains in the resulting list. | [token](../Gateway/Web/Browser.lean) updates the table under a mutex. |
| [Mux.ownerWitness](../Gateway/Mux/Protocol.lean) | Successful task lookup implies a matching, unexpired entry for this grant and target. | Task listing, dispatch and subscription planning |
| [Mux.Hint.conservative](../Gateway/Mux/Protocol.lean) | The merged cache lifetime is at most each input lifetime. | Discovery and paginated lists |
| [Mux.Budget.decreases](../Gateway/Mux/Recovery.lean) | Every permitted retry strictly reduces the total retry budget, even after a stable connection. | Subscriptions after disconnects |

For instance, the grant theorem relies on the deterministic result of
`verify keys kind token`. It makes no assumption about unforgeability.
The task theorem concerns the lookup predicate. It leaves the provenance,
insertion and concurrent maintenance of the table as further obligations.

## JSON-RPC boundary

The [Lake lock](../lake-manifest.json) selects Weblib. Its
[codec laws](https://github.com/langify-org/weblib/blob/56ec5c8d71d43a81af54e28ede3118b47c7ff93f/Impl/JsonRpcLean/Codec/Laws.lean)
apply to `Lean.Json` values. Parsing bytes, printing text and changing IDs between
clients and upstreams are outside the round-trip proofs.

The gateway keeps its existing numeric checks after JSON parsing. For example,
Weblib can decode `-32602.0` as an integer error code. The gateway requires a
zero decimal scale for error codes and numeric request IDs. The
[HTTP tests](../tests/e2e.py) check that an upstream code of `-32602.0` yields
HTTP 502 while `-32602` passes through, including an explicit null error payload.

## Reproduce the checks

```sh
nix flake check -L
nix develop
lake build Gateway mcp-gateway
lake env lean tests/Proofs.lean
python3 tests/e2e.py
```

[CI](../.github/workflows/lean.yml) checks the Lake lock and runs the flake checks
for pull requests targeting `lean` and pushes to that branch. To update Weblib,
pin a full commit in [lakefile.lean](../lakefile.lean), run
`lake --keep-toolchain update weblib` in the development shell, and update the
unpacked source hash in [flake.nix](../flake.nix). The Nix build uses a local
Lake override for that source. The installed package includes the gateway license
and Weblib's license and notices under `share/doc/mcp-gateway`.

To include the reference executable, run the following from a checkout
with the Rust history available. Both binaries use a temporary vault.
The second server takes over the same local ports after the first exits.

```sh
ref=$(mktemp -d)
git worktree add --detach "$ref" 460074b7cc712a5f495c485fd2fe334da061e170
rust=$(nix build "$ref" --no-link --print-out-paths)
RUST_GATEWAY="$rust/bin/mcp-gateway" RUST_LOG=error GATEWAY_SEED=20260728 GATEWAY_RESTARTS=64 python3 tests/e2e.py
git worktree remove "$ref"
```

The [black-box test](../tests/e2e.py) checks the following boundaries.

- Offline TOML validation before any keys exist, including invalid references, header
  names, callback URLs, cookie host separation and subscription limits.
- Operator sign-in, origin checks, signed browser flows, crossed cookies, consent,
  proof key verification, authorization code replay, refresh, rotation, resource
  mismatch and revocation epochs.
- Upstream static credentials, explicit OAuth endpoints, discovery, dynamic
  client registration, callback replay, local revocation and authenticated
  reload of the OBV1 snapshot. Changing the last byte causes a failed check.
- MCP discovery, pagination, name and header routing, tasks isolated across grants,
  legacy session initialization, non-cacheable input requests, progress before
  completion, blocked-call cancellation, split UTF-8 frames, subscription recovery
  and filtering unsolicited updates.
- With `RUST_GATEWAY`, the Rust build displays the same code for a Lean-issued
  browser flow, accepts a Lean-issued bearer, and uses the saved upstream
  credential. For 32 generated names per seed, both servers must forward the
  expected local name and return the same content. The generated cases increase
  in length. Replay with the failing seed and name. This is a differential sample
  with no automatic shrinking.

## Trust boundary

The Lean kernel checks the propositions above. The executable additionally relies on
the Lean compiler, runtime and scheduler, Std.Http framing, Lake TOML and Lean JSON
parsers, the clock, the host filesystem, process isolation and the C ABI.
The native code in [native.c](../native.c) binds libsodium for entropy, encodings,
SHA-256, HMAC, HKDF, constant-time comparison and XChaCha20-Poly1305, libcurl for
outbound HTTP/TLS, and Linux file APIs for locking and atomic replacement.
Review the native bindings alongside [Gateway.Transport.System](../Gateway/Transport/System.lean).
The service trusts the configured upstreams, the configured OAuth issuer and its
discovery document, the operator, and any reverse proxy in front of the listeners.

Read the protocol decisions alongside [PKCE](https://www.rfc-editor.org/rfc/rfc7636.html),
[loopback redirects](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3),
[issuer identification](https://www.rfc-editor.org/rfc/rfc9207.html) and
[OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700.html).
The MCP version strings and extension behavior follow the
[reference implementation](https://github.com/langify-org/mcp-gateway/tree/460074b7cc712a5f495c485fd2fe334da061e170/crates/mcp-mux).
A full protocol conformance claim would require independent specification review.

## Migration limits

- Use a separate test deployment. The Rust workspace's entire conformance,
  failure-injection, concurrency and resource-liveness suite has yet to be ported.
  The exercised URI and vault variants cover a subset of existing installations.
  Never run two servers against a writable production vault during evaluation.
- The admin listener always requires an operator token. The optional Rust
  unauthenticated development mode is excluded. Operator sessions, approvals,
  authorization codes, active tasks and legacy sessions are process-local.
  The HTML pages, status payload, diagnostics and some OAuth error responses differ.
- The endpoint protocol accepts the 2026 profile and optional 2025 versions.
  Legacy protocol discovery, capability merging, retry scheduling and per-provider
  refresh coordination are simplified. The default tool policy allows all tools
  in a configured endpoint. No downstream MCP server-initiated requests are relayed.
- The JSON and SSE paths impose size limits. Tool progress is relayed for matching
  progress tokens. Cancellation closes the local transfer. The upstream may already
  have performed an external action. The tests make no durability or exactly-once
  claim for remote effects.
- Lean heap values can retain secret bytes. Secret erasure across all copies, timing
  behavior, crash consistency and load limits need independent review. The suite
  runs against loopback fixtures. Public TLS, a live OAuth provider, a browser
  engine and a NixOS boot are outside it.
- The tested platform is x86_64 Linux. The flake also declares aarch64 Linux.
  Cross-architecture behavior remains unverified.
