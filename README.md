# mcp-gateway · Lean 4

[日本語の案内](README.ja.md) · [Guarantees and limits](docs/verification.md) · [Example configuration](examples/local.toml)

Expose several upstream MCP servers through one OAuth-protected endpoint. A client sees
`calendar__lookup` and `mail__lookup`. The gateway checks its grant, removes the first
namespace, and calls `lookup` on the selected server with that server's credentials.
A resource URI such as `doc://a/b` comes back as `x-mcpgw:mail/doc://a/b`.

This branch is an independent Lean 4 port of [the Rust gateway](https://github.com/langify-org/mcp-gateway/tree/460074b7cc712a5f495c485fd2fe334da061e170).
It runs real HTTP listeners and has a tested interoperability subset. Treat it as an
experimental build. Use a separate vault and test credentials while evaluating it.

## Try the complete local flow

On Linux with Nix and flakes, run the checks and inspect the example without reading secrets.

```sh
nix flake check -L
nix run . -- check --offline -c examples/local.toml
```

The Nix shell and package use the same [Lean toolchain](lean-toolchain) as the
[pinned Weblib dependency](lake-manifest.json). When switching from an older
Lean version, run `lake clean` once inside the new shell before building.

```sh
nix develop
lake build Gateway mcp-gateway
lake env lean tests/Proofs.lean
python3 tests/e2e.py
```

The E2E run creates temporary private files, starts mock upstreams, approves a client
through the admin listener, obtains tokens, calls tools, and exercises cancellation,
stream recovery, restarts, rotation and rejection paths. It needs IPv4 and IPv6 loopback.
Set `RUST_GATEWAY` to an absolute path to the reference executable to compare both servers.
See [the verification guide](docs/verification.md) for the exact comparison and replay commands.

## Run a gateway

[examples/local.toml](examples/local.toml) expects an upstream on port 9000 and a
client registered as `demo`. Run the following from the checkout in the development shell.
The commands create new local credentials in a fresh temporary directory.

```sh
repo=$PWD
work=$(mktemp -d)
cd "$work"
umask 077
for name in signing.key vault.key operator.token demo.secret; do
  python3 -c 'import secrets; print(secrets.token_hex(32))' > "$name"
done
"$repo/.lake/build/bin/mcp-gateway" check -c "$repo/examples/local.toml"
"$repo/.lake/build/bin/mcp-gateway" serve -c "$repo/examples/local.toml"
```

- Configure the MCP client with `http://127.0.0.1:8080/mcp`, the contents of
  `demo.secret`, and the registered callback `http://127.0.0.1:7777/callback`.
- Open `http://[::1]:8092/login` and use `operator.token`. Review the client, endpoint
  and callback in the client browser. Enter the displayed code, `demo` and `default` in the
  operator browser. Complete the authorization in the original window.
- Keep the keys and vault together across restarts. Relative secret paths use
  `CREDENTIALS_DIRECTORY` if present, otherwise the process working directory. The
  storage directory is relative to the working directory. The server expects distinct
  public and admin hostnames. Terminate TLS outside the process for HTTPS deployments.
- The [NixOS module](nix/module.nix) is exported as `nixosModules.default`.
  Set `services.mcp-gateway.package` to the flake's package.

## Read one request

| Question | Start here |
| --- | --- |
| Which listener and route receive it? | [Main](Main.lean) → [configuration](Gateway/Config.lean) → [serve](Gateway/Serve.lean) |
| Who may enter the endpoint? | [Admits, Verified and Grant](Gateway/Auth/Grant.lean) → [runCall](Gateway/Web/Streams.lean) |
| Which upstream receives a tool call? | [parseCall and dispatch](Gateway/Mux/Protocol.lean) → [resolve](Gateway/Mux/Namespace.lean) → [one](Gateway/Mux/Dispatch.lean) |
| Where does the outbound token come from? | [lease and send](Gateway/Vault/OAuth.lean) → [sealed storage](Gateway/Vault/Storage.lean) |
| How do updates survive a disconnect? | [subscription contract](Gateway/Mux/Subscription.lean) → [recovery](Gateway/Mux/Recovery.lean) |

[Weblib](https://github.com/langify-org/weblib) supplies the JSON-RPC types, codec and proofs.
[Protocol](Gateway/Mux/Protocol.lean) imports `JsonRpcLean.Codec.Laws` for single messages.
The gateway requires named parameters when supplied. An omitted ID signals a notification.
A request ID must be a string or a number with zero decimal scale. Explicit null is rejected.

`requestBody_roundtrip` and `response_roundtrip` cover the generated Lean JSON values.
`notification_spec` proves that the gateway's notification constructor satisfies Weblib's
definition. [The HTTP tests](tests/e2e.py) exercise ID translation and malformed upstream replies.

[Gateway.Transport](Gateway/Transport) contains the local HTTP, event-stream and native interfaces.
[Gateway.Core](Gateway/Core.lean) supplies domain identifiers. Auth, Mux and Vault depend
on these foundations independently. [Runtime](Gateway/Runtime.lean) and
[Web](Gateway/Web) connect them. [native.c](native.c) binds libsodium, libcurl and Linux
file operations. Python runs the external tests.
