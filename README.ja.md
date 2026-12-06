# mcp-gateway

[English](README.md) | 日本語

複数のリモート MCP サーバーと上流 OAuth 2.1 認証を束ね、OAuth 2.1 で保護されたエンドポイントとして提供する単一 Rust バイナリ。受信 TLS・WAF・レート制限は手前のリバースプロキシへ委譲する。

## アーキテクチャ

```text
MCP Clients (HTTPS via Reverse Proxy)              Operator Browser
        │ OAuth 2.1 (PKCE S256, RFC 9207)                  │ Zero-JS Admin UI (専用ホスト)
        ▼                                                  ▼
+-----------------------------------------------------------------------------+
| mcp-gateway (bin: CLI / Axum + hyper / Maud ゼロ JS UI / 配線)              |
|   mcp_listen   : /.well-known/*, /authorize, /token, /mcp                   |
|   ui_listen    : /, /login, /logout, /auth/*, /api/status                   |
|   proxy_listen : 任意の生 HTTP 透過プロキシ（互換用）                       |
+------------------+--------------------------+-------------------------------+
                   │                          │                               │
                   ▼                          ▼                               ▼
+-------------------------+  +-------------------------------+  +---------------------------+
| oauth-server (TCB)      |  | mcp-mux (秘密ゼロ)            |  | token-vault (TCB)         |
| OAuth 2.1 AS / Bearer   |  | MCP 2026-07-28 + 2025-xx 集約 |  | 上流 OAuth 2.1 / AEAD Vault|
+-------------------------+  +-------------------------------+  +-------------+-------------+
                                                                              │
                                                                              ▼
                                                                    Upstream Remote MCPs
```

全クレートで `#![forbid(unsafe_code)]` を強制し、3 つのライブラリクレート間に横の依存を持たない。

| クレート | 責務 | 境界・制約 |
|---|---|---|
| [`token-vault`](crates/token-vault/README.md) | 上流 OAuth 2.1・静的鍵・自動更新・RFC 7009 失効・AEAD Vault（`OBV1`）・認証注入送信 | 秘密型はすべて `pub(crate)`、`oauth-broker` の `state.sealed` と互換 |
| [`oauth-server`](crates/oauth-server/README.md) | 下流 OAuth 2.1 AS・署名 AT/RT 発行＆検証・静的 Bearer ゲート | 秘密型はすべて `pub(crate)`、ディスク永続化なし |
| [`mcp-mux`](crates/mcp-mux/README.md) | MCP `2026-07-28` 1:N 多重化・`2025-xx` 互換 | 秘密ゼロ・暗号クレート非依存・TLS/HTTP クライアント非依存（`hyper-rustls` / `rustls` 非依存） |
| [`mcp-gateway`](crates/mcp-gateway/README.md) | CLI・HTTP リスナー・ゼロ JS UI・3 クレートの配線 | 暗号クレート・TLS/HTTP クライアント非依存（`hyper-rustls` / `rustls` 非依存）、秘密型へアクセス不可 |

## MCP 集約

上流識別子 `UpstreamId` を `[a-z0-9-]+` に限定し、2 つの全単射で名前空間化する。

| 変換 | 対象 |
|---|---|
| `(u, id) ↔ "{u}__{id}"` | Tools / Prompts / Tasks / `completion(ref/prompt)` / `Mcp-Name`（`tools/call`・`prompts/get`） |
| `(u, uri) ↔ "mcp://{u}/{uri}"` | Resources / Templates / `subscriptions/listen` / `completion(ref/resource)` / `Mcp-Name`（`resources/read`）・埋め込み URI |

プロトコル世代ごとの扱い：

- **`2026-07-28`（主系）**：全プリミティブ・MRTR（`input_required`）・`subscriptions/listen`・Progress・Cancellation をステートレスに透過合成
- **`2025-xx` 上流**：`Mcp-Session-Id` をインメモリで保持し、期限切れ時は自動再 `initialize`
- **`2025-xx` 下流**：`Mcp-Session-Id` を発行しないステートレス互換として応答

## ロードマップ

### v0.1（MVP）

- `token-vault`：上流 OAuth 2.1 Vault・認証注入送信
- `mcp-mux`：MCP `2026-07-28` フル集約および `2025-xx` 互換アダプタ
- `oauth-server`：下流 OAuth 2.1 AS（RFC 9728 / 8414 / 8707 / 9207・PKCE `S256`・固定クライアント・ステートレス署名トークン）および任意 `proxy_listen` 用静的 Bearer ゲート
- `mcp-gateway`：CLI・HTTP/1.1 リスナー・ゼロ JS 管理 UI・`config.toml` による複数下流エンドポイント定義
- NixOS モジュール（RFC 42・`LoadCredential=`・systemd hardening）

### v0.2 以降

| Phase | 追加機能 |
|---|---|
| v0.2 | 管理 UI からの下流エンドポイント作成・編集・個別失効、エンドポイント別認証方式（OAuth 2.1 / 静的 Bearer） |
| v0.3 | エンドポイント別ツール認可チェックリスト、ツール定義 SHA-256 ハッシュ固定 |
| v0.4+ | 下流 CIMD（SEP-991）・DCR（RFC 7591）・RT 再利用検知・Passkey |

## 設定例（`config.toml`）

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

## ドキュメント

- [v0.1 設計仕様（docs/design.ja.md）](docs/design.ja.md)

## ライセンス

MIT — [`LICENSE`](LICENSE)
