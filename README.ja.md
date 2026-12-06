# mcp-gateway

[English](README.md) | 日本語

複数のリモート MCP サーバーと上流 OAuth 2.1 / 静的認証情報を束ね、OAuth 2.1 で保護されたエンドポイントとして提供する純粋 MCP 単一バイナリ Rust ゲートウェイ（全クレート `#![forbid(unsafe_code)]`）。受信 TLS 終端・WAF・IP レート制限は前段のリバースプロキシへ委譲する。

## アーキテクチャ

5 クレートを厳格な 3 層 DAG へ整理し、Layer 1 の 3 本柱間に横依存を持たない。

```text
MCP Clients (HTTPS via Reverse Proxy)              Operator Browser
        │ OAuth 2.1 + 無状態 TV-Login                      │ Zero-JS Admin UI（専用ホスト）
        ▼                                                  ▼
+-----------------------------------------------------------------------------+
| Layer 2: mcp-gateway（CLI / HTTP/1.1 リスナー / Maud ゼロ JS UI / 配線）    |
|   mcp_listen : /.well-known/*, /authorize, /authorize/poll, /token, /mcp    |
|   ui_listen  : /, /login, /logout, /approvals, /auth/*, /api/status         |
+------------------+--------------------------+-------------------------------+
                   │                          │                               │
                   ▼                          ▼                               ▼
+-------------------------+  +-------------------------------+  +---------------------------+
| Layer 1: gateway-auth   |  | Layer 1: mcp-mux              |  | Layer 1: token-vault      |
| 下流・管理者 TCB（無永続）|  | 純粋 MCP 2026-07-28 + 2025-xx |  | 上流 TCB / OBV1 AEAD Vault|
+------------+------------+  +---------------+---------------+  +-------------+-------------+
             │                               │                                │
             +-------------------------------+--------------------------------+
                                             ▼
                              +-----------------------------+
                              | Layer 0: gateway-core       |
                              | 共有純粋値カーネル          |
                              +-----------------------------+
```

| 層 | クレート | 責務 | 境界・制約 |
|---|---|---|---|
| 0 | [`gateway-core`](crates/gateway-core/README.md) | 2 クレート以上が共有する純粋値カーネル（`Refined`・`CleanPath`・`parse_http_url` / `PublicBaseUrl`・`hex_encode_lower` / `hex_nibble`・`UpstreamId`・`EndpointName`・`ClientId`・`GrantId`・`Parsed`・`SecretPath`・`UnixSecs`・`Guarded<T, P>`・`TransportError`） | ワークスペース依存ゼロ、非同期・暗号・HTTP ゼロ。I/O・`Path` FS 参照・`std::env`・`std::thread`・壁時計は `clippy.toml` で禁止 |
| 1 | [`gateway-auth`](crates/gateway-auth/README.md) | 下流・管理者 TCB：OAuth 2.1 AS、`InboundRedirectUri`、Token v2（HKDF-SHA256＋`previous_signing_key_file`）、無状態 TV-Login と `ApprovedTable`、統一 `OperatorProof`（失敗スロットリング付）、`EndpointTable<T>`、`AuthConfigSnapshot` / `AuthRuntimeState` | Layer 1 横依存ゼロ、上流・MCP・HTTP・HTML 概念ゼロ、ディスク永続化ゼロ、秘密モジュールと `Loaded` は `pub(crate)` |
| 1 | [`mcp-mux`](crates/mcp-mux/README.md) | 純粋 MCP プロトコル：ステートレス `2026-07-28` 主系、`TaskOwnershipTable`（`GrantId` 別タスク分離）、隔離 `compat2025/` ドライバ、`ToolPolicy` ポート、`MuxConfigSnapshot` / `MuxRuntimeState`、網羅的 `TransportError` 写像 | Layer 1 横依存ゼロ、秘密ゼロ、厳格直接通常依存 allowlist、鍵付き暗号クレート非依存、TLS/HTTP クライアント・サーバ非依存 |
| 1 | [`token-vault`](crates/token-vault/README.md) | 上流 TCB：`UpstreamCallbackUrl`、上流 OAuth 2.1（不透明 `FlowNonce`）＆静的／無認証上流、`OBV1` AEAD Vault（`admin_epoch`）、`hyper-util`+`hyper-rustls`、二重許可証プール、`VaultConfigSnapshot` / `VaultRuntime` 分離、`Guarded<VaultAdmin, P>` | Layer 1 横依存ゼロ、UI・クッキー・下流認証・MCP 概念ゼロ、HTTP サーバ・HTML・`reqwest` 非依存、`!Clone VaultAdmin` |
| 2 | [`mcp-gateway`](crates/mcp-gateway/README.md) | CLI（`check --offline` / `check` / `serve`）、統合設定＆トポロジ検証、3 本柱 `GatewayConfigSnapshot` / `GatewayRuntimeState` 分離、Maud ゼロ JS UI、リスナー別接続セマフォ、`nix/module.nix` | 秘密直接読取ゼロ、厳格直接依存 allowlist（鍵付き暗号・TLS/HTTP クライアント非依存）、`open::<OperatorProof>` 自動検査 |

## MCP 集約

`UpstreamId` を `1..=32` 文字の ASCII `[a-z0-9-]`（両端英数字）へ限定し、2 つの全単射コーデックで名前空間化する。

| コーデック | 全単射写像 | 適用対象 |
|---|---|---|
| `QualifiedName` | `(u, id) ↔ "{u}__{id}"` | Tools・Prompts・Tasks（`taskId`）・`completion(ref/prompt)`・`Mcp-Name`（`tools/call`・`prompts/get`） |
| `QualifiedUri` | `(u, uri) ↔ "x-mcpgw:{u}/{uri}"` | Resources・Templates・`subscriptions/listen`・`completion(ref/resource)`・`Mcp-Name`（`resources/read`）・埋め込み `resource` / `resource_link` URI |

プロトコル世代ごとの扱い：

- **`2026-07-28`（主系）**：`server/discover`、上限付き `fan_out`（最大 16 ページ・4,096 件 / 8 MiB フェイルクローズ）、`dispatch_one`（MRTR `input_required`・有界 SSE＆プライミング処理・`TaskOwnershipTable` による `GrantId` 別タスク分離・グラント単位キャンセル）、`subscriptions/listen`（呼出元／エンドポイント上限・60s 安定窓＋累積 20 回上限の有界再接続＋`list_changed` 合成・`grant_exp` ＆正常シャットダウン終了）をステートレスに合成する。
- **`2025-xx` 上流（`compat2025/`）**：二段階 `AutoProbe` ラッチ、空 `{}` capability での `(endpoint, upstream)` 分離セッション `initialize`、プロセスグローバル単調増加 `u64` ID、有界 `(GrantId, ClientReqId)` キャンセル多重マップ（`in_flight`）、`404` 時 1 回自動再 `initialize` を提供する。
- **`2025-xx` 下流**：`allow_legacy_2025 = true` 時にステートレス互換（`Mcp-Session-Id` 非発行、`subscribe: false`・`listChanged: false`、`GET 405`）で応答する。

## セキュリティと検証

- **無状態 TV-Login と POST 限定消費**：`GET /authorize` はサーバ RAM を一切消費せず、フロー別クッキー（`__Host-mcpgw_flow.<flow_id>`、ブラウザあたり最大 4 個へ自動プルーニング）と 50-bit Crockford Base32 確認コード（`XXXXX-XXXXX`、`HMAC(k_flow, "mcpgw/v2/user-code\0" || flow_token || "\0" || flow_nonce)`）を発行する。オペレータは専用管理 UI（要 `&OperatorProof`、ログイン失敗時は `429` + `Retry-After` スロットリング）で設定由来の `(client_id, endpoint)` と確認コードを入力して承認する。`GET /authorize/poll` は厳密に読取専用（`peek_flow` のみ）とし、承認消費は CSRF 保護済み `POST /authorize/poll`（`[Complete Authorization]`）でのみ実行する。上流 OAuth フローはクレデンシャル単位のクッキー（`__Host-mcpgw_oauth_flow.<cred_id>`）で並行衝突を防止する。
- **ケイパビリティ配線**：`/mcp` は `EndpointTable::enter(&EndpointGrant)` 経由でのみ `McpMux` へ到達し、管理 UI は `Guarded<VaultAdmin, OperatorProof>` 経由でのみ `VaultAdmin` を操作する（`open::<OperatorProof>` 配線は `arch_constraints.rs` で自動検査）。`POST /logout` はデタッチ済みタスク内で `OBV1` Vault の `admin_epoch` 永続化と `AuthServer` 同期を完遂し、窃取された UI セッションクッキーを即時かつ再起動跨ぎで失効させる（古い `state.sealed` バックアップ復元時は `admin_epoch` 巻き戻りに備え `operator_token_file` または `signing_key_file` をローテーションすること）。
- **3 層検証**：
  - **(A) 定理群**：`#![forbid(unsafe_code)]`、エラーコード固定 `compile_fail` doctest、網羅的 `match` 証明、代数的法則、本番遷移関数を直接駆動する BFS モデル検査（`token-vault` `Slot::step`・`gateway-auth` TV-Login）。
  - **(B) アーキテクチャ制約**：`cargo metadata` による DAG・厳格依存 allowlist・feature 不在・`open::<OperatorProof>`・`find("://")` 禁止・クレート横断 URL 差分コーパス検査（`arch_constraints.rs`）、`crates/gateway-core/clippy.toml`、および `flake.nix` の自動 `checks.{fmt,lint}`（`cargo fmt`・`nixfmt`・`clippy -D warnings`・`cargo doc -D warnings`）。
  - **(C) プロトコル適合・E2E**：SHA-256 固定ベンダー済み公式 MCP `2026-07-28` JSON Schema 検証、OAuth 2.1 各 RFC テスト、`OBV1` ゴールデン互換、URL パーサ行列、クレート横断 E2E テスト。

## 設定例（`config.toml`）

平坦な MCP 専用トポロジ（`[credentials]`［任意］→ `[upstreams]` → `[endpoints]` ← `[clients]`）：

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

ビルド時オフライン検証および起動前オンライン検証：

```bash
mcp-gateway check --config /etc/mcp-gateway/config.toml --offline
mcp-gateway check --config /etc/mcp-gateway/config.toml
mcp-gateway serve --config /etc/mcp-gateway/config.toml
```

## ロードマップ

- **v0.1**：5 クレート純粋 MCP ゲートウェイ、MCP `2026-07-28`＋隔離 `2025-xx` 互換、無状態 TV-Login＋Token v2、`admin_epoch` 付き `OBV1` AEAD Vault、ハードニング済み NixOS モジュール。
- **v0.2**：全 3 本柱（`AuthConfigSnapshot`・`VaultConfigSnapshot`・`MuxConfigSnapshot`）を含む `ArcSwap<GatewayConfigSnapshot>` による無停止設定ホットリロード。
- **v0.3**：拡張版 `mcp_mux::ToolPolicy` / `PolicyContext` によるツール単位 allowlist および SHA-256 定義ピン留め。
- **v1.0**：移行ウィンドウ限定の `OBV1` 旧互換フィールド（`session_key` / `oauth-broker` `binding_hash`）の廃止。

## ドキュメント

- [コントリビューション規約・検証ゲート（CONTRIBUTING.md）](CONTRIBUTING.md)
- [v0.1 設計仕様（docs/design.ja.md）](docs/design.ja.md)

## ライセンス

MIT — [`LICENSE`](LICENSE)
