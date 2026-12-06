# mcp-gateway v0.1 設計仕様

[README に戻る](../README.ja.md) | [コントリビューション規約](../CONTRIBUTING.md)

## 0. 設計公理

本仕様および全クレートの実装は、以下の 5 公理に従う。

1. **MCP 専念と明示的プロトコル境界**：MCP `2026-07-28` 主系を完全対応し、`2025-xx` については除外事項（下流 `subscribe: false`・`listChanged: false`・`GET 405`、上流空 capability）を明示したステートレス互換を提供する。非 MCP 機能（`proxy_listen`・生 HTTP リバースプロキシ・汎用 `routes`・`RoutePrefix`）を排除し、下流の流入認証は OAuth 2.1 のみに限定する（`StaticBearerGate` および carve-out 検査を廃止）。
2. **平坦な写像・全単射コーデック・最小認知負荷**：中間層の偶発的間接参照を廃し、`credentials`（任意）→ `upstreams`（第一級グローバル `UpstreamId`）→ `endpoints` の平坦な写像とする。人間の管理者権限は単一の `OperatorProof` に統合し、ゲートウェイ自身の秘密ファイルはライフサイクルが異なる 3 本（`vault_key_file`・`signing_key_file`［ローテ用任意 `previous_signing_key_file`］・`operator_token_file`、＋クライアント毎の `client_secret_file`）とする。
3. **カーネル＋3 本柱の対称性**：Layer 0（共有純粋値カーネル `gateway-core`）、Layer 1（相互横依存ゼロの 3 柱 `gateway-auth`・`mcp-mux`・`token-vault`）、Layer 2（配線・UI・CLI `mcp-gateway`）の 5 クレートで構成する。**`gateway-core` には 2 クレート以上が共有する純粋値型のみを置き**、単一柱固有の型は所有柱へ留める。
4. **文字列ではなくケイパビリティ**：認証済み証明や転送障害を偽造可能な生文字列・インバンド JSON へ落とさない（`gateway_auth::EndpointTable<T>::enter(&EndpointGrant)`、`token_vault::open::<P>()` が直接返す `Guarded<VaultAdmin, OperatorProof>`［`VaultAdmin: !Clone`］、`gateway_core::TransportError`）。型で保証できる範囲（偽造不能性）と Layer 2 の配線規律を区別して明記する。
5. **誠実な検証、演出ゼロ**：検証を (A) 機械的証人と信頼仮定を明記した定理群、(B) アーキテクチャ制約テスト（`cargo metadata` + `clippy.toml`）、(C) プロトコル適合性・E2E 検証の 3 層へ厳密分離し、同語反復の `const _` や無証人の主張を排除する。

## 1. クレート構成と依存 DAG

全 5 クレートで `#![forbid(unsafe_code)]` を強制する。依存グラフは厳格な 3 層 DAG とし、Layer 1 の 3 クレート間に横の依存を持たない。

```text
Layer 2:                     mcp-gateway
                      /           |           \
Layer 1:      gateway-auth     mcp-mux     token-vault
                      \           |           /
Layer 0:                     gateway-core
```

| 層 | クレート | 責務・所有型 | 境界・禁止事項 |
|---|---|---|---|
| 0 | `gateway-core` | 2 クレート以上が共有する純粋値カーネル（`Refined<T, P>`・`CleanPath`・`parse_http_url` / `HttpUrlPolicy` / `ParsedHttpUrl`・`PublicBaseUrl`・`hex_encode_lower` / `hex_nibble`・`UpstreamId`・`EndpointName`・`ClientId`・`GrantId`・`Parsed`・`SecretPath`・`UnixSecs`・`Guarded<T, P>`・中立 `TransportError`） | ワークスペース依存ゼロ、非同期（`tokio`）ゼロ、暗号ゼロ、HTTP ランタイム（`hyper`/`axum`）ゼロ。依存は `serde`・`thiserror`・`url` のみ。I/O・`Path` FS 参照・`std::env`・`std::thread`・壁時計参照は `clippy.toml` + `#![deny(clippy::disallowed_methods, clippy::disallowed_types)]` で禁止 |
| 1 | `gateway-auth` | 下流・管理者 TCB：OAuth 2.1 AS・`CanonicalResource`・`EndpointPath`・`InboundRedirectUri`・Token v2（HKDF-SHA256）・無状態 TV-Login と `ApprovedTable`・オペレータ認証（失敗スロットリング `OpAuthThrottle` 付）・汎用 `EndpointTable<T>`・`OperatorProof`・`EndpointGrant`・`AuthConfigSnapshot` / `AuthRuntimeState`・柱固有 `Phase`/`Loaded` | Layer 1 横依存ゼロ、上流・MCP 概念ゼロ、HTTP サーバ／クライアント／HTML 非依存、**ディスク永続化ゼロ**（秘密ファイル読取のみ）、秘密モジュールおよび `Loaded` は `pub(crate)` |
| 1 | `mcp-mux` | 純粋 MCP プロトコル：ステートレス `2026-07-28` コア、`in_flight` キャンセル表・`TaskOwnershipTable`（`GrantId` 別タスク分離）、隔離された `compat2025/` ドライバ、`ToolPolicy` 拡張ポート、`MuxConfigSnapshot` / `MuxRuntimeState`、`gateway_core::TransportError` の消費 | Layer 1 横依存ゼロ、秘密ゼロ、厳格な直接通常依存 allowlist（`arch_constraints.rs`）＋**鍵付き暗号クレートへの依存ゼロ**（`hmac`/`hkdf`/`chacha20poly1305`/`ring` 禁止）、TLS/HTTP クライアント・サーバ非依存（v0.3 定義ピン留め用の非鍵ハッシュ `sha2` のみ許可予定） |
| 1 | `token-vault` | 上流 TCB：`CredentialId`・`OutboundUrl`・`UpstreamCallbackUrl`・上流 OAuth 2.1（不透明 `FlowNonce`）＆静的認証・`OBV1` AEAD Vault（中立 `admin_epoch` 公開）・`hyper-util`+`hyper-rustls` 外向きクライアント・二重許可証プール・`VaultConfigSnapshot` / `VaultRuntime` 分離・`VaultClient`・`!Clone VaultAdmin`（`open::<P>()` が `Guarded` で返却）・柱固有 `Phase`/`Loaded` | Layer 1 横依存ゼロ、UI タイトル・クッキー・オペレータ認証・下流認証ゼロ、HTTP サーバ／HTML／`reqwest` 非依存、秘密モジュールおよび `Loaded` は `pub(crate)` |
| 2 | `mcp-gateway` | CLI（`check --offline` / `check` / `serve`）・統合設定＆トポロジ検証・3 本柱すべての `GatewayConfigSnapshot` / `GatewayRuntimeState` 分離・Maud ゼロ JS UI およびクッキー入出力・accept ループ上限・`nix/module.nix` | 秘密読み込みゼロ、厳格な直接依存 allowlist（`arch_constraints.rs`）による鍵付き暗号・TLS/HTTP クライアントクレート（`rustls`/`hyper-rustls`/`reqwest`）直接依存ゼロ |

### 1.1 `gateway-core` の中核型（2 クレート以上共有のみ）

単一柱固有の型（`OutboundUrl`・`CredentialId`・`UpstreamCallbackUrl` は `token-vault`、`CanonicalResource`・`EndpointPath`・`InboundRedirectUri`・`EndpointTable<T>` は `gateway-auth`）は `gateway-core` へ入れず、各柱の `Phase`/`Loaded` も各柱にローカル定義する。

- `Refined<T, P>`：不変条件述語 `Predicate<T>` を満たす値のみ構築可能な refined 型。内部フィールド非公開。
- `CleanPath`：
  - 先頭 `/` 必須。生の ASCII `pchar`＋`/` 以外をすべて拒否する（C0 制御文字・空白・`"`・`<`・`>`・`` ` ``・`{`・`}`・`^`・`?`・`#`・`\`・非 ASCII `>= 0x7F` を明示拒否；全 128 ASCII バイト網羅テストを必須とする）。
  - **単一の `%XX` 正規化規則**：すべての `%` は `[0-9A-Fa-f]{2}` の 2 桁 16 進を必須とし（不正 `%`・`%2`・`%ZZ` を拒否）、RFC 3986 unreserved（`A-Z a-z 0-9 - . _ ~`）を復号した上で、残存する正当なエスケープ（非 ASCII UTF-8 のバイト列を含む）を**すべて大文字 `%XX` へ統一**する。
  - 復号後セグメント検査：各セグメントの UTF-8 妥当性および禁止要素（`%00`/NUL・`%2F`・`%5C`・`//`・`.`・`..`・`..;`）を拒否する。
  - **一意な正規形と操作限定**：プロキシ時代の遺物である `strip_prefix` を廃止する。`join` は基底パスとエンドポイントパスの連結に限定し、`CleanPath::parse(p.as_str()) == Ok(p)` の冪等則を全値で保証する（ルート `"/"` は常に単一の正規形）。
  - **`http`/`https` 基底 `Url::set_path` 等価性**：任意の `http`/`https` 基底 `url::Url` に対し `url.set_path(p.as_str())` 後の `url.path()` が `p.as_str()` と完全一致することを検証する。
- 名目識別子型（各別型で取り違えをコンパイルエラー化）：
  - `UpstreamId`：`1..=32` 文字、`[a-z0-9-]`、先頭・末尾 `[a-z0-9]`（`_`・`/`・`:`・`.` 禁止）。
  - `EndpointName`：`1..=64` 文字、`[a-zA-Z0-9_-]`。
  - `ClientId`：OAuth 2.1 `client_id` 兼 `[clients.<client_id>]` 設定キー（`ClientName` との二重型を廃止）。
  - `GrantId`：下流 OAuth グラント発行時に `gateway-auth` が CSPRNG 128-bit で採番する**名目上の識別子**（偽造不能ケイパビリティは `EndpointGrant` 側が担う）。
- `parse_http_url` / `HttpUrlPolicy` / `ParsedHttpUrl` / `PublicBaseUrl`：全 HTTP(S) URL 検証を単一の統一パーサへ集約する（先頭 0 バイト目アンカーによるスキーム検証で `find("://")` バイパスを排除し、非正規 IPv4 `127.1`/`0177.0.0.1`・末尾ドット `localhost.`・`%5C`・userinfo・fragment・port 0 を拒否、IPv6 ループバック `[0:0:0:0:0:0:0:1]` → `[::1]` を正規化、`CleanPath` 往復を検証）。`PublicBaseUrl`（`https://` またはループバック IP `http://127.0.0.1` / `http://[::1]`、`localhost` 禁止、query/fragment 禁止、末尾スラッシュなし）・`gateway_auth::{CanonicalResource, InboundRedirectUri}`・`token_vault::{OutboundUrl, UpstreamCallbackUrl}` のすべてがこの統一コアへ委譲する。
- `hex_encode_lower` / `hex_nibble`：小文字 16 進エンコード・ニブル復号の共有純粋ユーティリティ。
- `Parsed`・`SecretPath`：フェーズ共通マーカーと秘密ファイルパス値型。`SecretPath::resolve(&self, creds_dir: Option<&Path>)` は `creds_dir` を明示引数で受け取り（`std::env` 非参照）、相対パス内の `..` を拒否する。
- `UnixSecs`：オーバーフロー安全な加算・飽和減算・上限クランプ（`MAX_EXPIRY_SECS = 10 年`）・正規 10 進パース・RFC 3339 整形。
- `Guarded<T, P>`：`T` を所有権ごと封入し `access<'a>(&'a self, _proof: &'a P) -> &'a T` でのみ参照を許す汎用ケイパビリティラッパ。`token_vault::open::<P>()` が直接 `Guarded<VaultAdmin, P>` を返し、かつ `VaultAdmin: !Clone` とすることで、裸の `VaultAdmin` をクレート外へ一切露出させない。
- `TransportError`：`token-vault` の内部ライフサイクル語彙を持たない中立転送障害型（`AuthRequired`, `Retryable { retry_after_secs }`, `Overloaded`, `Timeout { kind }`, `Unreachable`, `Protocol`；各バリアントは `upstream: UpstreamId` を保持）。

## 2. 設定モデルと秘密管理

設定ファイルは単一の `config.toml`（全テーブル `#[serde(deny_unknown_fields)]`）とし、v0.1 では起動時に 1 回読み込む（秘密ファイル交換や `revocation_epoch` 変更は**再起動後に反映**）。

### 2.1 トポロジ写像

```text
[credentials.<cred_id>] (任意)
          │ 0..1
          ▼
[upstreams.<upstream_id>]  ◄─── 第一級グローバル UpstreamId
          │ M:N
          ▼
[endpoints.<endpoint_name>] ◄── M:N ── [clients.<client_id>]
```

### 2.2 セクション定義

| セクション | 主要フィールド | 既定値・制約 |
|---|---|---|
| `[server]` | `mcp_listen`, `ui_listen`, `max_mcp_connections`, `max_ui_connections`, `graceful_shutdown_secs`, `header_read_timeout_secs`, `max_request_body_bytes`, `refresh_margin_secs`, `upstream_oauth_ttl_secs`, `connect_timeout_secs`, `rpc_header_timeout_secs`, `rpc_json_total_timeout_secs`, `stream_idle_timeout_secs`, `downstream_sse_write_timeout_secs`, `max_concurrent_rpc`, `max_concurrent_streams` | `mcp_listen = "127.0.0.1:8080"`, `ui_listen = "127.0.0.1:8092"`, 接続上限 512 (MCP) / 64 (UI)（管理面枯渇防止のため分離）, drain 10s, ヘッダ 30s, 本文 1 MiB, 上流 OAuth 保留 600s, JSON RPC 総時間 120s（SSE 応答には非適用）, ストリームアイドル 300s, 下流 SSE 書込 30s, RPC 256 / Stream 64。`proxy_listen` は廃止 |
| `[storage]` | `dir`, `vault_key_file` | `dir` はモード `0700`、`vault_key_file` は `dir` 外部配置を必須検証 |
| `[ui]` | `public_base_url`, `title`, `operator_token_file`, `allow_unauthenticated` | `title = "mcp-gateway"`, `allow_unauthenticated = false`（通常運用では `operator_token_file` 必須）。**警告**：`allow_unauthenticated = true`（ループバック HTTP＋ループバック `ui_listen` のみ許可）は統一 `OperatorProof` のため、上流 Vault 操作に加え**下流 TV-Login 承認まで無認証化**する |
| `[mcp]` | `public_base_url`, `signing_key_file`, `previous_signing_key_file?`, `tv_login_ttl_secs`, `access_token_ttl_secs`, `refresh_token_ttl_secs`, `max_grant_lifetime_secs`, `title`, `allowed_origins` | `tv_login_ttl_secs = 300`, AT 3600s (1h), RT 2592000s (30d), 最大グラント寿命 7776000s (90d), `title = "MCP Gateway Authorization"`。`previous_signing_key_file` はローテ時の検証専用旧鍵（任意） |
| `[credentials.<id>]` | `type = "static" \| "oauth_static" \| "oauth_dcr"` および各種 OAuth/静的パラメータ | テーブル自体が任意（無認証上流は `credential` 省略可）。`OBV1` `binding_hash` 互換レイアウトを維持 |
| `[upstreams.<id>]` | `url`, `credential?`, `protocol`, `extra_headers`, `extra_header_files`, 上流個別タイムアウト（任意） | `id` は `UpstreamId`。`protocol = "auto" \| "2026-07-28" \| "2025-11-25"`（既定 `"auto"`）。認証系ヘッダは `credentials` または `extra_header_files` を使用（平文 `extra_headers` は `check --offline` で拒否） |
| `[endpoints.<name>]` | `path`, `upstreams = ["calendar", "drive"]`, `clients = ["assistant"]`, `allow_legacy_2025`, `max_subscriptions_per_caller`, `max_concurrent_subscriptions`, `max_fan_out_items`, `max_fan_out_bytes`, `client_revocation_epochs?` | `upstreams`・`clients` は非空。`allow_legacy_2025 = true`, 購読上限 4/caller・既定 16/endpoint（`Σ(上限 × 上流数) <= max_concurrent_streams` を `check --offline` で検証）、一覧ファンアウト上限 既定 `max_fan_out_items = 4096`・`max_fan_out_bytes = 8_388_608`（8 MiB） |
| `[clients.<client_id>]` | `client_secret_file`, `redirect_uris = [...]`, `revocation_epoch` | テーブルキーが OAuth `ClientId`。`client_secret_file` ≥ 32B、`redirect_uris` 非空、`revocation_epoch = 0`（エンドポイント側の `client_revocation_epochs.<client_id>` と `max` で合成） |

### 2.3 秘密ファイルのライフサイクル分離（ゲートウェイ秘密 3 本＋ローテ旧鍵）

従来の `approve_token_file` および独立 UI セッション鍵は廃止する。

| 秘密ファイル | 所有クレート | 形式・最小長 | 再起動を伴うローテーション時の影響範囲 |
|---|---|---|---|
| `storage.vault_key_file` | `token-vault` | 32B 生 / 64 hex / 43–44 b64 | `state.sealed` の AEAD 鍵（Vault 再暗号化時のみ変更） |
| `mcp.signing_key_file`（＋任意 `previous_signing_key_file`） | `gateway-auth` | ≥ 32B 乱数 | HKDF-SHA256 の IKM。旧鍵を `previous_signing_key_file` に残せば既存 AT/RT・UI セッションを無断絶移行でき、旧鍵除去＋再起動で一括失効 |
| `ui.operator_token_file` | `gateway-auth` | ≥ 32B 乱数（人間パスフレーズ不可） | オペレータ認証トークン兼 `k_ui` ソルト。交換＋再起動で既存 UI セッションのみ失効し、下流 AT/RT は維持 |
| `clients.<client_id>.client_secret_file` | `gateway-auth` | ≥ 32B 乱数 | 該当クライアントの `/token` 認証のみ更新 |

### 2.4 ホスト分離および `check --offline` 統合検証

すべての静的検証ロジックは Rust 側 `mcp-gateway check --offline` へ一本化し、Nix 側の正規表現再実装を廃止する。

- **エラー（拒否）**：
  - `credentials`/`upstreams`/`endpoints`/`clients` の全クロス参照不整合。
  - `ui.public_base_url` と `mcp.public_base_url` の正規化ホスト一致（RFC 6265 クッキー分離；ローカル開発時は `http://127.0.0.1:8092` と `http://[::1]:8080` の組合せをエラーメッセージに案内）。
  - `Σ(endpoint.max_concurrent_subscriptions × endpoint.upstreams.len()) > server.max_concurrent_streams`（上流購読プール不足）。
  - 平文 `upstreams.<id>.extra_headers` 内の構造・転送系ヘッダ（`Host`, `Forwarded`, `X-Forwarded-*`, hop-by-hop）および認証・秘密関連語彙（`key`, `token`, `secret`, `auth`, `password`, `cookie`, `credential`, `bearer`, `session`, `signature` を大文字小文字無視で含むヘッダ名）。
  - いずれかの `*_file` 秘密パスが `/nix/store/` で始まる場合、または `storage.vault_key_file` が `storage.dir` 内にある場合。
  - `ui.allow_unauthenticated = true` かつ非ループバック URL または非ループバック `ui_listen`。
- **警告（構造化診断出力）**：
  - 同一上流が複数エンドポイントへ接続されている場合（`shared_upstream`：`Compat2025` セッションは `(endpoint, upstream)` 単位・`tasks/*` は `TaskOwnershipTable` により `GrantId` 単位で分離される一方、上流クレデンシャルと上流側状態は共有される旨を警告）。
  - 単一エンドポイントが複数クライアント（`> 1`）を許可している場合（`multi_client_endpoint`：`tasks/*` は `TaskOwnershipTable` により `GrantId` 単位で分離される一方、上流クレデンシャルと当該エンドポイントの `Compat2025` セッションが複数クライアント間で共有される旨を警告）。
  - 同一 OAuth クレデンシャルが異オリジンの上流へ紐付いている場合（`cross_origin_credential`：トークン越境送出警告）。
  - 修飾後ツール名長が 64 文字を超えるリスクがある長い `UpstreamId`（`long_upstream_id`）。

## 3. 状態の所在とライフサイクル（不変設定と可変状態の分離）

v0.2 の `ArcSwap` 無停止リロードと衝突しないよう、**全 3 本柱の不変設定（`GatewayConfigSnapshot` 内の `AuthConfigSnapshot` / `VaultConfigSnapshot` / 各エンドポイント `MuxConfigSnapshot`）**と**長命可変状態（`GatewayRuntimeState` 内の `AuthRuntimeState` / `VaultRuntime` / `MuxRuntimeState`）**を型レベルで分離し、`AuthServer::from_parts`・`VaultClient::from_parts`・`McpMux::from_parts` で合成する。

| 分類 | 対象 | 保存場所 | 上限・寿命 | 再起動時 |
|---|---|---|---|---|
| 永続状態 | 上流 OAuth Vault + `admin_epoch` | `state.sealed`（ディスク・`OBV1` AEAD） | 1 ファイル（最大 16 MiB） | 維持（`session_epoch` = `admin_epoch` 維持。**注意**：古いバックアップへ `state.sealed` をロールバックすると `admin_epoch` が巻き戻り、12h TTL 内の旧ログアウト済み UI セッションが再受理され得るため、リストア時は `operator_token_file` または `signing_key_file` をローテーションするか TTL 経過を待つこと） |
| ステートレス | 下流 AT / RT（v2） | なし（HMAC トークン） | AT 1h / RT 30d / 最大グラント寿命 90d | 維持（`revocation_epoch` または鍵ローテ＋再起動で失効） |
| ステートレス | オペレータ UI セッション | なし（HMAC クッキー＋`admin_epoch`） | 12h（`SESSION_TTL_SECS`） | 維持（`POST /logout` の `admin_epoch` 増加で**即時サーバ側失効**） |
| ステートレス | TV-Login 保留フロー | なし（署名付き `flow_token`＋フロー別クッキー最大 4 個） | `tv_login_ttl_secs`（既定 300s） | 鍵変更時のみ無効化（未認証 RAM 書込ゼロ） |
| ステートレス | MCP `2026-07-28` コア | なし | — | 影響なし |
| `AuthRuntimeState`（`GatewayRuntimeState` 内） | TV-Login 承認済み表（`ApprovedTable`） | RAM（**`OperatorProof` 必須書込**） | 最大 16 件・承認時点から新規 120s TTL・ワンタイム | 消去 |
| `AuthRuntimeState`（`GatewayRuntimeState` 内） | 下流 OAuth 認可コード（`CodeTable`）＋オペレータ認証失敗スロットル（`OpAuthThrottle`） | RAM（起動時 CSPRNG 鍵ダイジェストのみ；5 失敗/60s → 30s クールダウン） | 最大 32 件・TTL 60s・ワンタイム | 消去 |
| `MuxRuntimeState` / `VaultRuntime`（`GatewayRuntimeState` 内） | `Compat2025` セッション・プローブ・`InFlightRegistry`・`TaskOwnershipTable`（最大 4,096 FIFO）・購読カウンタ（`MuxRuntimeState`）、OBV1 ロック・OAuth スロット・許可証プール（`VaultRuntime`） | RAM | エンドポイント×上流毎 1 セッション・`AutoProbe` TTL・有界多重マップ／所有権表 | 消去（次回アクセスで自動再構築；Vault 永続状態はディスクから復元） |
| `GatewayConfigSnapshot`（`AuthConfigSnapshot` / `VaultConfigSnapshot` / `MuxConfigSnapshot`） | ルーティング・ACL・署名鍵集合・上流定義・エンドポイント定義 | RAM（`Arc<GatewayConfigSnapshot>`） | v0.1 起動時不変（v0.2 `ArcSwap` 差し替え対象） | 再構築 |

## 4. MCP 集約仕様（`mcp-mux`）

### 4.1 名前空間コーデックと URI 書き換え

- `UpstreamId`：`1..=32` 文字、`[a-z0-9-]`、先頭・末尾 `[a-z0-9]`（`_`・`/`・`:`・`.` 禁止）。
- **ツール名長の予算と可観測性**：`QualifiedName` は `{u}__`（`u.len() + 2` 文字）を前置する。自動切り詰め・ハッシュ短縮は行わず、修飾後ツール名が 64 文字を超過した場合は構造化 `WARN` ログを出力する。

| コーデック | 全単射写像 | 分離根拠・注意点 | 適用対象 |
|---|---|---|---|
| `QualifiedName` | `(u, id) ↔ "{u}__{id}"` | `u` が `_` を禁止するため先頭の `"__"` で一意復元 | `tools/*`, `prompts/*`, `tasks/*`（`taskId`）, `completion(ref/prompt)`, `Mcp-Name`（`tools/call`・`prompts/get`） |
| `QualifiedUri` | `(u, uri) ↔ "x-mcpgw:{u}/{uri}"` | RFC 3986 非特殊不透明パススキーム。`mcp://` 衝突および WHATWG 権限部のホスト正規化・`..` 畳み込みを回避。`strip_prefix("x-mcpgw:") → split_once('/')` で完全全単射（接頭辞が `{}` を含まないため RFC 6570 展開と干渉しない）。**注記**：内側 URI が IPv6 リテラル（`http://[::1]/x`）を含む場合、`[` `]` がパス位置に来て厳格な RFC 3986 `format: "uri"` アサーションと干渉するため、§7(C) で明示検証する | `resources/*`, `resources/templates/list`, `subscriptions/listen`, `completion(ref/resource)`, `Mcp-Name`（`resources/read`） |

応答書き換え規則と副作用：

- **`resource_link` の一律書き換え**：公式 MCP `2026-07-28` スキーマで `ResourceLink` は「サーバが読取可能なリソース」と定義されているため、`tools/call`・`prompts/get`・`tasks/get`（`status == "completed"`）内の**すべての** `resource_link.uri`・埋め込み `resource.uri`・`contents[].uri` を `QualifiedUri::encode` で書き換える。
  - **既知の副作用**：ブラウザ遷移を意図した `https://` `resource_link` は書き換え後に UI 上で直接クリックできなくなる。また `text`・`structuredContent` 内の生 URI は書き換えないため、LLM が未修飾 URI を `resources/read` へ渡した場合は JSON-RPC **`-32602`（`Invalid params`, HTTP `400`、期待接頭辞 `x-mcpgw:<upstream>/` 欠落の診断メッセージ付き）** でフェイルクローズする。
- `ext-tasks` v2（`result.taskId`）および v1（`result.task.taskId`・`tasks[].taskId`）を `QualifiedName::encode` で書き換える。

### 4.2 HTTP ヘッダー検証と `Mcp-Param-*` 転送規則

- **重複ヘッダー拒否**：`Mcp-Method`・`Mcp-Name`・`MCP-Protocol-Version` が 2 個以上ある場合は `-32020`（`HeaderMismatch`, HTTP `400`）を返す。
- **`Mcp-Name` の正規 Base64 検証**：`=?base64?<payload>?=` は UTF-8 復号後に標準 Base64 へ再エンコードし、生ヘッダー文字列と逐語一致比較する（非正規表現は `-32020`, HTTP `400`）。
- **本文との整合検証**：`Mcp-Method`・`MCP-Protocol-Version`・`Mcp-Name` と JSON-RPC 本文の不一致は `-32020`（HTTP `400`）。上流転送時は復号後の非修飾値へ置換する。
- **`Mcp-Param-*` 検証・転送規則**：重複ヘッダ名・16 個超・値 4,096B 超・非正規 Base64 を `-32020`（HTTP `400`）で拒否する。単一上流転送（`dispatch_one`）時のみ対象 1 上流へ透過し、ファンアウト（`server/discover`, `*/list`, `subscriptions/listen`）では複数上流へブロードキャストしない。

### 4.3 `2026-07-28` 主系（ステートレス）

| 操作群 | 対象メソッド | 振る舞い・不変条件 |
|---|---|---|
| エンベロープ | 全 POST | 必須 `_meta`（`protocolVersion`, `clientCapabilities`）欠落時は HTTP `400` + `-32602`。プロトコルエラーコード `-32020` (`400`), `-32021` (`400`, `{ requiredCapabilities }`), `-32022` (`400`, `{ supported, requested }`), `-32601` (`404`), `-32602` (`400`) を送出。`2025-xx` 下流互換でも `Mcp-Method`/`Mcp-Name` 正規 Base64・本文整合を検証。`2025-xx` 上流の省略応答へ `"resultType": "complete"` を補完 |
| `server/discover` | `server/discover` | グラント／全体同時実行上限（`-32003` / `503` + `Retry-After: 1`）を強制しつつ全上流並列取得で `supportedVersions`（`allow_legacy_2025` 連動）・`capabilities`（再帰的論理和）・`instructions`・`ttlMs`（最小値）・`cacheScope`（`private` 優先）を合成 |
| 一覧ファンアウト（`fan_out`） | `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`（＋互換 `tasks/list`） | グラント／全体同時実行上限を強制し全上流へ並列取得して `nextCursor` を最大 16 ページ（循環検知付き）追従、修飾キーで決定論的ソート。共有ロックフリー残量カウンタにより結合後上限（**4,096 件または 8 MiB**）超過時は全タスクを即時中断し **JSON-RPC `-32603`（HTTP `502`）でフェイルクローズ**する。`tasks/list` は `TaskOwnershipTable` で呼出元 `GrantId` 所有分のみへフィルタし `cacheScope = "private"` に固定する。一部上流失敗または 16 ページ上限到達時は `ttlMs = 0`・`cacheScope = "private"` に加え、`_meta["x-mcpgw/failedUpstreams"]` へ失敗／未完上流 ID 一覧を付与して可観測化する（全上流失敗時はエラー応答） |
| 単一転送（`dispatch_one`） | `tools/call`, `prompts/get`, `resources/read`, `completion/complete`, `tasks/get\|update\|cancel`（＋互換 `tasks/result`） | `(u, inner)` 復号し単一上流へ転送。`tasks/get\|result\|update\|cancel` は `TaskOwnershipTable` で呼出元 `GrantId` 所有を検証（非所有は `-32602`）。応答内で生成された `taskId`（v2 `resultType == "task"` / v1 `result.task.taskId`）を `TaskOwnershipTable` へ記録する。MRTR は `Cache-Control: no-store` で透過。**SSE 応答検証・有界化・異常終了規定**：① 空 `data:` プライミングイベント（`SseEvent::is_priming()`）を統一スキップし、通知は許可リスト（`notifications/progress`, `notifications/message`）のみ透過、`method` と `id` を併せ持つサーバ発リクエストや偽の `notifications/subscriptions/acknowledged` は破棄＋ログ記録する。② SSE ループ全体を `min(grant 残寿命, max_rpc_sse_duration=3600s)`（`-32004`）および `shutdown`（`-32002`）で有界化する。③ 最終応答フレームの `id` はゲートウェイ採番値との一致を検証し下流 `req.id` へ逆写像する。④ 最終応答前の予期せぬ EOF・I/O・パース失敗・サイズ超過・タイムアウト時は、下流 `req.id` 付き JSON-RPC `error` を最終 SSE イベントとして送出してから終了する。下流切断で上流要求を即時ドロップ |
| 購読（`subscriptions/listen`） | `subscriptions/listen` | `GrantId` 毎の `max_subscriptions_per_caller`・エンドポイント毎の `max_concurrent_subscriptions`（超過時は HTTP `429`）、購読対象数上限 `max_subscription_targets`（既定 256, `-32602`）、および `taskIds` の `TaskOwnershipTable` 所有権（`-32602`＋`notifications/tasks*` 防御フィルタ）を事前検証する。初回接続／ack フェーズを `grant_deadline`＋`shutdown` で有界化し、厳密第 1 フレームとして `notifications/subscriptions/acknowledged`（`subscriptionId = req.id` と受理サブセット）を送出する。無通信 30s 毎に `: keepalive\n\n` を送出（`X-Accel-Buffering: no`, `Cache-Control: no-store`）。**耐障害・活性・寿命規定**：① **静かな購読のアイドルは異常ではない**（アイドルタイムアウトによる強制切断を行わない）。② 上流ストリームの予期せぬ切断または正常終了（`CleanComplete`）時は旧ストリームを明示 `drop` して許可証を解放してから有界指数バックオフ（連続最大 5 回・60s 安定稼働窓でのみリセット・累積上限 20 回）で再購読し、復帰時に該当上流の `list_changed` を合成送出して ack 契約を回復する。再試行上限超過または全購読上流の恒久失敗時のみ端末 JSON-RPC `error`（`-32603`）で下流を終了する。③ **下流 SSE 書込タイムアウト**（既定 30s）で無応答読取クライアントを切断し `stream_permits` を即時解放する。④ **`EndpointGrant.exp` 到達時**およびゲートウェイ正常シャットダウン時は公式 `2026-07-28` スキーマ（`SubscriptionsListenResult`）準拠の `resultType: "complete"`＋`subscriptionId` を送出して終了する |

### 4.4 `compat2025/` 隔離ドライバ

`2025-xx` 互換ロジックはすべて `crates/mcp-mux/src/compat2025/` へ閉じ込める（共通の `InFlightRegistry` は独立モジュール `src/in_flight.rs` に配置し、`mux/dispatch.rs` から `compat2025/` への逆依存を持たない）。

- **上流ドライバ**：`enum UpstreamDriver { Native2026, Compat2025, AutoProbe { ttl } }`。
- **`AutoProbe` 二段階ラッチ**：
  - 呼出元非依存の固定プローブ（`server/discover`）を上流毎シングルフライトで実行する。
  - `Compat2025` への降格ラッチ（既定 TTL 300s）は、**① `server/discover` が統一フォールバック述語（`-32601` / `-32022` / 世代非対応 `400`・`404`）に合致し、かつ ② 続く `initialize` が成功した場合のみ**確定させる。`initialize` も失敗した場合は一過性障害（デプロイ中 404・WAF 400）とみなし短い負の TTL（10s）で未確定へ戻す。`-32021`・呼出元起因 `-32602`・上流 `5xx`・`TransportError` では降格しない。
- **`Compat2025` 上流セッション・ID 分離・キャンセル多重マップ**：
  - 各エンドポイントが独自の `MuxRuntimeState` を持つため、`Compat2025` の共有 `Mcp-Session-Id` セッションは **`(endpoint, upstream)` 単位で分離**される。共有セッションの `initialize` → `notifications/initialized` は空 capability（`{}`：`elicitation`・`sampling`・`roots` 非宣言）で実行する。
  - 上流送出時の JSON-RPC `id` はプロセスグローバル単調増加 `AtomicU64` を使用し、応答受信時に `id` 一致検証のうえ下流 `req.id` へ逆写像する。
  - 進行中キャンセル表（`in_flight::InFlightRegistry`）は**有界多重マップ `(GrantId, ClientReqId) -> Vec<InFlightEntry>`** とする。ステートレス下流の複数接続が同一グラント内で同じ `id` を並行送出しても正当な要求を拒否せず、`notifications/cancelled` 受信時は同一 `GrantId` に一致する全エントリを非同期 5s タイムアウト付きで取り消して即座に `202 Accepted` を返す。
  - 上流 HTTP `404`（`Mcp-Session-Id` 失効）時のみ最大 1 回自動再 `initialize` して再送する。
- **下流 `2025-xx` ステートレスアダプタ**：
  - `allow_legacy_2025 = false` のエンドポイントでは `2025-xx` を `-32022`（HTTP `400`）で拒否する。
  - `true` の場合は `initialize`（`Mcp-Session-Id` 非発行・同時実行上限適用）・`notifications/initialized`（`202`）・`ping`（`{}`）・`GET`（`405`）を処理する。**`initialize` 応答の capability は下流 2025 アダプタが実際に提供できる機能のみへ絞り込み**（`subscribe: false`, `listChanged: false` に固定し、非実装の `logging` 等は広告から除外）、本体メソッドは `2026-07-28` コアへ委譲する。

### 4.5 拡張ポート・信頼ドメイン・`TransportError` マッピング

- **`ToolPolicy` 拡張ポート（v0.3 発展注記）**：v0.1 は `PolicyContext { grant_id }` と上流ローカルのツール定義／名前を受け取る `filter_tools` / `authorize_call`（既定 `AllowAllPolicy`）を先行配置する。v0.3 でツール単位 allowlist および SHA-256 定義ピン留めを実装する際は、エンドポイント・クライアント文脈や定義ダイジェスト検証を含む形へ `PolicyContext` / `ToolPolicy` を発展させる前提とする。
- **`tasks/*` および `Compat2025` セッションの信頼ドメイン（誠実な定義）**：
  - `Compat2025` の共有 `Mcp-Session-Id` は各エンドポイントの `MuxRuntimeState` 内に保持されるため **`(endpoint, upstream)` 単位で分離**される（同一エンドポイント内の複数クライアント間では共有）。
  - `tasks/*`（`tasks/list`・`tasks/get|result|update|cancel`・`subscriptions/listen` `taskIds`）は各エンドポイントの有界 FIFO `TaskOwnershipTable`（最大 4,096 件）により **`GrantId` 単位で分離**される（再起動や 4,096 件超過による FIFO 追い出し後の未知 `taskId` はフェイルクローズ拒否）。
  - 一方、上流クレデンシャルおよび上流サーバー側のアカウント／データ状態は `UpstreamId` 単位で共有される。複数エンドポイントへ共有された上流には `shared_upstream`、複数クライアントを許可するエンドポイントには `multi_client_endpoint` の警告を `check --offline` で出力する。厳格な上流側分離が必要な場合は別上流・別クレデンシャル定義を用いる。
- **`gateway_core::TransportError` → 下流応答マッピング表**（`token-vault`・`mcp-mux` いずれも HTTP `401` を決して送出しない）：

| `TransportError` バリアント | HTTP ステータス | 追加ヘッダー | JSON-RPC エラーコード | 備考 |
|---|---|---|---|---|
| `AuthRequired` | `503 Service Unavailable` | — | `-32001` | 上流クレデンシャル未ログイン／要再認可 |
| `Retryable { retry_after_secs }` | `503 Service Unavailable` | `Retry-After: <secs>`（既定 `1`） | `-32002` | 上流トークン更新中・バックオフ中 |
| `Overloaded` | `503 Service Unavailable` | `Retry-After: 1` | `-32003` | 上流許可証プール満杯 |
| `Timeout { kind }` | `504 Gateway Timeout` | — | `-32004` | 接続／ヘッダ／JSON 総時間／アイドル超過 |
| `Unreachable` | `502 Bad Gateway` | — | `-32603` | 上流 I/O・接続失敗・未知上流 |
| `Protocol` | `502 Bad Gateway` | — | `-32603` | 上流 `401` 再送失敗・不正リダイレクト・非準拠応答 |

## 5. 下流 OAuth 2.1 AS とオペレータ認証・TV-Login 承認（`gateway-auth`）

### 5.1 エンドポイント一覧

| リスナ | エンドポイント | 役割・検証 |
|---|---|---|
| `mcp_listen`（公開面） | `GET /.well-known/oauth-protected-resource[endpoint_path]` | RFC 9728 メタデータ（パス挿入型＋単一エンドポイント時ルートフォールバック、`offline_access` 非出力） |
| `mcp_listen`（公開面） | `GET /.well-known/oauth-authorization-server` | RFC 8414 メタデータ（`code_challenge_methods_supported: ["S256"]`, `client_secret_basic\|post`, `authorization_response_iss_parameter_supported: true`） |
| `mcp_listen`（公開面） | `GET /authorize` | `Host` 検証＋認可パラメータ検証。**サーバ RAM 書込ゼロ**で署名付き `flow_token` とフロー別クッキー（ブラウザあたり最大 4 個へ過剰分を自動プルーニング）を発行し `303 /authorize/poll?f=<urlencoded_flow_token>`（`Referrer-Policy: no-referrer`） |
| `mcp_listen`（公開面） | `GET/POST /authorize/poll` | `Host` 検証＋`flow_token`・フロー別クッキー照合。**`GET` は厳密に読取専用（`peek_flow` のみ；承認を一切消費しない）**で待機 HTML（`<meta http-equiv="refresh" content="3;url=/authorize/poll?f=...">`・50-bit 確認コード）または承認済み HTML（`POST [Complete Authorization]` / `[Cancel]`）を表示。承認消費と `AuthCode` 発行は CSRF 検証済み **`POST /authorize/poll` のみ**で実行 |
| `mcp_listen`（公開面） | `POST /token` | `Host` 検証＋クライアント認証（`client_secret_basic\|post`）。`authorization_code`（PKCE `S256`＋コード消費；`/authorize` で提示された `redirect_uri` は一致必須）および `refresh_token` |
| `mcp_listen`（公開面） | `POST <endpoint_path>` | Bearer AT v2 検証（`EndpointGrant` 発行）→ `EndpointTable::enter(&EndpointGrant)` で `(&Arc<McpMux>, &GrantId)` を取得。未認証時は `401` + `WWW-Authenticate` |
| `ui_listen`（管理面） | `GET/POST /login`, `POST /logout`, `GET /api/status` | `operator_token_file` による認証（`OperatorProof` 発行元；5 連続失敗/60s で 30s クールダウンし `429` + `Retry-After`）。`POST /logout` はデタッチ済み `tokio::spawn` で `VaultAdmin::bump_admin_epoch()`＋`AuthServer::set_admin_epoch()` を原子的に完遂し全 UI セッションを即時サーバ側失効 |
| `ui_listen`（管理面） | `GET /`, `POST /approvals`, 上流 OAuth 管理 | 全操作で `OperatorProof` 必須。POST は `Host` + `Sec-Fetch-Site: same-origin`（フォールバック `Origin`）で CSRF 防御。上流 OAuth フロー別クッキーはクレデンシャル単位 `__Host-mcpgw_oauth_flow.<cred_id>` |

### 5.2 厳格な `redirect_uri` 検証（`InboundRedirectUri`）

1. **統一 `gateway_core::parse_http_url` への委譲**：先頭 0 バイト目アンカーで大文字小文字無視の `https://` / `http://` を必須検証し（`find("://")` 禁止）、制御文字・空白・`#`・`@`・`\`・`%5c`・非正規 IPv4（`127.1`, `0177.0.0.1`）・末尾ドット `localhost.`・port 0 を事前拒否し、IPv6 ループバック（`[0:0:0:0:0:0:0:1]` 等）を `[::1]` へ正規化する。
2. **`CleanPath` 往復とクエリ検証**：**パス部の `CleanPath` 適合**（`.`・`..`・`..;`・`//`・`%2f`・不正 `%XX` 排除を `CleanPath` へ一本化）、および OAuth 予約クエリキー（`code`, `state`, `error`, `error_description`, `error_uri`, `iss`）非衝突を確認する。`http://` はループバック（`localhost`・`127.0.0.1`・`[::1]`）のみ許可する。
3. **照合規則**：
   - `https://`：登録済み `redirect_uris`（`InboundRedirectUri`）との厳密完全一致（スキーム・正規化ホスト・実効ポート・`CleanPath`・クエリ）。
   - ループバック `http://localhost` / `http://127.0.0.1` / `http://[::1]`（RFC 8252 §7.3）：スキーム・ホスト・`CleanPath`・クエリが一致し、登録値にポート指定がない場合のみ任意の非ゼロ動的ポート（`1..=65535`）を許可する。ポート指定がある場合はポートも完全一致必須。
4. `client_id` または `redirect_uri` 不正時は `AuthorizeError::Direct` を返し、リダイレクト URL を生成しない。

### 5.3 TV-Login 承認フロー（無状態保留＋管理面コード入力＋POST 限定消費）

公開面（`mcp_listen`）は**未認証で書き込めるサーバ状態を一切持たない**。保留状態は署名付き `flow_token` とフロー別クッキーに閉じ込め、承認レコード（`ApprovedTable`）は管理面で `OperatorProof` を提示したオペレータのみが書き込める。

```text
Browser (public mcp_listen)                    Operator Browser (private ui_listen)
  │                                              │
  │ 1. GET /authorize?... (RAM 書込ゼロ)          │
  │    - Host + パラメータ検証                    │
  │    - 128-bit flow_id, 256-bit flow_nonce 生成 │
  │    - flow_token = MAC(k_flow, {flow_id, cid, │
  │      ep, redirect_uri, pkce, state, exp,     │
  │      SHA256(flow_nonce)})                    │
  │    - 既存フロー別クッキーを最大 4 個上限へ掃除 │
  │    - Set-Cookie: __Host-mcpgw_flow.<flow_id> │
  │      (Max-Age = tv_login_ttl_secs + 120)     │
  │    - 303 /authorize/poll?f=<flow_token>      │
  │      (Referrer-Policy: no-referrer)          │
  │                                              │
  │ 2. GET /authorize/poll?f=<flow_token>        │ 3. 管理 UI (要 OperatorProof)
  │    (厳密に読取専用: peek_flow のみ)           │    - 待機一覧なし（クライアント由来自由文字列
  │    - flow_token + 対応クッキー定数時間照合    │      scope/state も一切非表示）
  │      (不正/未知要求では一切クッキーを削除しない)│    - オペレータが確認コード XXXXX-XXXXX を入力し
  │    - 50-bit 確認コード XXXXX-XXXXX を導出:    │      設定由来の (client_id, endpoint) を選択して
  │      HMAC(k_flow, "mcpgw/v2/user-code\0"     │      POST /approvals
  │           || flow_token || "\0" || flow_nonce)│   - ApprovedTable(RAM, ≤16, OperatorProof 必須)
  │    - 未承認: 確認コード + <meta refresh      │      へ新規 120s TTL で登録
  │      "3;url=/authorize/poll?f=..."> + Cancel │
  │    - 承認済: 非消費のまま POST               │
  │      [Complete Authorization] / [Cancel] 表示│
  │                                              │
  │ 4. POST /authorize/poll (Host + CSRF 検証必須; action=continue|cancel)
  │    - 未承認の早押し時: ?f= 付き <meta refresh> 待機画面を再描画
  │    - 承認済時: ApprovedTable の (code_digest, cid, ep) を原子的に消費
  │    - 当該 __Host-mcpgw_flow.<flow_id> のみ破棄 (Max-Age=0)
  │    - AuthCode(≤32, 60s) 発行 → 303 redirect_uri?code=&state=&iss=
```

詳細不変条件：

- **並行フロー分離と 4 個上限プルーニング（B-2・SEC-L02 解消）**：クッキー名をフロー単位 `__Host-mcpgw_flow.<flow_id>`（HTTPS 時 `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age = tv_login_ttl_secs + 120`；ループバック HTTP 開発時は `mcpgw_flow.<flow_id>; Path=/authorize`）とすることで、複数タブ・複数エンドポイント同時認可の相互上書きを防止する。さらに `GET /authorize` 発行時に既存フロー別クッキー（厳格な 32 桁小文字 hex サフィックス検証済み）が 3 個を超える場合は古い超過分へ `Max-Age=0` を送出し、ブラウザあたりの有効フロー別クッキーを最大 4 個へ上限化する。RFC 6265bis により `__Host-` は `Path=/` 必須であり、`/mcp`・`/token` はクッキーを一切読まない。
- **未検証要求でのクッキー不変**：`flow_token` 検証失敗・クッキー欠落・`nonce_hash` 不一致の要求に対しては `400`/`403` を返すのみとし、**どのクッキーも削除・変更しない**（他サイトからの遷移による進行中フロー破壊を防止）。
- **事前認証 DoS 不能（B-1 解消）**：`GET /authorize` はサーバ RAM を一切消費しない。`ApprovedTable`（RAM 最大 16 件）への書き込みは `&OperatorProof` を要求するため、未認証の第三者が枠を埋めることは構造的に不可能である（期限切れ掃除後も 16 件満杯の場合は未消費エントリを追い出さず管理 UI へ明示エラーを返す）。
- **誤承認の構造的防止（M-1 解消）**：管理 UI に待機一覧や行毎のワンクリック承認ボタンを置かず、オペレータが 50-bit Crockford Base32 確認コード（`XXXXX-XXXXX`）を入力・貼付し、かつ設定由来の `(client_id, endpoint)` を選択して送信する設計とする。クライアント由来の自由文字列（`scope`/`state`）は管理 UI へ一切表示しない。
- **期限境界・読取専用 `GET`・POST 限定消費（SEC-L03・SEC-I10 解消）**：
  - 承認レコードは登録時点から新規 120s の消費猶予 TTL を持ち、`flow_token` 期限直前の承認でも最大 `flow_token.exp + 120s` まで消費可能（クッキーの `Max-Age = tv_login_ttl_secs + 120` によりクッキー先行消滅を防止）。
  - 未承認のまま `now >= flow_token.exp` に達した有効クッキー付きポーリング（非プリフェッチ `GET` または `POST`）は、当該フローのクッキーのみ破棄し `303 RedirectLocation(redirect_uri?error=access_denied&error_description=approval_expired&state=...&iss=...)` を返す。
  - `GET /authorize/poll` は通常要求・プリフェッチを問わず**厳密に読取専用（`peek_flow` のみ）**とし、承認済みでも `ApprovedTable` を消費しない。消費と `AuthCode` 発行は `Host` + `Sec-Fetch-Site: same-origin`（フォールバック `Origin`）で保護された `POST /authorize/poll`（`[Complete Authorization]` / `[Cancel]`）でのみ行う。また待機画面および早押し `POST` 再描画の `<meta http-equiv="refresh">` には必ず明示 URL `content="3;url=/authorize/poll?f=<urlencoded_flow_token>"` を出力する。
- **RFC 9207 `iss` と管理面セッションクッキー**：すべてのリダイレクト（成功・拒否・キャンセル・期限切れ・検証後エラー）は非公開 `RedirectLocation` ビルダー経由で `iss = mcp.public_base_url` を必須付与する。管理面セッションクッキーは HTTPS 時 `__Host-mcpgw_session`（`HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=43200`）、ループバック開発 HTTP 時 `mcpgw_session` とする。

### 5.4 HKDF-SHA256 鍵導出・鍵ローテーション・Token v2

`gateway-auth` は `signing_key` を IKM として HKDF-SHA256 で **4 本**の 32B サブ鍵を導出し、すべて `Zeroizing<[u8; 32]>` に保持する（任意 `previous_signing_key_file` 指定時は検証専用の旧 4 サブ鍵も同様に導出）。RAM 専用の `CodeTable`・`ApprovedTable` ダイジェストには HKDF を使わず、起動時 32B CSPRNG 鍵（`boot_table_key`）を用いる。

| サブ鍵 | HKDF `salt` | HKDF `info` | 用途 |
|---|---|---|---|
| `k_at` | `""` | `"mcpgw/v2/access-token"` | 下流 AT（`mg_at_v2`）の HMAC-SHA256 |
| `k_rt` | `""` | `"mcpgw/v2/refresh-token"` | 下流 RT（`mg_rt_v2`）の HMAC-SHA256 |
| `k_ui` | `SHA256("mcpgw/v2/op-salt" \|\| operator_token)` | `"mcpgw/v2/ui-session"` | 管理 UI セッションクッキー MAC（`operator_token` は ≥ 32B 乱数必須） |
| `k_flow` | `""` | `"mcpgw/v2/tv-flow"` | 無状態 TV-Login `flow_token` MAC および 50-bit 確認コード導出（`"mcpgw/v2/user-code\0"` ドメイン分離） |

トークン構造・検証・失効：

- 形式：`<tag>.<b64url(json)>.<b64url(hmac_sha256)>`（`<tag>` は `mg_at_v2` または `mg_rt_v2`；タグ＋別鍵で二重分離）。
- ペイロード（`#[serde(deny_unknown_fields)]`）：`{ cid, ep, aud, gen, gid, iat, orig_iat, exp }`。
  - `gen`：発行時の `effective_epoch(cid, ep) = max(client.revocation_epoch, endpoint.client_revocation_epochs[cid])`。
  - `gid`：初回 `authorization_code` 交換時に採番した `GrantId`（リフレッシュ時に継承）。
  - `orig_iat`：初回グラント発行時刻（リフレッシュ時に不変）。
- 検証順序（フェイルクローズ）：
  1. タグ完全一致および定数時間 HMAC 検証（主鍵→任意旧鍵の順；JSON パース前に実行）。
  2. `deny_unknown_fields` 付き JSON デシリアライズ。
  3. 時刻検証：`orig_iat <= iat <= exp`、`now < exp`、`exp <= orig_iat + max_grant_lifetime_secs`。
  4. 対象整合：`ep` がアクセス先エンドポイント名と一致、`aud` が正規化リソース URI と完全一致。
  5. 認可検証：`cid` が当該 `ep` で許可済み、かつ `gen >= effective_epoch(cid, ep)`。
- 検証成功時、`verify_bearer` は非公開コンストラクタの `EndpointGrant` を発行する。
- **RT の誠実なモデルとリフレッシュ規則**：
  - `grant_type=refresh_token` 時は旧 RT の `gen >= effective_epoch(cid, ep)` および `now < orig_iat + max_grant_lifetime_secs` を検証し、`gid` と `orig_iat` を継承した新 AT/RT を主鍵で発行する（`exp = min(now + ttl, orig_iat + max_grant_lifetime_secs)`）。上限到達時は `invalid_grant` で拒否し再認可を要求する。
  - v0.1 の下流 RT は `orig_iat + max_grant_lifetime_secs`（既定 90 日）上限付きの**ステートレス・スライディングウィンドウ RT** であり、ワンタイム RT ローテーションおよび再利用検知を持たない。`refresh_token_ttl_secs` の短縮は新規発行トークンのみに適用される。またステートレス設計上、設定ロールバックにより `revocation_epoch` を下げると期限内の旧トークンが再受理され得るため、`revocation_epoch` は単調増加運用を前提とする。
- **UI セッションのサーバ側即時失効（M-3・MAJ-04 解消）**：UI セッションクッキーは `admin_epoch: u64` を含み、`gateway-auth` は `cookie.admin_epoch >= current_admin_epoch` を検証する。`POST /logout` はデタッチ済み `tokio::spawn` 内で `VaultAdmin::bump_admin_epoch()`（`OBV1` `state.sealed` 永続化）と `AuthServer::set_admin_epoch()`（単調増加 `AtomicU64`）を連続実行して `JoinHandle` を待機するため、クライアントが `fsync` 途中で切断しても両者が完遂され、窃取された既存 UI セッションクッキーを即座かつ再起動跨ぎで失効させる（なお古いバックアップへ `state.sealed` をロールバックすると `admin_epoch` も巻き戻る点に留意する）。

## 6. 上流トークン保管庫・資源制御・運用境界（`token-vault` / `mcp-gateway` / `nix/module.nix`）

### 6.1 `token-vault`（純粋上流 TCB）

- **`OBV1` AEAD Vault 互換と `admin_epoch`**：バイナリ形式 `OBV1 || nonce24 || XChaCha20-Poly1305(json, AAD="oauth-broker/vault/v2")`、`VAULT_VERSION = 2`、`binding_hash` ドメイン `b"oauth-broker/binding/v2"`、`0700` ディレクトリ、`O_NOFOLLOW` + `fstat` `0600` 通常ファイル検証、排他 `flock`（`vault.lock`）、事前確保 `Zeroizing<Vec<u8>>` への直接 JSON シリアライズ、原子的 `tmp → fsync → rename → dir fsync`、未知レコード保持を継承する。
  - 既存 OBV1 の `session_epoch` は中立な **`admin_epoch: u64`** として `VaultAdmin::admin_epoch()` / `VaultAdmin::bump_admin_epoch()` で公開し、`session_key` は読み書き時に無改変保持する（旧バイナリとの双方向互換）。
  - **バックアップ／ロールバック上の注意（MIN-12）**：`state.sealed` を古いバックアップから復元すると `admin_epoch` も当時の値へ巻き戻るため、その時刻以降にログアウトされた UI セッションクッキーが 12h TTL 内であれば再受理され得る。バックアップからのリストア時は `operator_token_file` または `signing_key_file` をローテーション（または 12h 待機）する運用を前提とする。
  - UI 設定型は完全排除し、既定コールバック URI（`UpstreamCallbackUrl`）と `binding_hash` 互換に必要な `callback_base_url: PublicBaseUrl` のみを受け取る。OBV1 旧レイアウト互換（`session_key` 保持および `oauth-broker` ドメイン）は v0.x の移行ウィンドウ限定とし、v1.0 で新フォーマットへ移行・廃止予定とする。
- **役割分離・Snapshot/Runtime 分離・クレデンシャル別上流 OAuth クッキー**：
  - **`VaultConfigSnapshot` と `VaultRuntime` の分離（MAJ-07）**：不変設定（`RuntimeSpec`・`callback_base_url`・静的資格情報・上流テーブル・OAuth `binding_hash`）を `VaultConfigSnapshot` に、長命状態（`state.sealed` + `vault.lock`・OAuth スロット・`rpc_permits`/`stream_permits`・外向き `hyper` クライアント・`admin_epoch`）を `VaultRuntime` に分離し、`VaultClient` は `Arc<VaultConfigSnapshot>` + `Arc<VaultRuntime>` の軽量合成ビュー（`from_parts` / `with_config`）として `UpstreamId` 宛ての認証あり・無認証（`credential = None`）転送を行う（`hyper-util`+`hyper-rustls`、`ring` + `webpki-roots`・リダイレクト禁止・プロキシ無効）。
  - `VaultAdmin`（`!Clone`）：`token_vault::open::<P>()` が最初から `Guarded<VaultAdmin, P>` として返却する。上流 OAuth 対話開始（`begin_connect`）では不透明な CSPRNG **`FlowNonce`** を返し、完了（`finish_connect` / `finish_connect_from_url`）で `&FlowNonce` の一致を検証する。対応するブラウザクッキーは**クレデンシャル単位 `__Host-mcpgw_oauth_flow.<cred_id>`**（開発 HTTP 時は `mcpgw_oauth_flow.<cred_id>`；`SEC-I03`）として Layer 2（`mcp-gateway`）が設定・読取・完了時破棄し、複数クレデンシャルの並行接続で相互上書きしない。`token-vault` 自体は完全にクッキー非依存である。
- **二重許可証プールと SSE タイムアウト切替（M-5 解消）**：
  - `rpc_permits`（既定 256）：通常 JSON-RPC 要求用。接続（10s）・ヘッダ（30s）を強制し、応答が `application/json` の場合は総時間上限 `rpc_json_total_timeout_secs`（既定 120s）を適用する。**応答ヘッダが `text/event-stream` と判明した時点で 120s 総時間上限を解除し `stream_idle_timeout_secs`（既定 300s）へ切り替える**ことで、長時間 SSE 進捗を返す `tools/call` を正常継続させる。
  - `stream_permits`（既定 64）：`subscriptions/listen` 専用。接続（10s）・ヘッダ（30s）を強制し、静かな購読に対するアイドル切断は行わない。`PermitBody` は EOF・タイムアウト・エラー・Drop まで `OwnedSemaphorePermit` を保持する。
- **型状態パイプラインと `arm()` 事後条件**：`Req<Raw> → sanitize() → Req<Sanitized> → route(UpstreamId) → Req<Routed> → arm() → Armed` を強制し、入力側 `Authorization`/`Host`/hop-by-hop/注入対象ヘッダおよび応答側 `WWW-Authenticate`/`Set-Cookie`/hop-by-hop を無条件剥離する。`arm()` は最終構築した `http::Uri` を WHATWG `url::Url` として再検査し、構成済み `OutboundUrl` との完全一致を確認する。
- **鍵ゼロ化と上流更新ライフサイクル**：全鍵マテリアルを `Zeroizing` + `!Clone` + `Debug` 秘匿 + `ExposeWitness` で管理する。シングルフライト更新（`|active_flights| + |pending_commits| <= 1`）、永続化先行、トークン保存則、エポック単調ディスク、RFC 7009 同一グラントフィルタ、45s ウォッチドッグ＆遅延回復、最大 64 KiB の 1 回限定リアクティブ `401` リプレイ、および中立 `TransportError` 返却（HTTP `401` 非送出）を維持する。

### 6.2 `mcp-gateway` ランタイム境界

- **`GatewayConfigSnapshot` と `GatewayRuntimeState` の分離（M-4・MAJ-07 解消）**：全 3 本柱の不変設定（`AuthConfigSnapshot`・`VaultConfigSnapshot`・各エンドポイントの `MuxConfigSnapshot`）は `Arc<GatewayConfigSnapshot>` にまとめ（v0.2 の `ArcSwap` 差し替え単位）、長命な可変状態（`AuthRuntimeState` の `CodeTable`・`ApprovedTable`・`OpAuthThrottle`、`VaultRuntime` の OBV1 ロック・OAuth スロット・許可証プール、`Guarded<VaultAdmin, OperatorProof>`、および各エンドポイントの `MuxRuntimeState`）は独立した `GatewayRuntimeState` に保持し、`auth_server()`・`vault_client()`・`McpMux::from_parts()` で合成する。
- **accept ループ接続上限・本文エラー分類・10s drain**：`serve.rs` は `mcp_listen`（既定 512）と `ui_listen`（既定 64）の独立接続セマフォを `accept` 直後に取得してタスクを spawn する。ヘッダ 30s・本文 1 MiB 上限を強制し（`read_bounded_body` はサイズ超過を `413`、タイムアウトを `408`、クライアント I/O エラーを `400` へ厳密分類）、終了シグナル時は最大 10s で進行中接続とバックグラウンド更新を drain する。
- **配線ケイパビリティ**：管理 UI は `Guarded<VaultAdmin, OperatorProof>` 経由でのみ `VaultAdmin` にアクセスし（`state.rs` が `token_vault::open::<OperatorProof>` を呼ぶことを `arch_constraints.rs` で自動検証）、MCP ハンドラは `gateway_auth::EndpointTable<Arc<McpMux>>::enter(&EndpointGrant)` 経由でのみ `(&Arc<McpMux>, &GrantId)` を取得する。

### 6.3 `nix/module.nix` 運用強化と `flake.nix` 自動検査

- **`openFirewall` 廃止**：TLS 終端・WAF・公開露出は前段リバースプロキシの責務とする。
- **中核ハードニングの非 `mkDefault` 化と停止猶予**：`TimeoutStopSec = 30`（`2 × 10s` グレースフル drain に対して十分な余裕）、`MemorySwapMax = 0`, `LimitCORE = 0`, `NoNewPrivileges = true`, `CapabilityBoundingSet = ""`, `AmbientCapabilities = ""`, `SystemCallArchitectures = "native"`, `ProtectSystem = "strict"`, `ProtectHome = true`, `PrivateTmp = true`, `PrivateDevices = true`, `PrivateUsers = true`, `RemoveIPC = true`, `RestrictSUIDSGID = true`, `LockPersonality = true`, `MemoryDenyWriteExecute = true` を非 `mkDefault` 固定とし、`LimitNOFILE = 65536` を設定する。
- **検証の一本化とモジュール境界アサーション**：ホスト分離・認証系 `extra_headers` 拒否・`/nix/store/` パス拒否・購読プール容量検証はすべてビルド時の `mcp-gateway check --offline` へ委譲し、Nix 側の重複正規表現を廃止する。Nix モジュール固有アサーションは `stateDir` / `storage.dir` の絶対パス・非 `/nix/store/`・`..` セグメント拒否、`LoadCredential` / `LoadCredentialEncrypted` 識別子の `:`・`/`・`..`・空白拒否、`uid`/`gid` 所有条件、`LoadCredential` 解決後の `vault_key_file` 配置検証に絞る。
- **`flake.nix` 自動チェック（MAJ-06）**：`nix flake check` は `checks.package`・`checks.nixos-module`（`TimeoutStopSec` および異常系アサーション評価含む）に加え、`checks.fmt`（`cargo fmt --all -- --check` + `nixfmt --check flake.nix nix/module.nix`）および `checks.lint`（`cargo clippy --workspace --all-targets -- -D warnings`［`crates/gateway-core/clippy.toml` を自動強制］+ `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`）をオフライン実行する。

## 7. 3 層検証アーキテクチャ

同語反復的な `const _` アサーション、手書き配列列挙、および証人のない「定理」主張を廃止し、全検証を以下 3 カテゴリへ厳密分離する。

### (A) 定理群（機械的証人および信頼仮定を伴う不変条件）

| 手法 | 対象・検証内容 | 機械的証人 |
|---|---|---|
| 型証明 | `#![forbid(unsafe_code)]`、TCB 秘密型と `Loaded` の外部不可視性、`OperatorProof`・`EndpointGrant`・`RedirectLocation` の偽造不能性、`token_vault::open::<P>()` による `Guarded<VaultAdmin, P>` 直接返却と `VaultAdmin: !Clone`、`gateway_auth::EndpointTable<T>::enter(&EndpointGrant)`、名目識別子型の非互換性 | `rustc` 型／可視性検査 + `compile_fail` doctest |
| 網羅的 `match` 証明 | `token-vault` の `Lease`（16 セル）・`Replay401`（32 セル）・`ViewLease`（16 セル）・エラー非 401 性。手書き配列を廃し、`match` 網羅性検査でバリアント追加漏れをコンパイルエラー化 | `const fn` 網羅 `match` 証明 |
| 代数的法則 | `CleanPath`（厳格 `%XX` 大文字統一・全 128 ASCII バイト網羅テスト［`^` 含む］・冪等性 `parse(p.as_str()) == Ok(p)`・`http`/`https` 基底 `Url::set_path` 等価性）、`QualifiedName` 全単射、`QualifiedUri` 全単射、`CacheHint::merge` 有界交半束、`merge_capabilities` 論理和モノイド | 境界全網羅テスト + プロパティテスト |
| 本番駆動 BFS モデル検査 | ① `token-vault`：本番 `Slot::step` を直接駆動し、シングルフライト・永続化先行・トークン保存則・エポック単調ディスク・RFC 7009 同一グラントフィルタ・ウォッチドッグ＆遅延回復を検証。② `gateway-auth` TV-Login：本番遷移関数を直接駆動し、**未認証呼出でサーバ状態が増えないこと・ノンス不一致でコードが出ないこと・期限切れ／未承認／キャンセルでコードが出ないこと・ワンタイム消費・上限超過なし・並行フロー別クッキー非干渉**を検証。状態数・遷移数の `assert_eq!` は回帰検知ピンとして併用 | 本番遷移関数を直接駆動する決定論的 BFS テスト |

#### クレート横断合成不変条件（4 本・証人と信頼仮定を明示）

旧 C4（許可証解放・RPC 非枯渇）は型で証明できない活性・振る舞いの性質であるため、誠実に **(C) E2E 検証** へ移設する。

| ID | 主張 | 機械的証人 | 明示的信頼仮定 |
|---|---|---|---|
| **C1** (`EndToEndMcpAuthorization`) | `/mcp` からの全 MCP 実行は `EndpointGrant` 経由の `EndpointTable::enter(&EndpointGrant)` を通過し、対象エンドポイントと `GrantId` が一致する | `gateway_auth::EndpointTable<T>` 非公開マップ + `EndpointGrant` 非公開コンストラクタ + `compile_fail` doctest | Layer 2（`mcp-gateway`）が `Arc<McpMux>` を `EndpointTable` 外へ別保持・キャッシュしないこと |
| **C2** (`SingleOperatorAdminBoundary`) | 全 `VaultAdmin` 操作および TV-Login `approve_code` は `&OperatorProof` を必須とし、裸の `VaultAdmin` は外部に存在しない | `token_vault::open::<P>()` → `Guarded<VaultAdmin, P>` + `VaultAdmin: !Clone` + `AuthServer::approve_code(&OperatorProof, ...)` + `compile_fail` doctest + `arch_constraints.rs` による `state.rs` の `token_vault::open::<OperatorProof>` 配線検証（`open::<()>` 禁止） | Layer 2 が認証済みリクエストスコープ外へ `OperatorProof` を保持せず、かつ `allow_unauthenticated = false` であること |
| **C3** (`SecretNonLeakageAcrossLayers`) | `token-vault` と `gateway-auth` は相互非依存であり、`mcp-mux`・`mcp-gateway` へ秘密型・鍵マテリアル・上流 `WWW-Authenticate`/`Set-Cookie` が流出しない | `pub(crate)` 秘密可視性 + (B) の DAG 制約テスト + `gateway_core::TransportError` 型化 + 応答ヘッダ剥離テスト | 各 TCB 内部の `ExposeWitness` 呼出箇所が平文をログ出力しないこと（コードレビュー対象） |
| **C4** (`OfflineConfigSoundness`) | `mcp-gateway check --offline` 通過済みの設定は、全参照整合性・ホスト分離・購読許可証容量・平文認証ヘッダ排除・`/nix/store/` 秘密パス排除を同時に満たす | 単一実装の `check --offline` バリデータ + 異常系ユニットテスト + `nix/module.nix` ビルド時強制実行 | 実行時ファイル内容・パーミッション検証は起動時 `check` / `open` が担うこと |

### (B) アーキテクチャ制約（自動 Cargo メタデータ + `clippy.toml` 検証）

ワークスペース統合テストと Clippy ゲートで以下を自動強制する。

- **`cargo metadata --format-version 1`・ソース制約・URL 差分検証（`arch_constraints.rs`）**：
  - 5 クレートの厳格 DAG（`gateway-core` のワークスペース依存ゼロ、Layer 1 横依存ゼロ）。
  - **厳格な依存 allowlist（`MIN-10`）**：`gateway-core`（直接通常依存）・`mcp-mux`（直接通常依存）・`mcp-gateway`（直接通常＋dev/build 依存）を明示 allowlist で固定し、加えて推移的禁止リストで `gateway-auth`（HTTP/TLS/HTML ゼロ）・`token-vault`（HTTP サーバ／HTML／`reqwest` ゼロ）・`mcp-mux`（鍵付き暗号・TLS・HTTP サーバ／クライアントゼロ）を二重強制する。
  - **偽造テスト用 Cargo feature（`test-utils` 等）の不在検証**（全クレートの `Cargo.toml` に証明偽造用 feature を置かない）。
  - 全 5 クレートルートの `#![forbid(unsafe_code)]` 宣言確認。
  - **`open::<OperatorProof>` 配線検査（`MIN-08`）＋`find("://")` 禁止検査**：`crates/mcp-gateway/src/state.rs` が `token_vault::open::<OperatorProof>` を呼び出し `open::<()>` が一切存在しないこと、および `crates/{gateway-core,gateway-auth,token-vault}/src/` に `find("://")` 呼び出しがゼロであることを検証する。
  - **クレート横断 URL 差分コーパス検査**：敵対的 URL コーパスを `PublicBaseUrl`・`InboundRedirectUri`・`OutboundUrl`・`UpstreamCallbackUrl` の 4 型へ同一投入し、統一 `gateway_core::parse_http_url` による一貫した拒否・正規化・ポリシー境界を検証する。
- **`crates/gateway-core/clippy.toml` と `flake.nix` 自動ゲート（`MAJ-06`）**：`disallowed-methods` / `disallowed-types` により `std::fs`・`std::path::Path` の FS 参照メソッド・`std::env`・`std::net`・`std::thread`・`std::process`・`std::io`・`std::time::{SystemTime, Instant}` を禁止し、`crates/gateway-core/src/lib.rs` の `#![deny(clippy::disallowed_methods, clippy::disallowed_types)]` および `flake.nix` の `checks.fmt` / `checks.lint` で機械強制する。

### (C) プロトコル適合性・互換・資源活性 E2E 検証

- **公式 MCP `2026-07-28` JSON Schema 検証**：公式リポジトリ `https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/main/schema/2026-07-28/schema.json`（HTTP `200` 実在・155 `$defs`・`SubscriptionsListenResult` の `resultType: "complete"` 必須要件を確認済み）をリポジトリへベンダー配置し、`mcp-mux` の全コア出力・通知・エラーを機械検証する（`ext-tasks` はコア外拡張として別途検証；`x-mcpgw:{u}/http://[::1]/x` の IPv6 ブラケットと `format: "uri"` の干渉境界も明示テスト）。
- **URL パーサ往復テスト行列**：`crates/mcp-mux/tests/url_matrix.rs` で `x-mcpgw:{u}/{uri}`（通常 URI・非 ASCII・ドットセグメント・多段接続・IPv6）について、`QualifiedUri` 全単射・WHATWG `url::Url::parse`（非特殊 opaque-path としての無正規化往復）・`http::Uri`（RFC 9110 リクエストターゲットとしての不透明パス拒否境界）を `cargo test` 内で自動検証する。外部ランタイムパーサ（Go `net/url`・Python `urllib`・`vscode.Uri` 等）および実 MCP クライアントでの互換確認はリポジトリ外の手動／実機検証事項とする。
- **OAuth 2.1 / RFC 適合テスト**：RFC 7636（PKCE `S256` Appendix B ベクタ）、RFC 8252（`localhost` / `127.0.0.1` / `[::1]` 動的ポート）、RFC 8414、RFC 8707（`resource`/`aud` 横移動拒否）、RFC 9207（全リダイレクト応答の `iss`）、RFC 9728（パス挿入型＋ルートフォールバック・`offline_access` 非出力）、RFC 6265bis（フロー別 `__Host-mcpgw_flow.<flow_id>` 属性）。
- **OBV1 ゴールデン互換テスト**：既存 `OBV1` `state.sealed`（`VAULT_VERSION = 2`）の復号・`binding_hash` バイト一致・`session_key` / `session_epoch`（`admin_epoch`）双方向保持・未知レコード保持。
- **資源活性・混在・運用 E2E テスト**：`rpc_permits` / `stream_permits` 独立性、SSE 応答 `tools/call` の 120s 超過継続、`dispatch_one` SSE 異常終了・通知許可リスト・フレーム検証、`subscriptions/listen` の静穏時非切断・部分再接続＋`list_changed` 合成・下流書込 30s タイムアウト・AT 期限終了・即時許可証解放、`2026-07-28` + `2025-11-25` 混在、`AutoProbe` 二段階ラッチ、`Compat2025` キャンセル多重マップ、TV-Login 並行フロー＆プリフェッチ耐性＆`POST /logout` 即時失効、slowloris・独立接続上限・10s drain。

### 7.1 外部前提と v0.1 の意図的境界

- TLS 終端・WAF・IP 単位レート制限は前段リバースプロキシへ委譲する。
- v0.1 は単一プロセス構成であり、公開面と TCB の分離はクレート／型レベルの論理境界である。
- **下流 OAuth 2.1 の v0.1 非目標**：private-use カスタム URI スキーム、パブリッククライアント、下流 DCR、CIMD、およびヘッドレス向け `client_credentials` グラント（機密クライアント既存の構成に対する opt-in 拡張として v0.x 候補）。
- **TV-Login のセキュリティモデル**：機密クライアントの `client_secret` と、オペレータが正しい確認コード（`XXXXX-XXXXX`）を転記し対象 `(client_id, endpoint)` を選択する注意力に依存する。
- **下流 RT および `state.sealed` バックアップ復元の割り切り**：下流 RT はステートレス（ワンタイム RT ローテーション／再利用検知なし；個別失効は `revocation_epoch` 増加＋再起動で対応；設定ロールバックで `revocation_epoch` を下げると期限内旧トークンが復活し得る）。また `state.sealed` を過去バックアップから復元すると `admin_epoch` も巻き戻るため、12h TTL 内のログアウト済み UI セッション再受理を防ぐには `operator_token_file` または `signing_key_file` のローテーション（または 12h 待機）を併用する（`MIN-12`）。
- **`tasks/*`・`Compat2025` の信頼ドメイン**：`Compat2025` セッションは `(endpoint, upstream)` 単位、`tasks/*` は `TaskOwnershipTable`（最大 4,096 FIFO）により `GrantId` 単位で分離される一方、上流クレデンシャルおよび上流側状態は同一上流を共有するエンドポイント／クライアント間で共有される（厳格な上流側分離は別上流・別クレデンシャル定義で対応）。
- **ロードマップ境界**：`GatewayConfigSnapshot`（全 3 本柱）の `ArcSwap` 無停止ホットリロードは v0.2、ツール単位 allowlist・SHA-256 定義ピン留め（`PolicyContext` / `ToolPolicy` をクライアント／エンドポイント／定義ダイジェスト検証へ拡張した本実装、`MIN-07`）は v0.3、`OBV1` 旧互換フィールド（`session_key` / `oauth-broker` `binding_hash`）は移行完了後の v1.0 で廃止予定とする。
