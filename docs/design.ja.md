# mcp-gateway v0.1 設計仕様

[README に戻る](../README.ja.md)

## 1. クレート構成

全クレートで `#![forbid(unsafe_code)]` を強制する。3 つのライブラリクレート間に横の依存を持たない。

| クレート | 責務 | 境界・制約 |
|---|---|---|
| [`crates/token-vault`](../crates/token-vault/README.md) | 上流 OAuth 2.1・静的鍵・`VaultClient`・`Operator`・AEAD Vault（`OBV1` `state.sealed`、`VAULT_VERSION = 2`） | 全内部モジュールは `pub(crate)`、下流認証・MCP 非依存、`oauth-broker` の Vault と互換 |
| [`crates/oauth-server`](../crates/oauth-server/README.md) | OAuth 2.1 AS（`AuthServer`）・Bearer 検証・静的 Bearer ゲート（`StaticBearerGate`） | 秘密型はすべて `pub(crate)`、ディスク永続化なし、MCP・上流通信非依存 |
| [`crates/mcp-mux`](../crates/mcp-mux/README.md) | MCP `2026-07-28` 1:N 多重化・`2025-xx` 互換（`McpMux`・`UpstreamTransport`・`codec`） | 秘密ゼロ・暗号クレート非依存・TLS/HTTP クライアント非依存（`hyper-rustls` / `rustls` 非依存） |
| [`crates/mcp-gateway`](../crates/mcp-gateway/README.md) | CLI（`check --offline` / `check` / `serve`）・hyper HTTP/1.1・Axum・Maud ゼロ JS UI・配線 | 暗号クレートおよび TLS/HTTP クライアント（`hyper-rustls` / `rustls`）への直接依存なし、ヘッダ受信 30 秒・本文 1 MiB 上限 |

## 2. 状態の所在

| 対象 | 保存場所 | 上限・寿命 | 再起動時 |
|---|---|---|---|
| 上流 OAuth Vault | `state.sealed`（ディスク） | 1 ファイル | 維持 |
| 下流 AT / RT | なし（HMAC 署名トークン） | AT 1h / RT 30d（設定可） | 維持（`signing_key` ローテで一括失効） |
| MCP `2026-07-28` コア | なし | — | 影響なし |
| 下流 OAuth 認可コード | RAM | 最大 32 件・TTL 60 秒・ワンタイム | 消去 |
| 進行中リクエスト表 | RAM | 処理中のみ（完了時即削除） | 消去 |
| 旧 `2025-xx` 上流 `Mcp-Session-Id` | RAM | 上流ごと 1 文字列 | 次回アクセスで自動再 `initialize` |

## 3. MCP 集約（`mcp-mux`）

### 3.1 名前空間コーデック

- `UpstreamId`：`[a-z0-9-]+`（先頭・末尾は `[a-z0-9]`、1..=32 文字、`_` 禁止）

| コーデック | 変換 | 適用対象 |
|---|---|---|
| `QualifiedName` | `(u, id) ↔ "{u}__{id}"` | `tools/*`, `prompts/*`, `tasks/*`（`taskId`）, `completion(ref/prompt)`, `Mcp-Name` ヘッダー（`tools/call`・`prompts/get`） |
| `QualifiedUri` | `(u, uri) ↔ "mcp://{u}/{uri}"` | `resources/*`, `resources/templates/list`, `subscriptions/listen`, `completion(ref/resource)`, `Mcp-Name` ヘッダー（`resources/read`） |

応答内の書き換え規則：

- `tools/call`・`prompts/get` 応答および `tasks/get`（`status == "completed"` の `result`）内の埋め込み resource / `resource_link` URI → `QualifiedUri::encode`
- `ext-tasks` v2（`2026-07-28`）のフラットな `result.taskId`（`resultType: "task"`）および v1（`2025-11-25` 互換）のネストされた `result.task.taskId` → `QualifiedName::encode`

### 3.2 `2026-07-28`（主系・ステートレス）

#### エンベロープ

- HTTP ヘッダー：`MCP-Protocol-Version`・`Mcp-Method`・`Mcp-Name`（`tools/call`・`prompts/get` は `QualifiedName`、`resources/read` は `QualifiedUri` でデコード値へ置換；非 ASCII 等は `=?base64?...?=` センチネル符号化に対応；未認識の `Mcp-Param-*` は無改変透過）を受理・検証・付与
- `params._meta`：`io.modelcontextprotocol/protocolVersion`（必須）・`io.modelcontextprotocol/clientCapabilities`（必須）・`io.modelcontextprotocol/clientInfo`・`io.modelcontextprotocol/logLevel`・`progressToken`・OTel コンテキストを受理・透過（必須 `_meta` 欠落時は HTTP `400` + `-32602`）
- `result`：`resultType`（`"complete" | "input_required" | "task"`）を必須とし、`2025-xx` 上流の省略応答には `"resultType": "complete"` を補完
- プロトコルエラーコード：`-32020`（`HeaderMismatch`, HTTP `400`）、`-32021`（`MissingRequiredClientCapability`, HTTP `400`）、`-32022`（`UnsupportedProtocolVersion`, HTTP `400`）、`-32601`（HTTP `404`）、`-32602`（HTTP `400`）

#### `server/discover`

全上流へ並列取得し、各フィールドを合成する。

| フィールド | 合成則 |
|---|---|
| `supportedVersions` | `["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"]` |
| `capabilities` | 全上流の論理和 |
| `instructions` | 応答した上流のテキストを結合 |
| `ttlMs` | 全上流の最小値 |
| `cacheScope` | `private` が 1 つでもあれば `private`、それ以外は `public` |

#### 一覧系（`fan_out`）

- 対象：`tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`（および `2025-11-25` 互換の `tasks/list`）
- 並列取得し、`nextCursor` を最大 16 ページまで追従
- 一部上流が失敗しても正常上流の結果を返す（失敗はログ記録）
- `ttlMs`（最小値）と `cacheScope`（`private` 優先）を合成

#### 単一転送（`dispatch_one`）

- 対象：`tools/call`, `prompts/get`, `resources/read`, `completion/complete`, `tasks/get|update|cancel`（`ext-tasks` v2；および `2025-11-25` v1 互換の `tasks/result`）
- コーデックで `(u, inner)` をデコードして単一上流へ転送
- MRTR：`resultType: "input_required"`（`inputRequests` + `requestState`）はそのまま返却しキャッシュ禁止（再送の `inputResponses` + `requestState` も通常転送・非キャッシュ）
- SSE 透過：上流 SSE の `notifications/progress`・`notifications/message` を `X-Accel-Buffering: no` 付きでそのままストリーミング転送
- キャンセル（接続切断）：下流 HTTP 切断時に上流リクエストを即時ドロップ
- キャンセル（通知・`2025-xx` 互換）：別 POST の `notifications/cancelled` を進行中 `(CallerId, request_id)` 表から上流へ転送

#### 購読（`subscriptions/listen`）

- 要求：`params.notifications`（`toolsListChanged`・`promptsListChanged`・`resourcesListChanged`・`resourceSubscriptions`・`taskIds`）を受理
- 開始時に `notifications/subscriptions/acknowledged`（`params._meta["io.modelcontextprotocol/subscriptionId"] = req.id` および受理した `params.notifications`）を返却
- フィルタ対象の該当上流へ並列購読し、1 本の POST SSE（`X-Accel-Buffering: no`）へ多重化（URI / `taskId` リライト・`subscriptionId` 付与）
- 無通信時は 30 秒間隔で `: keepalive\n\n` を送出
- 正常終了時は `{ jsonrpc: "2.0", id: req.id, result: { resultType: "complete", _meta: { "io.modelcontextprotocol/subscriptionId": req.id } } }` を送出してクローズ
- 下流ストリーム切断時に全上流購読タスクを即時破棄

### 3.3 `2025-xx` 互換

#### 上流アダプタ

- 初回 `server/discover` が非対応（`-32601` 等）なら自動で `2025-xx` モードへ切替
- `initialize` → `notifications/initialized` で取得した `Mcp-Session-Id` を保持
- 上流 `404`（セッション失効）時のみ 1 回自動再 `initialize` して再送
- `application/json` と `text/event-stream` の両応答を受理

#### 下流アダプタ（ステートレス）

- `initialize`：`Mcp-Session-Id` 非発行、`subscribe: false`・`listChanged: false` を返却
- `notifications/initialized`：`202 Accepted`
- `ping`：`{}`
- `tools/*`, `resources/*`, `prompts/*`, `completion/complete`, `tasks/*`：`2026-07-28` コアへ委譲
- `GET /mcp`：`405 Method Not Allowed`

## 4. 下流 OAuth 2.1 AS（`oauth-server`）

### 4.1 エンドポイント

| エンドポイント | 役割 |
|---|---|
| `GET /.well-known/oauth-protected-resource[endpoint_path]` | RFC 9728 メタデータ（パス挿入型＋ルートフォールバック、`offline_access` 非出力） |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 メタデータ（`code_challenge_methods_supported: ["S256"]` 必須、`client_secret_basic|post`、`authorization_response_iss_parameter_supported: true`） |
| `GET/POST /authorize` | 認可リクエスト検証・ゼロ JS 承認画面・コード発行 |
| `POST /token` | トークン発行・リフレッシュ |
| 未認証の `/mcp` | `401` + `WWW-Authenticate: Bearer resource_metadata="..."` |

### 4.2 `/authorize`

- 入力検証
  - `client_id`：登録済みクライアント
  - `response_type`：`code` のみ
  - `redirect_uri`：許可プレフィックス一致（パストラバーサル・フラグメント・別オリジン拒否）
  - PKCE：`code_challenge` と `code_challenge_method=S256` 必須
  - `resource`（RFC 8707）：指定時は許可済みエンドポイント URL 一致、省略時は許可エンドポイントが 1 本のみなら既定採用・複数なら `error=invalid_target`（RFC 9207 `iss` 付き）で `303` リダイレクト
- 承認 UI
  - `approve_token_file`（32B 以上）の定数時間照合（`&ApproveProof` 発行）
  - `Host`・`Sec-Fetch-Site`（フォールバック `Origin`）による CSRF 検証
  - ゼロ JS HTML・厳格 CSP
- 応答
  - 成功時（`code`）およびエラー時（`error`）の**双方**で、`redirect_uri` へ `iss`（RFC 9207、`public_base_url` 完全一致）および `state` を付与して `303` リダイレクト

### 4.3 `/token`

- クライアント認証：`client_secret_basic` / `client_secret_post` の定数時間照合
- `grant_type=authorization_code`：認可コード即時消費、`client_id`・`redirect_uri`・`resource`・PKCE `S256` 検証後に AT / RT 発行
- `grant_type=refresh_token`：RT 検証後に新 AT およびローリング RT を発行

### 4.4 トークン形式

- 構造：`<tag>.<b64url(json)>.<b64url(hmac_sha256)>`
- タグ：AT は `mg_at_v1`、RT は `mg_rt_v1`（署名対象に含め混用を禁止）
- ペイロード：`{ cid, aud, exp, iat }`
- 検証条件
  - タグ一致および HMAC 定数時間一致
  - `now < exp` かつ `exp - iat <= max_ttl`
  - `cid` が対象エンドポイントで許可済み
  - `aud` がアクセス先エンドポイントの完全 URL と一致
- 失効：`signing_key_file` のローテーション＋再起動で一括失効

## 5. セキュリティ境界と検証

### Tier 1（コンパイル時）

- 全クレート `#![forbid(unsafe_code)]`
- `token-vault`・`oauth-server` の秘密型は外部不可視（`compile_fail` doctest で強制）
- `UpstreamId`・`QualifiedName`・`QualifiedUri` の refined 型
- 認証済みリクエストのみが MCP ハンドラへ到達する型・ルーティング分離

### Tier 2（テスト・実行時）

- `check --offline` でクロス参照整合性および `ui.public_base_url` / `mcp.public_base_url` のホスト名分離を機械検査
- `token-vault` 既存テスト維持（9,937 状態 BFS・ファザー・統合テスト）
- `mcp-mux` 2 コーデックのラウンドトリップ単射性テスト
- `oauth-server` 異常系テスト（PKCE・`iss`・`aud` 横移動・AT/RT 混用・コード再利用・不正 `redirect_uri`）
- `2026-07-28` / `2025-xx` 混在モック上流による E2E テスト

### Tier 3（外部前提・割り切り）

- TLS・WAF・レート制限はリバースプロキシへ委譲
- v0.1 は単一プロセス（公開面と `token-vault` が同一メモリ空間）
- v0.1 の下流 RT はステートレス（個別失効・再利用検知なし）
- v0.1 はツール単位フィルタなし（上流クレデンシャルのスコープが権限境界）
