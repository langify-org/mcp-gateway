# mcp-mux

Layer 1 の純粋 MCP 1:N 多重化クレート。MCP `2026-07-28` 主系と隔離された `compat2025/` 互換ドライバを提供し、秘密・鍵付き暗号・TLS/HTTP ランタイムを一切持たない（[設計仕様](../../docs/design.ja.md) §4・[CONTRIBUTING.md](../../CONTRIBUTING.md)）。

## 責務

- **全単射名前空間コーデック**（Layer 0 `UpstreamId` を利用）
  - `QualifiedName`：`(u, id) ↔ "{u}__{id}"`（Tools / Prompts / Tasks / `completion(ref/prompt)` / `Mcp-Name`）
  - `QualifiedUri`：`(u, uri) ↔ "x-mcpgw:{u}/{uri}"`（Resources / Templates / `subscriptions/listen` / `completion(ref/resource)` / `Mcp-Name` / 埋め込み `resource`・`resource_link` URI）
- **MCP `2026-07-28` 主系（ステートレス）および共有ランタイム**
  - 重複ヘッダ拒否・正規 Base64 `Mcp-Name` 検証・必須 `_meta` 検証、および `Mcp-Param-*` の厳格検証（重複ヘッダ名拒否・最大 16 個・1 値最大 4,096 B・正規 Base64 検証のうえ単一転送 `dispatch_one` のみ透過）
  - `InFlightRegistry`（`src/in_flight.rs`）：有界 `(GrantId, ClientReqId)` 進行中・キャンセル多重マップ（グラント別既定 64 / 全体既定 1,024）。単一転送の並行追跡・`GrantId` 隔離 `notifications/cancelled` に加え、`fan_out`・`server/discover` の並列スロット予約も共通制御する
  - `TaskOwnershipTable`（有界 FIFO 最大 4,096 件）：生成された `taskId` を `GrantId` に紐付け、`tasks/*`（`tasks/list`・`tasks/get|result|update|cancel`）および `subscriptions/listen` の `taskIds` にわたり `GrantId` 単位でタスクを分離する
  - `server/discover` の並列合成、`fan_out`（最大 16 ページ・循環検知・4,096 件 / 8 MiB フェイルクローズ・`_meta["x-mcpgw/failedUpstreams"]`）
  - `dispatch_one`（MRTR `input_required`・空 `data:` SSE プライミングイベントの統一スキップ・SSE 通知許可リスト＆サーバ発リクエスト破棄・`grant_exp`／`shutdown`／最大継続時間 `max_rpc_sse_duration`［既定 3,600 秒］による SSE 有界化・異常終了端末エラー・プロセスグローバル単調 `u64` ID 検証）
  - `subscriptions/listen`（呼出元／エンドポイント上限 `429`・購読対象上限 256 件・`taskIds` 所有権検証・初回接続／ack の `grant_exp`／`shutdown` 有界化・30 秒 keepalive・60 秒安定稼働窓リセット＆生涯累計 20 回上限の有界再接続＋`list_changed` 合成・下流書込タイムアウト・`grant_exp` ＆正常シャットダウン時の `SubscriptionsListenResult { resultType: "complete" }` 送出）
- **隔離 `compat2025/` ドライバ**
  - 二段階 `AutoProbe` ラッチ（正 300s / 負 10s）、`(endpoint, upstream)` 単位で分離された空 `{}` capability 共有セッション `initialize`、`404` 時 1 回自動再 `initialize`、下流 `2025-xx` ステートレス互換（`subscribe: false`・`listChanged: false`・`GET 405`）
- **拡張ポート・型付き転送障害**
  - `ToolPolicy` / `PolicyContext` 拡張ポート（v0.1 は `PolicyContext { grant_id }` と既定 `AllowAllPolicy` を先行配置。v0.3 でツール単位 allowlist・SHA-256 定義ピン留めを本実装する際は、エンドポイント／クライアント文脈および定義ダイジェスト検証を含む形へ発展させる前提）
  - `gateway_core::TransportError` の網羅的マッピング（インバンド JSON 検査ゼロ・HTTP `401` 非送出）
  - 不変 `MuxConfigSnapshot` と長命 `MuxRuntimeState` の分離

## 境界・制約

- `#![forbid(unsafe_code)]`
- ワークスペース依存は Layer 0 `gateway-core` のみ（Layer 1 横依存ゼロ）。
- 秘密ゼロ・鍵付き暗号クレート非依存・TLS/HTTP クライアントおよび HTTP サーバ非依存・ディスク永続化ゼロ。
- ベンダー済み公式 MCP `2026-07-28` JSON Schema の SHA-256 ダイジェスト固定による来歴検証と、入出力リクエスト／応答のオフライン適合テストを備える（`tests/schemas/README.md`・`tests/schema_conformance.rs`）。
