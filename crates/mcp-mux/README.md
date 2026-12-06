# mcp-mux

Layer 1 の純粋 MCP 1:N 多重化クレート。MCP `2026-07-28` 主系と隔離された `compat2025/` 互換ドライバを提供し、秘密・鍵付き暗号・TLS/HTTP ランタイムを一切持たない（[設計仕様](../../docs/design.ja.md) §4・[CONTRIBUTING.md](../../CONTRIBUTING.md)）。

## 責務

- **全単射名前空間コーデック**（Layer 0 `UpstreamId` を利用）
  - `QualifiedName`：`(u, id) ↔ "{u}__{id}"`（Tools / Prompts / Tasks / `completion(ref/prompt)` / `Mcp-Name`）
  - `QualifiedUri`：`(u, uri) ↔ "x-mcpgw:{u}/{uri}"`（Resources / Templates / `subscriptions/listen` / `completion(ref/resource)` / `Mcp-Name` / 埋め込み `resource`・`resource_link` URI）
- **MCP `2026-07-28` 主系（ステートレス）**
  - 重複ヘッダ拒否・正規 Base64 `Mcp-Name` 検証・`Mcp-Param-*` の単一転送限定透過・必須 `_meta` 検証
  - `server/discover` の並列合成、`fan_out`（最大 16 ページ・循環検知・4,096 件 / 8 MiB フェイルクローズ・`_meta["x-mcpgw/failedUpstreams"]`）
  - `dispatch_one`（MRTR `input_required`・SSE 通知許可リスト＆サーバ発リクエスト破棄＆異常終了端末エラー・ゲートウェイ採番 `u64` ID 検証）
  - `subscriptions/listen`（呼出元／エンドポイント上限 `429`・30 秒 keepalive・有界再接続＋`list_changed` 合成・下流書込タイムアウト・`grant_exp` ＆正常シャットダウン時の `SubscriptionsListenResult { resultType: "complete" }` 送出）
- **隔離 `compat2025/` ドライバ**
  - 二段階 `AutoProbe` ラッチ（正 300s / 負 10s）、空 `{}` capability での共有セッション `initialize`、有界 `(GrantId, ClientReqId)` キャンセル多重マップ、`404` 時 1 回自動再 `initialize`、下流 `2025-xx` ステートレス互換（`subscribe: false`・`listChanged: false`・`GET 405`）
- **拡張ポート・型付き転送障害**
  - `ToolPolicy` 拡張トレイト（v0.1 既定 `AllowAllPolicy`、v0.3 allowlist＋SHA-256 定義ピン留め）
  - `gateway_core::TransportError` の網羅的マッピング（インバンド JSON 検査ゼロ・HTTP `401` 非送出）
  - 不変 `MuxConfigSnapshot` と長命 `MuxRuntimeState` の分離

## 境界・制約

- `#![forbid(unsafe_code)]`
- ワークスペース依存は Layer 0 `gateway-core` のみ（Layer 1 横依存ゼロ）。
- 秘密ゼロ・鍵付き暗号クレート非依存・TLS/HTTP クライアントおよび HTTP サーバ非依存・ディスク永続化ゼロ。
- ベンダー済み公式 MCP `2026-07-28` JSON Schema によるオフライン適合テストを備える。
