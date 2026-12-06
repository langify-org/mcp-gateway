# mcp-mux

複数のリモート MCP サーバーを 1 本の Streamable HTTP MCP エンドポイントへ 1:N 透過多重化する純粋プロトコルクレート。秘密と暗号を一切持たない。

## 責務

- `UpstreamId`（`[a-z0-9-]+`）と 2 つの全単射コーデック
  - `QualifiedName`：`(u, id) ↔ "{u}__{id}"`（Tools / Prompts / Tasks / `completion(ref/prompt)` / `Mcp-Name`（`tools/call`・`prompts/get`））
  - `QualifiedUri`：`(u, uri) ↔ "mcp://{u}/{uri}"`（Resources / Templates / `subscriptions/listen` / `completion(ref/resource)` / 埋め込み URI / `Mcp-Name`（`resources/read`））
- MCP `2026-07-28`（主系・ステートレス）
  - ヘッダ（`MCP-Protocol-Version`・`Mcp-Method`・`Mcp-Name`（`=?base64?...?=` センチネル対応）・`Mcp-Param-*` 透過）および `params._meta` の受理・検証・転送
  - `server/discover` の並列取得と合成（`capabilities` / `instructions` / `ttlMs` / `cacheScope`）
  - 一覧系 `fan_out`（`nextCursor` 最大 16 ページ追従・部分障害許容・キャッシュヒント合成）
  - 単一転送 `dispatch_one`（MRTR `input_required` 透過・キャッシュ禁止・SSE 進捗透過・HTTP 切断 & `notifications/cancelled` キャンセル）
  - `subscriptions/listen`（`acknowledged`・並列購読多重化・30 秒 `: keepalive`・切断時破棄）
- MCP `2025-xx` 互換アダプタ
  - 上流：初回 `server/discover` 非対応時に自動切替、インメモリ `Mcp-Session-Id` 保持、`404` 時 1 回自動再 `initialize`、JSON / SSE 両対応
  - 下流：`initialize`（`Mcp-Session-Id` 非発行・`subscribe: false`・`listChanged: false`）・`notifications/initialized`・`ping`・各 RPC の委譲、`GET` は `405`

## 公開インターフェース

| 型 / トレイト | 主な操作 | 役割 |
|---|---|---|
| `UpstreamTransport` | `send(&UpstreamId, http::Request<MuxBody>) -> Result<http::Response<MuxBody>, _>` | 上流への HTTP 送信を抽象化する入力ポート |
| `codec` | `encode_name`, `decode_name`, `encode_uri`, `decode_uri` | 2 つの全単射コーデック |
| `McpMux<T>` | `new(upstreams, transport)`, `handle(&CallerId, req) -> resp` | 1 エンドポイント分の Streamable HTTP MCP マルチプレクサ |

## 境界・制約

- `#![forbid(unsafe_code)]`
- 秘密ゼロ・暗号クレート非依存・TLS/HTTP クライアント非依存（`hyper-rustls` / `rustls` 非依存）・ディスク永続化ゼロ
- OAuth / 認証の仕組みを知らない（キャンセル分離用の不透明な `CallerId` のみ受け取る）
- 他のワークスペースクレートへ依存しない
