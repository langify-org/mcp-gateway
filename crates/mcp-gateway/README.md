# mcp-gateway (bin)

Layer 2 のコンポジションルート（CLI・HTTP/1.1 リスナー・ゼロ JS Maud UI・統合設定検証・ケイパビリティ配線）を担う実行バイナリクレート（[設計仕様](../../docs/design.ja.md)・[CONTRIBUTING.md](../../CONTRIBUTING.md)）。

## 責務

- **CLI サブコマンド**
  - `check --config <path> --offline`：シークレット未読込でスキーマ・参照整合性・ホスト分離・`M-5` 購読プール容量・平文認証 `extra_headers` 禁止・`/nix/store/` 秘密パス禁止・トポロジ警告を検証する単一ソース（Nix ビルド時ゲートと共有）。
  - `check --config <path>`：Layer 1 クレートへシークレット検証を委譲し、Unix パーミッション警告（`mode & 0o077 != 0`）を出力する。
  - `serve --config <path>`：公開面（`mcp_listen`）と管理面（`ui_listen`）を起動し、独立した接続セマフォとグレースフルシャットダウン（`MuxRuntimeState::trigger_shutdown`＋hyper drain＋`ShutdownHandle::drain`）を実行する。
- **Snapshot / Runtime 分離とケイパビリティ配線（M-4・C1・C2）**
  - 不変設定（`GatewayConfigSnapshot`）と長命可変状態（`GatewayRuntimeState`）を分離する。
  - `/mcp` は `AuthServer::verify_authorization_header` → `EndpointTable::enter(&EndpointGrant)` 経由でのみ `McpMux<VaultTransport>` へ到達する（`EndpointTable` 外へ `Arc<McpMux>` を保持しない）。
  - 管理 UI は `Guarded<VaultAdmin, OperatorProof>` 経由でのみ `VaultAdmin` を操作し、`POST /logout` で `bump_admin_epoch()`＋`AuthServer::set_admin_epoch()` を実行する。
- **ゼロ JS HTTP サーフェス**
  - `mcp_listen`：`/.well-known/*`、無状態 TV-Login（`GET /authorize`・`GET/POST /authorize/poll`、フロー別クッキー、`Sec-Purpose: prefetch` 耐性、`Referrer-Policy: no-referrer`）、`POST /token`、`/mcp*`。
  - `ui_listen`：`GET/POST /login`、`POST /logout`、ダッシュボード（TV-Login 確認コード承認フォーム＋上流クレデンシャル一覧）、`POST /approvals`・`POST /approvals/clear`、`/auth/{start,callback,paste,revoke}/{id}`、`/api/status`。

## 境界・制約

- `#![forbid(unsafe_code)]`
- 鍵付き暗号クレートおよび TLS/HTTP クライアントクレートへの直接依存ゼロ（`tests/arch_constraints.rs` で `cargo metadata` 検証）。
- `token-vault`・`gateway-auth` の秘密型へ直接アクセスできない。
