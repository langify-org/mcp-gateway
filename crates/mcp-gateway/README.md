# mcp-gateway (bin)

Layer 2 のコンポジションルート（CLI・HTTP/1.1 リスナー・ゼロ JS Maud UI・統合設定検証・ケイパビリティ配線）を担う実行バイナリクレート（[設計仕様](../../docs/design.ja.md)・[CONTRIBUTING.md](../../CONTRIBUTING.md)）。

## 責務

- **CLI サブコマンド**
  - `check --config <path> --offline`：シークレット未読込でスキーマ・参照整合性・ホスト分離・`M-5` 購読プール容量・平文認証 `extra_headers` 禁止・`/nix/store/` 秘密パス禁止・トポロジ警告を検証する単一ソース（Nix ビルド時ゲートと共有）。
  - `check --config <path>`：Layer 1 クレートへシークレット検証を委譲し、Unix パーミッション警告（`mode & 0o077 != 0`）を出力する。
  - `serve --config <path>`：公開面（`mcp_listen`）と管理面（`ui_listen`）を起動し、独立した接続セマフォとグレースフルシャットダウン（`MuxRuntimeState::trigger_shutdown`＋hyper drain＋`ShutdownHandle::drain`）を実行する。
- **Snapshot / Runtime 分離とケイパビリティ配線（M-4・MAJ-07・C1・C2）**
  - 全 3 本柱の不変設定（`GatewayConfigSnapshot`：`AuthConfigSnapshot`・`VaultConfigSnapshot`・各エンドポイント `MuxConfigSnapshot`）と長命可変状態（`GatewayRuntimeState`：`AuthRuntimeState`・`VaultRuntime`・`Guarded<VaultAdmin, OperatorProof>`・各エンドポイント `MuxRuntimeState`）を分離し、`auth_server()`・`vault_client()`・`McpMux::from_parts()` で合成する。
  - `/mcp` は `AuthServer::verify_authorization_header` → `EndpointTable::enter(&EndpointGrant)` 経由でのみ `McpMux<VaultTransport>` へ到達する（`EndpointTable` 外へ `Arc<McpMux>` を保持しない）。
  - 管理 UI は `token_vault::open::<OperatorProof>` 由来の `Guarded<VaultAdmin, OperatorProof>` 経由でのみ `VaultAdmin` を操作し、`POST /logout` はデタッチ済み `tokio::spawn` で `bump_admin_epoch()`＋`AuthServer::set_admin_epoch()` を原子的に完遂する。
- **ゼロ JS HTTP サーフェス**
  - `mcp_listen`：`/.well-known/*`、無状態 TV-Login（`GET /authorize`［最大 4 クッキーへ自動プルーニング］・厳密に読取専用 `GET /authorize/poll`［`peek_flow` のみ］・CSRF 保護済み `POST /authorize/poll`［`[Complete Authorization]` / `[Cancel]`、早押し再描画も `?f=` 付き `<meta refresh>` を維持］、`Referrer-Policy: no-referrer`）、`POST /token`、`/mcp*`。
  - `ui_listen`：`GET/POST /login`（連続失敗時は `429` + `Retry-After`）、`POST /logout`、ダッシュボード（TV-Login 確認コード承認フォーム＋上流クレデンシャル一覧）、`POST /approvals`・`POST /approvals/clear`、`/auth/{start,callback,paste,revoke}/{id}`（クレデンシャル単位クッキー `__Host-mcpgw_oauth_flow.<cred_id>`）、`/api/status`（Bearer スロットリング対応）。
  - `read_bounded_body` はサイズ超過 `413`・タイムアウト `408`・クライアント I/O エラー `400` を厳密に分類する。

## 境界・制約

- `#![forbid(unsafe_code)]`
- 厳格な直接依存 allowlist により鍵付き暗号クレートおよび TLS/HTTP クライアントクレートへの直接依存ゼロ（`tests/arch_constraints.rs` で `cargo metadata`、`open::<OperatorProof>` 配線、`find("://")` 禁止、クレート横断 URL 差分コーパスを自動検証）。
- `token-vault`・`gateway-auth` の秘密型へ直接アクセスできない。
