# mcp-gateway (bin)

`token-vault`・`oauth-server`・`mcp-mux` の 3 クレートを配線する CLI・HTTP サーバー・ゼロ JS UI の実行バイナリクレート。

## 責務

- CLI サブコマンド
  - `check --config <path> --offline`：シークレット未読込でスキーマ・参照整合性を検査（ビルド時安全）
  - `check --config <path>`：シークレットファイル・長さ（32B 以上）・重複を含めて起動前検査
  - `serve --config <path>`：リスナー起動および `SIGTERM` / `SIGINT` グレースフル終了
- クロスドメイン整合性検査（`check --offline` で強制）
  - `[mcp.endpoints.*.upstreams]` の参照先ルートが `[routes.*]` に存在すること
  - `[mcp.endpoints.*.clients]` の参照先クライアントが `[mcp.clients.*]` に存在すること
  - `ui.public_base_url` と `mcp.public_base_url` が同一ホスト名でないこと（Cookie スコープ分離）
- HTTP リスナー（hyper HTTP/1.1：ヘッダ受信 30 秒上限・本文 1 MiB 上限）
  - `mcp_listen`：`oauth-server::AuthServer`（`/.well-known/*`・`/authorize` ゼロ JS 承認 UI・`/token`・Bearer 検証）→ `mcp-mux::McpMux` → `token-vault::VaultClient`
  - `ui_listen`：`token-vault::Operator` のゼロ JS 管理 UI（`/`, `/login`, `/logout`, `/auth/*`, `/api/status`）
  - `proxy_listen`（任意）：`oauth-server::StaticBearerGate` → `token-vault::VaultClient` による生 HTTP 透過プロキシ

## 境界・制約

- `#![forbid(unsafe_code)]`
- 暗号クレート（`sha2`, `subtle`, `chacha20poly1305`, `zeroize`, `getrandom`, `ring`）および TLS/HTTP クライアント（`reqwest`, `hyper-rustls`, `rustls`）への直接依存を持たない
- `token-vault` と `oauth-server` の秘密型へ直接アクセスできない
- 認証・Vault・MCP ロジックを自前で持たず、各ライブラリクレートへ委譲する
