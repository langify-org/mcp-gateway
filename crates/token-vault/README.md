# token-vault

Layer 1 の上流クレデンシャル TCB（Trusted Computing Base）。外部 MCP サーバー向けの認証情報（OAuth 2.1 / 静的トークン / 上流別秘密ヘッダファイル）を AEAD 暗号化 Vault に隔離し、トークンを外部へ一切出さずにシングルフライト自動更新・認証ヘッダ注入送信・二重許可証プール・型付き `gateway_core::TransportError` 返却を行う（[設計仕様](../../docs/design.ja.md) §6.1・[CONTRIBUTING.md](../../CONTRIBUTING.md)）。

## 責務

- 上流 OAuth 2.1 クライアント（RFC 9728 / 8414 / OIDC 対話ディスカバリ・RFC 7591 DCR・PKCE `S256`・RFC 9207 `iss` 検証・RFC 7009 失効・不透明 256-bit `FlowNonce`）
- 静的認証情報（Bearer / カスタムヘッダ）・無認証上流（`credential = None`）・`extra_header_files` の管理
- Singleflight トークン自動更新・45 秒ウォッチドッグ・有界 1 回 `401` リプレイ（≤ 64 KiB）
- 単一 AEAD Vault（`OBV1` `XChaCha20-Poly1305`、`state.sealed`、`0700`/`0600`、`O_NOFOLLOW`、`vault.lock`、中立 `admin_epoch` 公開、`session_key` 無改変保持）
- `UpstreamId` 単位のストリーミング HTTP/1.1 + HTTP/2 / SSE 送信（`hyper-util` + `hyper-rustls`、明示的 `ring` + `webpki-roots`、リダイレクト・プロキシ無効、`reqwest` 非依存）
- 独立した二重許可証プール（`rpc_permits` 既定 256 / `stream_permits` 既定 64）と SSE 応答時のタイムアウト自動切替

## 公開インターフェース

`open::<P>(spec, creds_dir, now)` は 3 つのハンドルを返す（秘密型・裸の `VaultAdmin` は一切露出しない）。

| ハンドル | 主な操作 | 役割 |
|---|---|---|
| `VaultClient` | `send_rpc`, `open_stream`, `open_stream_with_idle_timeout`, `has_upstream`, `upstreams`, `current_admin_epoch`, `config`, `runtime`, `from_parts`, `with_config` | `Arc<VaultConfigSnapshot>` + `Arc<VaultRuntime>` の軽量合成ビュー（`UpstreamId` 宛ての認証注入送信と `TransportError` 返却） |
| `Guarded<VaultAdmin, P>` | `admin_epoch`, `bump_admin_epoch`, `status`, `list_credentials`, `begin_connect`, `finish_connect`, `finish_connect_from_url`, `disconnect` | `!Clone` な管理ハンドル（`&P` ケイパビリティ証明提示でのみ借用可能） |
| `ShutdownHandle` | `drain(timeout)` | `SIGTERM` 時の進行中リフレッシュ・永続化・失効の完了待機 |

## 境界・制約

- `#![forbid(unsafe_code)]`
- ワークスペース依存は Layer 0 `gateway-core` のみ（Layer 1 横依存ゼロ）
- 秘密型・Vault・ライフサイクル・送信実装・`Loaded` マーカーはすべて `pub(crate)`（`compile_fail` doctest で強制）
- UI タイトル・クッキー・オペレータログイン・下流 OAuth・MCP プロトコル・HTTP サーバー・HTML・`reqwest` を一切持たない
- `oauth-broker` の `state.sealed`（`OBV1`、`VAULT_VERSION = 2`）と双方向バイナリ互換
