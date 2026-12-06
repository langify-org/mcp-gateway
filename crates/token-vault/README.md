# token-vault

外部 API 用の認証情報（OAuth 2.1 / 静的トークン）を AEAD 暗号化 Vault に隔離し、トークンを外部へ一切出さずに自動更新と認証ヘッダ注入送信を行うライブラリクレート（TCB）。旧 `oauth-broker` の `broker-core` を純化して継承する。

## 責務

- OAuth 2.1 クライアント（RFC 9728 / 8414 / OIDC 対話ディスカバリ・RFC 7591 DCR・PKCE `S256`・RFC 9207 `iss` 検証・RFC 7009 失効）
- 静的認証情報（Bearer / カスタムヘッダ）の管理
- Singleflight トークン自動更新・45 秒ウォッチドッグ・有界 1 回 `401` リプレイ
- 単一 AEAD Vault（`OBV1` `XChaCha20-Poly1305`、`state.sealed`、`0700`/`0600`、`O_NOFOLLOW`、`vault.lock`）
- ルート指定でのストリーミング HTTP/1.1 + HTTP/2 / SSE 送信と認証ヘッダ直接注入（`hyper-util` + `hyper-rustls`、明示的 `ring` プロバイダ + 組み込み `webpki-roots`、リダイレクト・プロキシ無効、`reqwest` 非依存）

## 公開インターフェース

`open(spec, creds_dir)` は 3 つのハンドルを返す（秘密型は一切公開しない）。`OperatorError` / `PendingError` によりコールバック検証や保留フローの状態は型レベルで識別できる。

| ハンドル | 主な操作 | 役割 |
|---|---|---|
| `VaultClient` | `send(route, req) -> resp`, `match_route`, `send_path` | 登録済みルートへ認証ヘッダを注入して送信 |
| `Operator` | `login`, `check_session`, `check_operator_bearer`, `status`, `begin`, `complete`, `complete_from_url`, `revoke`, `logout` | Vault 内の認証情報管理（全操作で偽造不能な `&SessionProof` 必須） |
| `ShutdownHandle` | `drain(timeout)` | `SIGTERM` 時の進行中リフレッシュ・永続化・失効の完了待機 |

## 境界・制約

- `#![forbid(unsafe_code)]`
- `Phase` の役割別関連型（`VaultKey` / `OperatorToken` / `StaticToken` / `OAuthClientSecret`）により、`Spec<Loaded>` の秘密型をコンパイル時に保証
- 秘密型・Vault・ライフサイクル・送信実装はすべて `pub(crate)`（`compile_fail` doctest で強制）
- 呼び出し元の認証（下流 OAuth / Bearer）・MCP プロトコル・HTTP サーバー（Axum / hyper server）・HTML・`reqwest` を知らない
- 他のワークスペースクレートへ依存しない
- `oauth-broker` の `state.sealed`（`OBV1`、`VAULT_VERSION = 2`）とバイナリ互換
