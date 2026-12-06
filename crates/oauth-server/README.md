# oauth-server

HTTP リソースの前段に置く、DB 不要の OAuth 2.1 認可サーバーおよび Bearer 検証ライブラリクレート（TCB）。

## 責務

- RFC 9728 Protected Resource Metadata・RFC 8414 Authorization Server Metadata の生成
- `/authorize` 検証（`client_id`・`response_type=code`・`redirect_uri` 許可プレフィックス・PKCE `S256`・RFC 8707 `resource`）
- 承認トークン（`approve_token_file`、32B 以上）の定数時間照合と `&ApproveProof` 発行
- 有界インメモリ単発認可コード管理（最大 32 件・TTL 60 秒）と RFC 9207 `iss` 付きリダイレクト URL 生成
- `/token` 交換（`client_secret_basic` / `client_secret_post` 定数時間照合、`authorization_code` + PKCE 検証、`refresh_token` ローリング更新）
- ドメイン分離 HMAC-SHA256 ステートレストークン（`mg_at_v1` / `mg_rt_v1`）の発行と検証（`aud` = 対象リソース完全 URL 一致）
- 静的 Bearer トークンおよびルート ACL の検証（生 HTTP プロキシや静的 Bearer モード向け）

## 公開インターフェース

| 型 | 主な操作 | 役割 |
|---|---|---|
| `AuthServer` | `protected_resource_metadata`, `authorization_server_metadata`, `parse_authorize`, `verify_approver`, `approve`, `exchange_token`, `verify_bearer` | OAuth 2.1 AS およびリソース検証 |
| `ApproveProof` | （生成は `verify_approver` のみ） | 認可コード発行に必須な `!Clone` ケーパビリティ |
| `AuthorizedClient` | `client_id()`, `resource()` | Bearer 検証済みクライアント情報 |
| `StaticBearerGate` | `authenticate(bearer)`, `authenticate_authorization_header(hdr)`, `verify(bearer, route)`, `verify_authorization_header(hdr, route)` | 静的 Bearer トークン認証＋ルート許可検証 |

## 境界・制約

- `#![forbid(unsafe_code)]`
- `signing_key`・`approve_token`・`client_secret`・静的クライアントトークンはすべて `pub(crate)` かつ drop 時ゼロ化（`compile_fail` doctest で強制）
- ディスク永続化を持たない（失効は `signing_key` ローテーション＋再起動）
- MCP プロトコル・上流通信・HTTP サーバー（Axum / hyper）・HTML を知らない
- 他のワークスペースクレートへ依存しない
