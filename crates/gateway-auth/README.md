# gateway-auth

Layer 1 の下流 OAuth 2.1 AS・無状態 TV-Login・オペレータ認証 TCB（Trusted Computing Base）。秘密ファイル読取のみで完結し、ディスク永続化を一切持たない（[設計仕様](../../docs/design.ja.md) §5・[CONTRIBUTING.md](../../CONTRIBUTING.md)）。

## 責務

- **OAuth 2.1 AS**：RFC 8414 / 9728 メタデータ、厳格な `InboundRedirectUri`（RFC 8252 ループバック動的ポート含む）＆ `CanonicalResource`（RFC 8707）、PKCE `S256`、全リダイレクトへの RFC 9207 `iss` 強制（非公開コンストラクタ `RedirectLocation`）。
- **無状態 TV-Login**：`begin_authorize` はサーバ RAM 書込ゼロで署名付き `flow_token` とフロー別ノンスを発行する。`approve_code` は `&OperatorProof` 必須で有界 RAM 表（`ApprovedTable` 最大 16 件・120 秒猶予 TTL）へ登録し、`peek_flow`（プリフェッチ安全）・`redeem_flow`（ワンタイム消費）・`cancel_flow` を提供する。
- **HKDF-SHA256 Token v2**：`signing_key`（＋任意 `previous_signing_key_file`）から `k_at`・`k_rt`・`k_ui`・`k_flow` を導出し、`mg_at_v2` / `mg_rt_v2` の発行・検証、`revocation_epoch`・`max_grant_lifetime_secs` を強制する。
- **オペレータ認証とケイパビリティ**：`verify_operator_token`（`OpAuthThrottle` による連続失敗スロットリング：60 秒間に 5 回失敗で 30 秒クールダウン、`SEC-L09`）および `verify_operator_session`（`admin_epoch` 下限強制）が `!Clone` の `OperatorProof` を発行し、`verify_bearer` / `verify_authorization_header` が `!Clone` の `EndpointGrant` を発行して `EndpointTable<T>::enter(&EndpointGrant)` を駆動する。秘密ファイル読取は Unix `O_NOFOLLOW | O_NONBLOCK` かつ通常ファイル（最大 64 KiB）のみに限定する。
- **Snapshot / Runtime 分離**：不変な `AuthConfigSnapshot` と長命な `AuthRuntimeState` を分離する。

## 境界・制約

- `#![forbid(unsafe_code)]`
- ワークスペース依存は Layer 0 `gateway-core` のみ（Layer 1 横依存ゼロ）。
- 上流・MCP・HTTP サーバ／クライアント・TLS・HTML 概念ゼロ、ディスク永続化ゼロ、偽造テスト用 Cargo feature ゼロ。
- `crypto`・`secret`・`token`・`code`・`pkce` および `Loaded` マーカーはすべて `pub(crate)`（`compile_fail` doctest で強制）。
