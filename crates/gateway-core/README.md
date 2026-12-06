# gateway-core

Layer 0 の共有純粋値カーネル。ワークスペース内で **2 クレート以上が共有する純粋値型のみ**を配置し、単一柱固有の型は各 Layer 1 クレートへ留める（[設計仕様](../../docs/design.ja.md) §1.1・[CONTRIBUTING.md](../../CONTRIBUTING.md)）。

## 責務・所有型

- `Refined<T, P>` / `Predicate<T>`：不変条件を満たす値のみ構築可能な refined 型。
- `CleanPath` / `PathError`：厳格な ASCII `pchar`＋`/` 検証、単一 `%XX` 大文字統一、復号後 UTF-8 およびトラバーサル拒否、`Url::set_path` 等価性と冪等性を保証する正規パス。
- `parse_http_url` / `HttpUrlPolicy` / `ParsedHttpUrl` / `HttpHostKind` / `PublicBaseUrl` / `UrlError`：先頭アンカー付き `https://`・`http://` 検証（非正規 IPv4・末尾ドット `localhost.`・`%5C`・userinfo・fragment・port 0 拒否、IPv6 ループバック正規化、`CleanPath` 事前検証・往復照合）および `PublicBaseUrl`。
- `hex_encode_lower` / `hex_nibble`：小文字 16 進エンコードおよび ASCII hex ニブル復号の純粋ユーティリティ。
- 名目識別子型：`UpstreamId`（`1..=32` `[a-z0-9-]`）・`EndpointName`（`1..=64` `[a-zA-Z0-9_-]`）・`ClientId`・`GrantId`（128-bit 名目識別子）。
- `Parsed` / `SecretPath`：秘密パス検証（空・NUL・`..` 拒否、`resolve(creds_dir)`、`/nix/store/` 検知）。
- `UnixSecs`：オーバーフロー安全な時刻演算・上限クランプ・正規 10 進パース・RFC 3339 整形。
- `Guarded<T, P>`：ケイパビリティ証明 `&P` の提示でのみ `&T` 借用を許す汎用ラッパ。
- `TransportError` / `TimeoutKind`：上流転送障害を表現する中立エラー型。

## 境界・制約

- `#![forbid(unsafe_code)]` および `#![deny(clippy::disallowed_methods, clippy::disallowed_types)]`
- ワークスペース依存ゼロ。通常依存は `serde`・`thiserror`・`url` のみ（非同期・暗号・HTTP ゼロ）。
- `crates/gateway-core/clippy.toml` により `std::fs`・`std::path::Path` の FS 参照メソッド・`std::env`・`std::net`・`std::thread`・`std::process`・`std::io`・`std::time::{SystemTime, Instant}` の使用をコンパイル時に機械禁止する。
