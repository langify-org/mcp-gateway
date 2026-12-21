# mcp-gateway を Lean 4 で読む

このブランチでは複数の MCP サーバーをひとつの入口にまとめる。たとえば
`calendar` と `mail` の両方に `lookup` があるとする。利用者が
`mail__lookup` を呼ぶと、ゲートウェイは認可を確認し、`mail` の資格情報を使って
その上流の `lookup` を呼ぶ。利用者の Bearer トークンを上流に渡す必要はない。

## 最初の一歩

Linux で Nix と flakes が使える場合、次のコマンドで一連の流れを試せる。
テストは一時ディレクトリに鍵を作り、IPv4 と IPv6 のループバックで実行する。

```sh
nix develop
lake build Weblib Gateway mcp-gateway
python3 tests/e2e.py
lake env lean tests/Proofs.lean
```

実際のクライアントから使うには [ローカルの設定例](examples/local.toml) と
[起動手順](README.md#run-a-gateway) を参照。評価には専用の鍵と保管先を使う。
Rust 版との一致を確認した範囲と未検証の前提は[検証ガイド](docs/verification.md)にまとめた。

## Lean を学ぶならこの順番で

1. [名前の分解](Gateway/Mux/Namespace.lean) の `Target`、`qualify`、`resolve` を読む。
   `mail__a__b` のローカル名は `a__b`。上流 ID の許す文字を決めると、
   区切り文字をどこで切るかが決まる。`roundtrip` から `injective` が導ける。
2. [認可](Gateway/Auth/Grant.lean) の `Admits` を読む。対象の URL とクライアント、
   失効世代、発行時刻と期限の関係が一つの命題に並ぶ。`Verified.enter` が
   その判定を実行し、通ったときに証拠を含む `Grant` を返す。
   [runCall](Gateway/Web/Streams.lean) の引数には、鍵と対象のエンドポイントが現れる。
3. [再接続](Gateway/Mux/Recovery.lean) の `Budget.retry` と `Budget.decreases` を読む。
   一定時間安定した接続には連続失敗の猶予を戻しても、通算の残り回数は必ず減る。
4. [E2E](tests/e2e.py) の `exercise` から [HTTP の入口](Gateway/Serve.lean) に戻る。
   どこで文字列が検証済みの値になり、どこで外部の挙動を信頼しているかを追える。

## 責務の境界

| 場所 | 扱うもの |
| --- | --- |
| [Weblib](Weblib.lean) | HTTP、フォーム、コールバック URL、イベントの読み取り、外部ライブラリの呼び出し |
| [Core](Gateway/Core.lean) | 上流・クライアント・エンドポイントなどの識別子と通信エラー |
| [Auth](Gateway/Auth) | 利用者の認可、確認コード、PKCE、アクセストークンと更新 |
| [Mux](Gateway/Mux) | JSON-RPC の検査、一覧統合、名前修飾、タスクの分離、購読 |
| [Vault](Gateway/Vault) | 上流ごとの資格情報、OAuth、暗号化保存、外向き HTTP |
| [Web](Gateway/Web) と [Serve](Gateway/Serve.lean) | 二つのリスナー、ブラウザの承認画面、キャンセル、実行時の接続 |

`Auth`、`Mux`、`Vault` は互いを import しない。三者が必要になる処理はその上で組み合わせる。
この構成で、MCP の詳しい仕様を知らずにトークンの有効条件を読める。
