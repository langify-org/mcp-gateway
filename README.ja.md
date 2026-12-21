# mcp-gateway を Lean 4 で読む

このブランチでは複数の MCP サーバーをひとつの入口にまとめる。たとえば
`calendar` と `mail` の両方に `lookup` があるとする。利用者が
`mail__lookup` を呼ぶと、ゲートウェイは認可を確認し、`mail` の資格情報を使って
その上流の `lookup` を呼ぶ。利用者の Bearer トークンを上流に渡す必要はない。

## 最初の一歩

Linux で Nix と flakes が使える場合、次のコマンドで一連の流れを試せる。
テストは一時ディレクトリに鍵を作り、IPv4 と IPv6 のループバックで実行する。
`nix flake check -L` でビルドから証明と E2E の検査まで実行できる。

個別に実行する場合は次の手順を使う。Nix シェルとビルドは [Weblib の固定版](lake-manifest.json)と
同じ [Lean の版](lean-toolchain)を使う。以前の版から切り替える場合は、新しいシェルで
ビルド前に一度 `lake clean` を実行する。

```sh
nix develop
lake build Gateway mcp-gateway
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
| [Gateway.Transport](Gateway/Transport) | HTTP、フォーム、コールバック URL、イベントの読み取り、外部ライブラリの呼び出し |
| [Core](Gateway/Core.lean) | 上流・クライアント・エンドポイントなどの識別子と通信エラー |
| [Auth](Gateway/Auth) | 利用者の認可、確認コード、PKCE、アクセストークンと更新 |
| [Weblib](https://github.com/langify-org/weblib) | 単一の要求・通知・応答の型、JSON 変換と往復性 |
| [Mux](Gateway/Mux) | MCP 固有の検査、一覧統合、名前修飾、タスクの分離、購読 |
| [Vault](Gateway/Vault) | 上流ごとの資格情報、OAuth、暗号化保存、外向き HTTP |
| [Web](Gateway/Web) と [Serve](Gateway/Serve.lean) | 二つのリスナー、ブラウザの承認画面、キャンセル、実行時の接続 |

`Auth`、`Mux`、`Vault` は互いを import しない。三者が必要になる処理はその上で組み合わせる。
この構成で、MCP の詳しい仕様を知らずにトークンの有効条件を読める。

## JSON-RPC から MCP へ

[Protocol](Gateway/Mux/Protocol.lean) は Weblib の `JsonRpcLean.Codec.Laws` を使う。
`decodeMessage` は JSON-RPC の要求と通知を読み分け、指定された引数を名前付きに絞る。
要求の ID には文字列か、小数桁数が 0 の数値を受け付ける。ID の省略は通知になり、
明示した `null` はここで拒否される。受理した通知は [runCall](Gateway/Web/Streams.lean)
で HTTP 202 を返し、通常の要求だけが上流への振り分けに進む。

`requestBody_roundtrip` と `response_roundtrip` は、ゲートウェイが作った
`Lean.Json` をライブラリで復号すると、その要求や応答が得られることを保証する。
要求の対象は `namedCall` で整えた値。`notification_spec` は、生成した通知が Weblib の
通知の定義を満たすことを保証する。文字列の変換、上流と下流の ID の付け替え、
不正な応答の扱いは [E2E の rpc_boundary](tests/e2e.py) で確かめる。
