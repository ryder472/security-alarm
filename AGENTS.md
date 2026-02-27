# security-alarm 開発ガイド

基本的に日本語で返答すること。ただし技術的用語など日本語に訳すことが困難なものの場合英語で返答して良い。

## プロジェクト概要

インストール済みパッケージの CVE（Common Vulnerabilities and Exposures）を検出し、webhook 経由で通知する Go 製 CLI ツール。CVE データは [OSV API](https://osv.dev)（無料・API key 不要）から取得する。

## ディレクトリ構成

```
cmd/                    # CLI コマンド定義（Cobra）
  init.go               # `init` コマンド：設定ファイルの初期化
  detection.go          # `detection` コマンド：CVE 検出と通知
  root.go               # ルートコマンド定義
internal/
  config/               # 設定ファイルの読み書き（~/.config/security-alarm/config.json）
  cve/                  # OSV API への問い合わせと結果の処理
  notify/               # webhook 通知（Slack / Teams / Discord / generic）
  pkgmanager/           # パッケージマネージャー抽象（apt / brew）
```

## 重要ルール

1. `internal/` パッケージは `cmd/` からのみ利用する
2. 新しいパッケージマネージャーを追加する場合は `PackageManager` interface を実装し `Get()` / `Detect()` に登録する
3. 新しい webhook タイプを追加する場合は `notify.Send()` の switch 文に追加する
4. テストは table-driven tests で書く
5. 外部依存は最小限に抑える（現在は `cobra` のみ）

## よく使うコマンド

### ビルド
```bash
go build -o security-alarm .
```

### テスト（全件）
```bash
go test ./...
```

### テスト（特定パッケージ）
```bash
go test ./internal/cve/...
go test ./cmd/...
```

### 動作確認
```bash
# 初回：設定ファイルを作成する
./security-alarm init

# 2回目以降：CVE を検出して通知する
./security-alarm detection
```

### 設定ファイルの確認
```bash
cat ~/.config/security-alarm/config.json
```

## 新機能追加の手順

### 新しいパッケージマネージャーを追加する
1. `internal/pkgmanager/<name>.go` を作成し `PackageManager` interface を実装する
2. `internal/pkgmanager/pkgmanager.go` の `Get()` と `Detect()` に登録する
3. `internal/pkgmanager/pkgmanager_test.go` にテストを追加する

### 新しい webhook タイプを追加する
1. `internal/notify/<type>.go` を作成し送信ロジックを実装する
2. `internal/notify/webhook.go` の `Send()` の switch 文に追加する
3. `internal/notify/<type>_test.go` にテストを追加する

## 設定ファイル形式

```json
{
  "os": "debian",
  "package_manager": "apt",
  "webhook_url": "https://example.com/webhook",
  "webhook_type": "slack"
}
```

`webhook_type` は `slack` / `teams` / `discord` / `generic`（省略時は `generic`）。
