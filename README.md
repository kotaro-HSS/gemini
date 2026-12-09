# mac-gemini-mcp

Web版Gemini（`gemini.google.com`）のカスタム接続アプリ（Connected Apps）から、Tailscale Funnel 経由でローカル macOS のファイル・シェルを安全に操作するためのリモート MCP サーバーです。

## 依存パッケージと用途
- `mcp` (v2.x): 公式 MCP Python SDK（Streamable HTTP `/mcp`、ツール定義、ToolAnnotations）
- `starlette` / `uvicorn`: HTTP サーバー、OAuth 2.1 エンドポイント、Host/Origin・Bearer 認証ミドルウェア
- `argon2-cffi`: 認可画面の合言葉ハッシュ化・検証（Argon2id）
- `pydantic`: `config.toml` のバリデーション

---

## 1. セットアップ手順

```bash
cd /Users/matuk/.gemini/antigravity/scratch/mac-gemini-mcp
uv sync --all-groups
cp config.example.toml config.toml
```

### 合言葉の設定
```bash
uv run mac-gemini-mcp -c config.toml set-passphrase
```

### `config.toml` の編集
- `[server]`: `allowed_hosts` と `base_url` に Tailscale Funnel のホスト名（例: `your-mac.your-tailnet.ts.net`）を設定します。
- `[sandbox]`: `allowed_roots` に操作を許可するディレクトリを設定します（空の場合は全拒否）。
- `[mcp]`: 最初は `mode = "read_only"` のまま開始することを推奨します。

### サーバー起動確認（ローカル）
```bash
uv run mac-gemini-mcp -c config.toml serve
```

---

## 2. Tailscale Funnel での公開手順（ユーザー側で実行）

### 前提条件
- Tailscale v1.52 以上推奨
- Tailscale Admin Console で **MagicDNS** と **HTTPS Certificates** が有効であること
- ACL ポリシーで対象ノードに `funnel` 属性が付与されていること
- 公開ポートは `443`, `8443`, `10000` のみ利用可能

### コマンド例
macOS App Store 版の場合、CLI は `/Applications/Tailscale.app/Contents/MacOS/Tailscale` にあります。
```bash
# ローカルの 8443 ポートを HTTPS (443) で公開
tailscale funnel --https=443 8443

# 状態確認
tailscale funnel status

# 停止する場合
tailscale funnel --https=443 off
```

---

## 3. launchd による常駐化手順（ユーザー側で実行）

1. `launchd/com.user.mac-gemini-mcp.plist.example` をコピーして `YOUR_USER` を書き換えます。
2. `~/Library/LaunchAgents/com.user.mac-gemini-mcp.plist` に配置します。
3. 登録・起動します：
```bash
launchctl load ~/Library/LaunchAgents/com.user.mac-gemini-mcp.plist
```

---

## 4. Web版 Gemini への登録と確認項目リスト

1. `gemini.google.com` → 設定 → **Connected Apps（拡張機能）** → カスタムアプリを追加。
2. MCP サーバー URL に `https://<your-machine>.<your-tailnet>.ts.net/mcp` を入力。
3. **初回接続時の `redirect_uri` 確認**:
   - 初回は `allowed_redirect_uris` が空のため認可が拒否されます。
   - サーバーログ / `logs/audit.log` に出力された `redirect_uri` を確認し、正当な Gemini の URL であることを確認した上で `config.toml` の `allowed_redirect_uris` に追記してサーバーを再起動してください。
4. **確認項目リスト**:
   - [ ] 認可画面に合言葉入力フォームが表示され、CSP エラーが出ないか（Chrome / Safari）
   - [ ] 合言葉入力後、`location.assign()` で Gemini 側へ正常にリダイレクトされるか
   - [ ] `list_directory` / `read_file` 等のツールが Gemini から呼び出せるか

---

## 5. セキュリティ上の注意点・既知の制限
- **実機 Gemini との接続は未検証**: 実機の `gemini.google.com` が送信する `redirect_uri` や認可フローの挙動は未確認です。
- **ブラウザでの CSP 挙動**: `form-action 'none'` + `fetch()` + `location.assign()` は統合テストで検証済みですが、実ブラウザ（Chrome/Safari）での目視確認は未実施です。
- `shell.allow_all = true` は任意のコマンド実行を許可するため、原則無効のまま `allowed_commands` で運用してください。
