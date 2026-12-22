# CSDC

## 実装と検証

Node.js 22.16以降のES modulesと標準ライブラリを使う。既存の隔離条件を維持する。

- `npm run check` — JavaScriptの構文確認。
- `python3 -m unittest discover -s test -p test_sandbox_sources.py` — 隔離対象sourceの選別確認。
- `python3 test/run_sandbox.py` — digest固定済みのローカルDocker imageで合成試験を一括実行。ネットワーク・実資格情報・実データを使わない。

## 収録範囲と記録

- `src/`・`migrations/` はR0の中央受信・許可・照合、`fleet/`・`fleet/migrations/` はFleet、顧客分離、支援・更新の中央APIと永続化を扱う。
- `contracts/`・`docs/api/` は中央が所有するschema・合成vector・API仕様、`test/` は合成試験と隔離runner。
- 製品Connectorと既存updaterの正本はMCS側。CSDCへ製品sourceを複製せず、[収録境界](docs/decisions/0016-csdc-repository-content-boundary.md)に従う。
- タスク台帳は `Plans.md`、正式文書の入口は `docs/README.md`、設計判断は `docs/decisions/`。
- `.claude/`・`.codex/` などエージェントのランタイム状態はコミットしない。

## エージェント連携

- タブ内はagmsgチーム `csdc`、タブ間は `FLEET` を使う。
