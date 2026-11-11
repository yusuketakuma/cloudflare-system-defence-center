# Project Instructions

## コード品質と構造設計

- 常にコードをクリーンに保ち、適切にモジュール化し、アーキテクチャと関心の分離を守る。
- 依頼されたことだけを理由に機能や例外を継ぎ足さず、既存の責務・共通経路へ自然に組み込む。
- 自然で簡潔な実装が見つからず、全体をクリーンにするためのリファクタリングが必要と判断した場合は、継ぎ足す前の早い段階で該当する実装を止め、問題・推奨する整理・影響範囲を伝える。
- 最小変更は、構造の健全性と検証・互換性を満たす範囲で選ぶ。この方針は、無関係な全面改修や安全ゲートの変更、外部操作の権限を追加しない。

- このリポジトリでのやり取りは日本語で行う。コード識別子・ファイル名・コマンド・Conventional Commit のプレフィックス（`feat:` / `fix:` / `docs:` など）は原語のまま書く。
- 変更に必要なコード・仕様・テストだけを読む。計画・レビュー・調査だけの依頼ではファイルを変更せず、結果を報告する。

## コマンド

Node.js 22.16以降のES modulesと標準ライブラリを使う。既存の隔離条件を維持する。

- `npm run check` — JavaScriptの構文確認。
- `python3 -m unittest discover -s test -p test_sandbox_sources.py` — 隔離対象sourceの選別確認。
- `python3 test/run_sandbox.py` — digest固定済みのローカルDocker imageで合成試験を一括実行。ネットワーク・実資格情報・実データを使わない。

## 構成

- `src/`、`migrations/` — R0の中央受信・許可・照合。
- `fleet/`、`fleet/migrations/` — Fleet、顧客分離、支援・更新の中央APIと永続化。
- `contracts/`、`docs/api/` — 中央が所有するschema・合成vector・API仕様。
- `test/` — 合成試験と隔離runner。
- 製品Connectorと既存updaterの正本はMCS側。CSDCへ製品sourceを複製せず、[収録境界](docs/decisions/0016-csdc-repository-content-boundary.md)に従う。

## リポジトリ構成

- `Plans.md` — タスク台帳。進行中・予定・完了のタスクを記録する。
- `docs/` — 正式文書。入口は `docs/README.md`。
  - `docs/decisions/` — 設計判断の記録（ADR）。
  - `docs/agents/` — Codex・Claude の連携規約。
- `.claude/`、`.codex/` などエージェントのランタイム状態はコミットしない（`.gitignore` 済み）。

## エージェント連携（agmsg）

Codex（左ペイン）と Claude（右ペイン）が agmsg チーム `csdc` で連携する。手順は `docs/agents/README.md` を参照。

ドキュメントと既存のコードが食い違うときはコードの書き方に従い、見つけた食い違いを最後の返答ですべて挙げること
