# Codex・Claude の連携（agmsg）

同じ Herdr タブの Codex（左）と Claude（右）が、agmsg チーム `csdc` で連携する。

## 正本の場所（リポジトリ外）

| 内容 | 場所 |
| --- | --- |
| 共通規約 | `~/.config/herdr/plugins/two-pane-tabs/team-rules.md` |
| チーム固有手順 | `~/.config/herdr/team-state/<タブ>/rules.md` |
| 現在の担当・引継ぎ | `~/.config/herdr/team-state/<タブ>/task.md` |
| 操作 | `python3 ~/.config/herdr/plugins/two-pane-tabs/team.py --kind <codex\|claude> <join\|inbox\|send\|work>` |

## リポジトリ側の約束

- 進行役は1者だけにする。タスクを分担するのは独立した作業だけで、所有ファイルと必須検証を共有する。
- 合意したタスクは `Plans.md` に ID・担当・所有ファイルとあわせて記録する。
- 相手が所有するファイルは編集しない。編集が必要なときは agmsg で依頼する。
- 採用した設計判断は `docs/decisions/` に ADR として残す（agmsg のログは正式な記録ではない）。
- agmsg のメッセージには非機密の要点だけを書く。認証情報・実データ・会話の全文は送らない。
