# ADR-0002: CSDCと製品Connectorのリポジトリ分離

日付: 2026-10-23。状態: ユーザー指示「リポジトリは分離して実装して」に基づく採用。

## 判断と所有範囲

| 対象 | 開発先 | 所有するコード |
| --- | --- | --- |
| システム防御センター | `/Users/yusuke/workspace/csdc` | `src/`、`fleet/`、中央schema、通信契約、管理画面、正式仕様・受入証拠 |
| hermes-mcsのConnector | `/Users/yusuke/workspace/hermes-mcs-sdc` | hermes-mcs内の`adapters/sdc/`と、既存CLI・サービス管理への必要な接続、関連試験 |
| 稼働中のMCS | `/Users/yusuke/.mcs` | 稼働用checkout。開発・合成試験の実行場所にしない |

Connector側はhermes-mcsの独立したローカルcloneを用意した。`.git`とobject管理はCSDC・稼働MCSの双方から独立しており、共有worktreeではない。sourceは既存ローカルMCS、固定baseは`e541b697550d0da52fef027094a841c1139aa3a0`、開発branchは`csdc/r1-acceptance-20261023`。浅いcloneとして必要な現行履歴だけを取得した。外部へのclone/push/公開は行っていない。

## 保持する契約

- 通信の署名・DTO・固定エラーコードと合成vectorで両製品を接続する。中央から医療coreや患者DBを参照せず、秘密・設定・DBをcloneやCSDCへコピーしない。
- Connectorは製品側の既存操作所有者、lock、サービス管理、receiptを再利用する。独立した更新エンジンや汎用schedulerは作らない。
- CSDCの`integrations/hermes-mcs/`は過去のpatch・base・検証の記録として保持する。新しいMCSソースの正本にはしない。
- 以前の`csdc/test-results/hermes-mcs-r1`は旧候補の証拠として保持する。現在の実装先へ上書き適用せず、今回削除・移動しない。
- 各repoのAGENTS/SECURITY、既存・並行変更を維持する。実機への適用とサービス操作は、検証済み差分および現在の明示承認範囲に限定する。

## 検証と段階gate

3つのcheckoutのGit管理ディレクトリが異なること、Connector開発cloneがtracked cleanであること、`.env`・`config.json`・`token_cache.json`・資格情報rootがcloneにないことを確認した。今回、稼働MCSのファイル・設定・サービスは変更していない。

リポジトリの分離はR1受入完了を意味しない。半日の通信観測と性能・安全条件を分けて判定する。R1正式受入前にR2やv2.1のR4支援機能を先行有効化しない。
