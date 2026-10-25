# PR-06 実環境受入の進捗

ユーザーの「すべて承認する」により、前回具体化した専用Cloudflare資源と自社dummy Macの受入作業を再開した。承認済み操作の再承認は求めない。実行対象・認証に不足する情報と、操作権限を分けて扱う。

## 当初の準備（2026-10-22）

- 既存OAuthでアカウント1件を確認。Wrangler 4.151.3。既存のWorkers Standardを確認し、新しい有料プランは契約していない。
- 既存D1 7個のメタデータだけを確認し、同名資源がないことと報告上の合計保存量30,367,744 bytesを確認した。既存DBの内容は読んでいない。
- `sdc-fleet-self-test`をAPACに1個作成。IDと対象を `r1-pr06-environment.json` および `fleet/deploy/d1-self-test.jsonc` に固定した。共有DBへのmigrationは行わない。
- Workers、Access application、DNS、Worker Secretsは未作成。利用可能なzone取得は0件、Access organization取得はHTTP 403 / code 10000。Chrome管理画面はログイン待ち。

## 当初の実機条件

Mac側の実測は [事前確認](r1-pr06-mac-preflight.md) に記録した。FileVault無効、専用OSユーザーなしのため、AUTH-02の条件はまだ成立していない。ユーザーへ対象Mac・専用ユーザー・非PHIの代表処理の指定を依頼した。FileVaultの復旧キーをチャットやログに取得せず、管理者操作と保管はユーザー側で行う。

この事前確認中に稼働MCS、OSユーザー、FileVault、既存launchdは変更していない。条件を免除して実機受入成功とは扱わない。

## 費用と未実施

[Workers料金](https://developers.cloudflare.com/workers/platform/pricing/) と [D1料金](https://developers.cloudflare.com/d1/platform/pricing/) を2026-10-22に公式本文で再確認した。D1はクエリ・保存量に基づく課金であり、アプリ内request counterは請求上限ではない。小規模な専用DB準備のみ進め、公開ingressの配備前に費用上限・edge制限を確定する。無料・実請求ゼロとは断定しない。

## Claudeからの引継ぎ（2026-10-23）

ユーザーの「claudeの作業を引き継いで」によりCodexが進行役と未完了工程を引き継いだ。[配備記録](r1-pr06-deploy.md)にある、ユーザー判断によるworkers.dev＋Access、自社MacのFileVault無効・専用ユーザーなしでの限定検証、稼働MCSへの適用を引き継ぐ。同じ操作の承認を聞き直さない。WAFはユーザー判断で保留。

- [実D1検証](r1-pr06-d1-verification.md)のmigration 3本・FK・一括取消・受理時刻参照の成功を再利用。既存データの削除や再初期化は行わなかった。
- 2 Workersと必要なSecretが配備済み。ConsoleはKEKを持たず、ingestは送信専用で命令APIを持たない。現在の値は [環境票](r1-pr06-environment.json) に集約した。
- 配備時変更の独立レビューを1回実施。対象8ファイルはレビュー前後でhash一致。redirectの追従拒否、固定User-Agent、概要/JSTのescaping・既存認可境界を確認した。
- 低優先度1件を修正。MCSだけが停止・不明でも、通信が正常なら概要の「要確認」から外れる問題に、process条件を追加した。runningで対象外、stopped/unknownで対象になる回帰試験を追加した。
- 構文検査成功。固定Node 22.16.0・ネットワークなし・ホスト資格情報を渡さない既存Docker runnerで89件成功、失敗/skipなし。観測スクリプトは完全合成のstdlib単体4件成功。MCSの無変更suiteは再実行していない。
- ConsoleをVersion `4c340f5f-bf07-45e8-a7ad-00f1d9677be9`へ配備。前後とも未認証GETは302で正確なAccess issuerへ転送された。実Access認証済みChromeで概要・登録・一覧・詳細・監査の表示を確認した。390px幅ではbodyの横溢れなし、表は専用領域で横スクロール、Tabで可視focusを確認し、通常の幅へ戻した。登録/停止/失効ボタンはこの確認で送信していない。

稼働MCSは別の既存作業でSDCがcommit `abb0f37b`へ取り込まれていた。確認時HEAD `2464e310029e47308a89709e6017e15a1c63b311`、tracked clean。transport/connector/tick/service contractの4ファイルは隔離候補とhash一致。今回live MCSは編集していない。過去の未commitパッチ用 `git apply -R` を現在のcheckoutへ実行してはならない。

## 24時間観測の引継ぎと残るgate

旧observerの最終記録は10/23 06:13:12 JST、73サンプル、seq 74。全サンプルSDC_ACCEPTED・時計ok・dropped 0・launchd loaded。新observerの初回は06:13:51で、引継ぎ間隔39秒。元CSVは保持し、Claudeが旧observerだけを停止した。

新しい [観測スクリプト](../../test/observe_r1_load.py) は資格情報・患者データを読まず、状態の固定項目とSDCジョブ/プロセスの存在だけを記録する。PPID 1の独立sessionで稼働し、Claudeを閉じても継続する。出力・PID・期限は [観測票](r1-pr06-load.json)。終了予定は **2026-10-24 00:13:05 JST**。

このCSVは通信/状態の継続観測であり、CPU/RSSのp95、FD増加、実通信byte総量を測っていない。以前のCPU 0.11秒/RSS約30MiBは1回だけの測定。接続前の業務基準値もなく、p95悪化≤10%とは判定できない。失効競合・鍵交換中断・offline・撤去の実機確認、費用上限/アラート・edge制限・MFA、FileVault/専用ユーザーも正式受入の残件。

現在のsource hashは [PR06候補](../../fleet/deploy/pr06-candidate-20261023.json) に固定。元のcandidate 2/5とZIPは以前のローカル候補として保持し、現在の配備物と同一とは扱わない。自社検証の通信は稼働中だが、R1 accepted/enabledとMVP readyはfalse。R2以降へ進めない。
