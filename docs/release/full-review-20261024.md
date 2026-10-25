# CSDC 実装全体レビューと本番適用判定

日付: 2026-10-24。対象: 現在のCSDC中央実装、自社Cloudflareアカウント・自社Mac1台への条件付き適用。**全体レビューで4件を修正し、最終559/559試験成功。本番適用は実環境の受入条件が残るため保留**。適用先はユーザー指定の現在の検証環境とする。

## 対象と方法

CSDCは端末の状態監視、許可された診断、個別承認付き操作、防御の安全状態を管理する。初回の適用対象は自社1台であり、顧客接続・WAF書込み・遠隔再起動等を同梱だけで有効化しない。

実行コード32 JS、migration 16 SQL、契約31 JSON、試験・runner等を含む120pathと、秘密を含まない配備設定例5pathを固定した。親と独立担当でR0、Fleet認証・顧客分離、R4、R2/R6・画面・配備を分担して入口から保存・応答・取消・保持まで追跡した。CodeRabbitは履歴を含めない隔離snapshotで全125ファイルを対象にした。実際のアカウント設定・認証情報・私有ログ・他リポジトリは送信しない。

実装・合成試験・外部レビュー・実環境確認を別の証拠として扱う。詳細な固定SHA、試験件数、初回失敗と修正確認、coverageは[機械可読結果](full-review-20261024.json)を正本とする。

## 修正した問題

### REV-01: 自社管理者の降格後に閲覧権限で変更を確定できる

- 対象: [Console](../../fleet/console.js)、[回帰試験](../../test/console.test.js)。
- 条件: 有効なownerの要求が認証を通過した後、commit前にauditorへ降格し、同じsubjectのself閲覧grantが残る。
- 修正前: 登録コード発行が201となった。事前owner確認後のcommit条件が一般の閲覧guardだけだった。
- 修正: self経路の現在許可にactive `operator_owner` を明示的に含め、読取り・変更の確定でも再検査する。回帰は403と登録行0件を要求し、既存のmembership取消試験と合わせて確認した。

### REV-02: 再起動要求の同時取得が正常な競合を503にする

- 対象: [再起動操作](../../fleet/support/restarts.js)、[回帰試験](../../test/support-restarts.test.js)。
- 条件: approved状態を読んだ二つのpollが異なるRSA-PSS envelopeを準備し、先行要求がqueuedへ確定する。
- 修正前: 後発がqueuedも許すguardを通り、DBのenvelope不変triggerに拒否され503となった。**既存triggerは上書きを防いでおり、保存済み署名が改ざんされた事実はない。**
- 修正: 読み取ったstate/envelope/accept IDをCAS条件に束縛する。異なるpoll IDの敗者は409・receipt未保存、同じIDなら既存の保存済み応答へ収束する。後続の取得と先行receipt再送が同じ署名を返すことも確認した。

### REV-03: 通知の受付競合が成功集計に隠れる

- 対象: [通知](../../fleet/notifications.js)、[回帰試験](../../test/notifications.test.js)。
- 条件: 通知payloadのDB時刻を取得してから保存する間に秒境界を越え、同時刻を要求するCASが409になる。
- 修正前: 通知が保存されないまま競合を無計上で処理し、`notifications_complete` を返した。
- 修正: 他の保存競合と同じくconflictsへ算入し、`notifications_partial` を返す。送信前の競合なので再送済み扱いにせず、次scanで初回の通知を1件だけ保存・送信することを確認した。走査の公平性は維持し、即時配送を保証しない。

### 設定・説明の整合

Supportの配備例へR4b専用private key・kid・public pin設定とR4a鍵へのfallback禁止を追記した。T27の説明中の `KEY catalog` を `KEV catalog` へ修正した。試験ID、R1/R4のwire、署名用途、DB migrationは変更していない。

### REV-04: inventory Schemaと実装のパッケージ名制約が一致しない

- 対象: [inventory Schema](../../contracts/fleet/inventory.schema.json)、[回帰試験](../../test/inventory.test.js)。
- 修正前: `packages.name` と `lock_discrepancies.name` のSchemaは `a--b` を許すが、既存の中央runtimeは拒否した。新しい回帰でSchema側の誤受理を再現した。
- 修正: 2か所のpatternへ連続ハイフンの拒否を追加し、既存runtimeの受理範囲へ一致させた。小文字英数字、200文字、先頭・末尾の条件は保持。両fieldと境界値を検証した。runtime・既存vector・署名は不変で、R2のSchema digest変更は製品所有者へ通知した。通知はqueuedであり、製品側の受領・反映を完了扱いしない。

## 最終検証

- `python3 test/run_sandbox.py`: Node 22.16.0、通信なし・読取り専用Dockerで **559成功、失敗/skip/cancel 0**。125pathの開始・終了hash一致。runtime用120path treeは `c8b786302c17fb060d86bbd92f77b3e2a9f2ffc0a6332807d401e314f1ad7d75`。
- 各不具合は旧sourceで失敗を確認してから修正。AUTH/POLL/NOTICE/SCHEMAの初回失敗と対象greenを保持し、最終一括へまとめた。試験・assertを弱めていない。
- `npm run check`、Console・Support Broker・ingestのWrangler 4.151.3ローカルdry-runが成功。dry-runは配備ではない。Schema/testだけの後続差分はbundleに影響せず、無変更のbuildを再実行しない。
- CodeRabbitは隔離125pathを2回レビューし、最終は125/125・未レビュー0・exit 0・`review_completed/completed`。最終候補HEADは `f7094f2d0e93c70de1ec5004cf4afe76043fdd3b`。最終サービスレビュー後のREV-04の2file差分は別の担当が読取りで確認し、問題なし。最新の全125path treeは `9597f9d1cac715f67f7530510ffc36f40b370f55feb597d5be5d5bd17976d57f`。サービスが後続2file差分までレビューしたとは扱わない。
- 最終のraw所見6件は、既知R0制約2件、既存R4a契約と矛盾する提案1件、署名前の期限エラー分類2件、修正済みSchema整合1件。指摘0とは報告しない。署名検証前のtyped拒否を401へまとめる既存契約・試験は維持し、未検証payloadの期限情報を根拠に署名不正を別の409へ変換しない。
- 既存AGENTS.md、migration、R1/R4の共有wire/署名vectorは不変。139要件・69シナリオ・24所見・41章の台帳を保持する。

## 残る制限と判定

| 項目 | 現在の根拠・影響 | 本番への扱い |
| --- | --- | --- |
| R0の同一IP再利用・走査100件上限 | IPが主キーで終端行を保持するため同IPの新leaseを作れない。[R0手順](../runbooks/r0-stop.md)に記載済み。履歴を消して回避しない | R0 enforceはOFF。実providerのwrite能力も未受入。再利用を必要とする防御を完成済みとは扱わない |
| 複数installationの顧客停止・保持 | schemaは複数行を保存できるが、tenant全体を変更する停止・保持helperは1 installationを要求して拒否する | 初回self1台には該当しない。複数installationの顧客有効化前にprovision条件と停止scopeの設計を解決する。履歴schemaへの一意制約追加はしない |
| 「破棄」後のmetadata保持範囲 | 診断・再起動の本文と秘密は破棄対象。通知outboxや操作の結合情報等は残る | 顧客契約の削除対象・tombstone/監査保持の合意と照合が必要。未合意の一括削除はしない |
| Access JWKSの可用性 | 要求ごとに取得し、障害・遅延時は503で拒否する | 権限迂回は確認していない。実環境の応答・負荷受入を必要とし、cache導入を自動的な修正にしない |

R4aの案件終了後 `succeeded/result:null` は、既存設計と試験が許可する同じ消費済みreceiptの後着状態報告である。案件を閉じただけで成功へ移す処理とは区別し、不具合候補から除外した。R4bの因果証拠要件をR4aへ追加しない。

## 現在の環境を読取りで確認した結果

- Cloudflare CLI認証と指定アカウントへのアクセスは有効。配備中ingestはversion `20db6ab3-8b1c-4d7e-b8bf-8165ad738710`、Consoleは `4c340f5f-bf07-45e8-a7ad-00f1d9677be9`。今回の修正は未upload。
- 専用D1のmigration記録は0001〜0003のみ。最新中央候補が使う0004〜0013は未適用。現在のDBへ最新bundleだけを上書きしない。
- `fdesetup status` はFileVault OFF。専用OSユーザー、秘密・復旧keyの本人保管、性能・障害・rotation・撤去・backup/復旧の正式受入は完了していない。
- 認証情報を送らないhealth照会はConsole/ingestとも403だった。403だけからAccess、Worker、ネットワークのどの層が拒否したかを断定せず、公開境界の受入は未確認とした。
- ユーザーは現在の検証環境を本番に使用すると明示した。既存 `sdc-console.phcs.workers.dev` と `sdc-fleet-ingest.phcs.workers.dev` を初回対象とし、独自ドメイン選定は今回の前提としない。月額追加費用上限は未指定のため、新しい有料資源・プラン変更は行わない。
- FileVaultと専用OSユーザーについては本人操作用の[具体的な設定手順](../runbooks/mac-production-preparation.md)を用意する。手順作成を設定完了・製品移行完了とは扱わない。

## 適用までの残作業

1. 選定済みの既存hostで初回に有効化する能力と候補を固定し、費用・請求通知・停止条件を照合する。本人がMacの設定手順を実施し、製品担当が実行ユーザーと私有保存を確認する。
2. 退避・復旧を準備し、対象D1で必要なmigrationと現在許可CAS・保持・復元を受け入れる。
3. R1の実性能、障害隔離、鍵交換・失効・撤去・復旧を正式に確認する。R4等を有効化する場合に限り、用途別鍵の真正配布と製品ownerの実接続・実機受入を追加する。
4. 全該当gate通過後、受領済みの承認範囲で固定候補を適用し、実配備version・疎通・rollbackを確認する。

コードのレビュー完了だけでは[本番阻害台帳](production-gates.md)の未完条件を解消しない。FileVault有効化、ユーザー作成、鍵の取扱いを今回のコード修正へ付随して実行しない。

## 未確認の範囲

実Cloudflare/D1での後続migration・障害注入、認証済みブラウザでの最新Access/MFA/edge設定、実Macの性能・復旧・再起動因果証拠、MCS所有の現source全体、未実装のR4c転送/API/R2・R5以降は未受入。過去の約24時間290標本は状態観測であり、これらの代替ではない。
