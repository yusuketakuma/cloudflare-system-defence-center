# 本番適用前の阻害台帳

更新: 2026-12-21。**MVP全体または後続実行機能の本番適用は、条件付き承認済みでも該当する必須条件が未完のため行わない。** 例外として、2026-12-21にはユーザー明示に基づき、self-test本番環境へ自社1台のtelemetry受信とConsole表示改善だけを限定適用した。これはpassiveな観測経路の確認であり、MVP全体の本番受入、顧客有効化、支援・更新・防御などの実行系flag有効化ではない。

初回対象は現在の自社Cloudflareアカウントと自社Mac 1台。ユーザーは現在の検証環境を本番に使用すると明示した。既存の `sdc-console.phcs.workers.dev` と `sdc-fleet-ingest.phcs.workers.dev` を再利用し、独自ドメイン選定は今回の前提としない。月額追加費用上限は未指定のため、新しい有料資源・プラン変更は行わない。同じ範囲の配備承認を再度求めず、不足する具体的な設定・実施窓だけを確定する。

機械可読正本は [production-gates.public.json](production-gates.public.json)。`production-gates.json` は実環境識別子を含め得るローカル観測ファイルとして `.gitignore` されており、公開正本へ機密・復元点・未承認の個別識別子を入れない。[実装台帳](implementation-matrix.json)は2026-10-24時点の139要件・69試験シナリオ・24所見・41章のsnapshotであり、後続のR5b/v3自動更新・publisher・MCS client実装を反映しない。現行の有効化判断はこのファイルとJSONを使い、古い台帳の「未実装」表示だけで現行コードを判断しない。未実装、実機未検証、ユーザー判断待ちを区別し、未完事項を新たに発見したバグとは呼ばない。

| ID | 項目 | 状態 | 担当 |
| --- | --- | --- | --- |
| PROD-01 | 初回対象と条件付き配備承認 | confirmed | user/CSDC |
| PROD-02 | 既存hostは確定、費用・請求条件の照合 | pending | user/CSDC |
| PROD-03 | 有効化する能力と現在候補 | pending | CSDC/MCS |
| PROD-04 | 残る製品Runtime接続 | pending | MCS |
| PROD-05 | 後続機能の未実装・未接続 | pending | CSDC/MCS/product owner |
| PROD-06 | Macの正式環境条件 | blocked | user/MCS |
| PROD-07 | 現在のCloudflare認証・公開境界 | pending | user/CSDC |
| PROD-08 | 実DB migrationと現在許可 | pending | CSDC |
| PROD-09 | 用途別鍵の真正配布・失効 | pending | CSDC/MCS/user |
| PROD-10 | 性能・通信量の実測 | pending | CSDC/MCS |
| PROD-11 | 障害・失効・rotation・撤去の実機確認 | pending | CSDC/MCS/user |
| PROD-12 | backup・復旧・rollback | pending | CSDC/MCS/user |
| PROD-13 | 公開前の最終差分と受入票 | pending | CSDC/independent reviewer |
| PROD-14 | R4c-1 型付き資料転送の有効化条件 | blocked | CSDC/MCS/user |
| PROD-15 | R4c-2 設定差分の有効化条件 | blocked | CSDC/MCS/user |

## 2026-11-25 の現行整理

現行CSDC main `bbdafa1` と参照用hermes-mcs main `7398e4454`を基準に再確認した。監査修正・notification adapter・audit integrity・remediation proposal・support evidence pack・integrity sweep・diagnostics beacon・customer dashboard再構築は入っているが、これらは実環境有効化の証拠ではない。全実行系flagは既定OFFであり、真正な秘密・pin・R2/object store・GitHub verification・実D1・実機受入がなければfail-closedになる。

v3自動更新は、中央のdevice/publisher/admin route、artifact chunk store、publication finalize/register、GitHub再照合、rollout/policyの骨格と、MCS側のowner/deps/consent/status/publisher部品まで実装が進んでいる。一方で、MCS側のW14 owner tick起動接続、consent wire factory、RuntimeControllerによる完了後観測、standalone drain、trusted recovery driver、deployment launcher/pycache配線、`contract_digests`の仕様確定が残る。したがって「部品実装済み」と「端末で自動更新がend-to-end実行できる」は別状態である。

初回releaseの判定は次の範囲で分ける。R1自社監視betaは最も近いが運用gateが残る。顧客監視MVPはcustomer dashboard等があっても、CUSTOMER_ENABLED=false・実配送・同意・実DB/Keychain/backup/費用/MFAの受入がない。遠隔支援と自動更新は製品wire/実機経路が未完。R7 WAFとR8 SSH/画面共有は実装が確認できないため、初回releaseの機能として案内してはいけない。

## 現在再利用できる証拠

今回の[中央実装全体レビュー](full-review-20261024.md)では4件を修正し、最終559/559、失敗/skip/cancel 0、125pathの試験前後hash一致を確認した。CodeRabbitは125/125完了。サービス最終レビュー後のSchema/testの2file差分は別担当の読取り確認で問題なし。既知R0制約などの指摘を消去せず、適用段階と有効化条件を分けて記録した。

中央R4bは523/523合成成功・116path固定。その後の[R6 Console追加候補](r6-console-results.json)は537/537・116path固定で、既存共有JSONは不変。MCS所有者はR4a runner/watch 1333件、R4b純契約/署名588件の成功を報告している。いずれも実HTTP・実鍵配布・実再起動の受入へ読み替えない。約24時間・290標本の[最終状態観測](r1-pr06-final-observation.md)は正常だが、性能・全HTTP成功率を測ったものではない。

MCS所有者から後続Wave19の同一生存owner部品2244成功・CodeRabbit14/14、Wave20の登録read部品1518成功・CodeRabbit11/11を受領した。後者の最終独立確認は受信時点で未完、初回基線/callerと因果exit→後継launch証拠、真正provisionは残る。製品全体の実機受入へ昇格しない。

## 2026-12-21 telemetry/Consoleの限定適用

ユーザーがこの会話で本番適用を明示し、全11固定sectionのtelemetry送信有効化とmigration 0043適用も個別に承認したため、branch `feat/telemetry-mcs-interop` の `68249aca4bc4008180604e3cd0361f4305715b8a` をself-test本番環境へ限定適用した。詳細は[限定適用記録](telemetry-console-20261221-deployment.json)を正本とする。

- Worker: `sdc-fleet-ingest` version `b5998219-be2b-490c-816d-84a1000f4566`、`sdc-console` version `5151d0c1-4a5e-49cd-b42e-fa7a1b10183e`。ingest `/health` は200、Consoleの未認証requestはAccess loginへ302。
- D1: `0042_device_telemetry_metrics.sql` と `0043_provision_auto_profile.sql` を追加適用し、0001〜0043まで揃った。0043適用前後の `provision_issuances` / `provision_heads` は0件。backup内容の検査とrollback/復旧実演は未実施。
- 実データ経路: MCS側のtelemetry consentは全11固定sectionでactive。初回は2026-12-21T15:00:10Zに `SDC_TELEMETRY_ACCEPTED`、同日17:59 UTCまでに5件・5 sequenceを中央D1で確認した。患者情報・秘密値・パス・ログ本文を送る境界は変更していない。
- この限定適用は PROD-02〜15 を閉じない。Access/IdP/MFA、費用、FileVault/専用ユーザー、独立レビュー、backup/rollback、性能・障害・復旧の正式受入は残る。実行系flagはONにしていない。

## 2026-12-22 Consoleの限定再配備

ユーザーの承認に基づき、`638f543d3e8bd0032e10c22e462c87edb0b436f9` を `sdc-console` だけへ適用した。migrationとflagの変更はない。Access認証後の実画面は未確認で、PROD-02〜15は閉じない。詳細は[適用記録](console-20261222-deployment.json)を正本とする。

## 進め方

1. 既存所有者を保ち、中央とMCSの未接続部分を実装する。中央R6の閲覧画面はローカル受入済みで、R4c以降の本系列は依存gateを守る。
2. 対象stage・能力・候補hash・設定・復旧方法を固定し、変更箇所の合成試験を節目に一括実行する。既存成功の無変更部分を理由なく再試験しない。
3. 本番対象と分離した非PHI受入条件で、署名・現在許可・失効・障害・性能・復旧を実測する。FileVault/専用user/MFAなど本人管理が必要な条件を具体化する。
4. 確定済みの既存hostで費用条件と全該当gateが揃ったら、受領済みの承認範囲で固定候補を適用し、配備version・疎通・機能別有効化・rollbackを確認する。

全仕様の完成と、ある段階の本番有効化は別に追跡する。未採用の後続機能を初回監視の架空の前提にせず、同梱を理由に未受入のWAF・SSH・画面共有・顧客接続を有効にしない。秘密鍵・復旧key・患者情報はこの台帳へ保存しない。

## 2026-10-24 の対象確定と本人設定

既存検証環境を本番先として選定済み。FileVaultは今回の読取りでもOFFであり、ユーザー依頼の[具体的なMac設定手順](../runbooks/mac-production-preparation.md)を作成した。手順作成と本人の設定完了、MCS担当による実行ユーザー・私有保存の照合は別状態である。

この段落は2026-10-24時点の記録。当時の実D1 migration記録は0001〜0003のみで、中央全体の[最新レビュー](full-review-20261024.md)で修正した候補は未uploadだった。2026-12-21には上記の限定適用で0001〜0043まで揃ったが、正式なrollback/復旧受入は別途必要である。


## 2026-10-24 初回公開設定とERR-01〜07の中央統合

中央ユーザーの追加承認で、初回provisionの個別配布・現在head/鍵ACKと支援CAS、独立同意による固定診断イベント・案件別16KiB資料を接続した。[provision結果](provision-results.json)と[ERR結果](diagnostics-results.json)に固定する。

最終一括は660/660成功、失敗・skip・中断0（既存559＋provision63＋ERR38）。152pathのhashは前後一致し、AGENTSは不変。CodeRabbitは同じ33差分を2回完走、初回4minorを修正。最終minorの一覧60/UTC日制限は運用契約に明記し、native差分で照合した。schemaのrevoke下限、共通error/415、5xx observer、暫定migration読込みのほか、導入後flag戻しと非同期画面拒否も修正した。Console/ingest/Supportのisolated local dry-runと静的検査は成功。合成HTMLの自社/顧客画面をChrome1200pxで確認し、送信操作は行っていない。

実D10014/0015、真正issuer/channel/pinと運用呼出元、独立observer sink、MCSの製品接続・実機・復旧、正式なMac/Access/MFA/費用/性能等の該当gateは未受入。新機能はOFF、本番適用・実鍵発行・追加課金は未実施。[初回導入手順](../runbooks/initial-provision.md)と[Mac準備](../runbooks/mac-production-preparation.md)を使い、合成成功を実環境成功へ昇格しない。

## 2026-10-24 R4c-1 型付き資料転送の中央ローカル実装

[ADR-0013](../decisions/0013-r4c-local-integration.md) に従い、本文の登録表、R4c 専用の署名、本文受信前の宣言hash認証、R2 の create-once store、D1 の2軸状態・operation intent・試行と quota・照合・GC・保持、Console の型付き表示を接続した。[中央結果](r4c-central-results.json)と[部品結果](r4c-storage-results.json)に固定する。

最終一括は763/763成功、失敗・skip・中断0（既存660＋R4c 103）。161path の hash は前後一致し、AGENTS は不変。独立レビュー（部品・中央）の C1/C4/C6 は修正し、red7/green7 で確認した。CodeRabbit は2巡（26/26、28/28）を完走し、指摘は修正済み。最後の承認receipt の修正は、native差分で確認した。承認receipt（承認の保存事実）と転送の available（D1 の CAS 後）と端末の保存receipt は、別の証拠として扱う。

新しい gate PROD-14 は blocked。次がすべて未受入で、`SUPPORT_TRANSFER_ENABLED=false` を維持する：実R2 bucket と課金、実D1 への 0016 適用、専用鍵と真正pinの配布、製品owner の登録と policy の authority CAS、MCS の provider と保存先、Mac 実機。結果が不明な PUT による slot 保持、孤立 object、foreign prefix、100 scope の上限は、自動では解除しない手動対応として [運用手順](../runbooks/r4c-transfer.md) に記載した。本番適用・鍵発行・追加課金は実施していない。

## 2026-10-24 R4c-2 設定差分の中央ローカル実装

[ADR-0014](../decisions/0014-r4c-configuration-local-integration.md) に従い、migration 0017、設定差分の API（端末7経路・管理4経路）、状態管理と保持、Console の読取りモデルとダッシュボード、R4a 診断・R4b 再起動と共通の端末ごとの未解決枠を接続した。[中央結果](r4c-configuration-central-results.json)に固定する。

最終一括は904/904成功（VERIFY4、初回通過）、失敗・skip・中断0。184path の hash は前後一致し、AGENTS は不変。VERIFY4 は、実 Console が `CSRF_SECRET` 以外の秘密を持たないことに合わせ、Console は公開 pins/kid/policy だけで動き、署名の秘密鍵と HMAC KEK は Broker だけが持つよう分離した修正と、R4c-1 の転送承認を「承認で中身を固定し、Broker が poll 時に署名」へ移した修正を含む（各独立レビュー済み、外部レビューは2巡済みのため追加なし）。先行の VERIFY3（894/894）は当時の source の成功として履歴に残す。VERIFY3 の初回は886/894で、R4a の実行許可の確定 SQL が D1 の上限を超える101 bind になっていた件（root が guard を1 bind に束ねて修正）と、Node 22.16 の trigger 発火順に依存した assert 7件を、原因を直して失敗分を確認してから一括を再実行した。独立レビューは REVIEW2（P1・P2を修正）、修正差分、外部レビュー後の補足、D1 上限の修正差分の4回で、CodeRabbit は2巡（各 minor 1件を修正）。Console・ingest・Support の local dry-run と、本物のモジュールによる合成画面（1200／390、reduced-motion、focus）も成功した。

新しい gate PROD-15 は blocked。`SUPPORT_CONFIG_ENABLED=false` を維持する。製品 owner の適用・復帰、owner と端末の登録・policy の authority CAS、専用鍵と真正 pin の配布、実 D1 への 0004〜0017 の適用と退避・復元、R4c-1 の有効化、Mac 実機がすべて未受入。root の読取り確認では、実 D1 は 0001〜0003 のみ（[記録](../../test-results/console-live-preflight-20261024.json)）。現在の Console をこの D1 へ上げると `/health` 以外が失敗する見込みで（[ソース評価](console-deploy-source-assessment.md)）、旧 binary と新 schema の互換は不明、Time Travel の復元は未試験、FileVault は OFF のまま。枠の保持、integrity hold、取消後の復帰要求は自動では解除しない手動対応として [運用手順](../runbooks/r4c-configuration.md) に記録した。

## 2026-10-24 R5a 純契約と署名検証の部品

[R5設計](../design/r5-release-updates.md)の独立レビューの後、R5a の閉じた契約（Trust・Core/Attestation・State・Plan・観測と例外mode・開始阻害）と、検証専用の署名部品（root 2-of-3 の逐次鎖、初回導入の期待digest、attestation 署名）を追加した。[結果](r5a-contract-results.json)に固定する。

最終一括は1014/1014成功（R4c-2 の904に R5a 110件を追加）、失敗・skip・中断0。191path の hash は前後一致し、既存184pathと AGENTS は不変。独立レビュー（WIRE・修正・SIGNATURE・外部修正）と CodeRabbit 2巡（初回 minor 2件を修正、再レビュー0件）を通した。正式runnerの所要は約83秒で、90秒上限に近い。

これは部品の受入で、更新機能は OFF のまま。中央の配布API・耐久な巻戻し防止と current CAS、製品側の git bundle の制限検査と既存Git owner への接続、署名秘密の隔離の実環境、真正なroot配布と鍵ceremony、R5b（承認・適用・runtime確認・canary・復元）、Mac 実機の OpenSSL 検証はすべて未受入。

