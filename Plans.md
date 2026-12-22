# Plans

## 目的と範囲

ユーザー指定の[実装着手仕様 v2.0](docs/specs/implementation-v2.0.md)と[追加仕様 v2.1](docs/specs/remote-support-v2.1.md)を実装する。2026-10-23の明示受入に基づき既存テストを開発継続の合格とし、R2以降へ進む。[ADR-0003](docs/decisions/0003-user-test-acceptance.md)に証拠と有効化境界を記録する。

元ZIP・付属契約は未提供。ユーザーの「あなたが作ってください」に基づき新規実装する。原本と同一・旧11試験再現・旧API互換性は未確認のまま明示し、過去の成功を捏造しない。

## 進行中

2026-11-25のR7中央縦切り: migration 0006でtenant/asset/environment/list/IP scope、asset registry、browser-only ingest、pilot gate、shared-host停止、誤検知停止/再開条件、反映別statusを合成実装した。`test/r7-waf.test.js` 18件と全Node suiteを確認。実asset登録・実route分類・実Cloudflare/edge・独立scheduler・顧客reviewは未受入のまま[実装台帳](docs/release/implementation-matrix.md)と[結果](docs/release/r7-waf-synthetic-results.json)で追跡する。

2026-10-24の新指示：**全該当阻害を解消してから現在の自社Cloudflare＋自社Mac1台へ本番適用**。条件付き配備承認は受領済み。ドメイン/月額追加費用上限はユーザーが後決めとし、依存しない実装・検証を継続する。[ADR-0010](docs/decisions/0010-conditional-production-acceptance.md)、[本番阻害台帳](docs/release/production-gates.md)を正本にし、未測定や検証時の逸脱を本番合格へ置き換えない。

現在は**R4b中央API・DB・個別変更同意・現在許可CASを接続し、523件の合成成功**を[固定結果](docs/release/r4b-central-results.json)に記録した。R4a製品runner/watchはMCS所有者の固定候補43f624b1で1333件成功との報告を受領済み。次は分離MCSのR4b既存Runtime接続。実HTTP相互接続・実機受入・配備・顧客有効化は未完了。R3の旧結果は履歴として保持する。中央234件・Connector416件が成功（失敗/skip各0）、最終sourceの53path/25path hash一致を[最終結果](docs/release/r3-results.json)に記録した。R3のソフトウェア完了と実運用の受入は別であり、実環境受入・顧客有効化はfalse。

R6 Consoleの独立実装を完了し、追加14件を含め一括537/537（fail/skip 0）、116path固定を[結果票](docs/release/r6-console-results.json)へ保存した。既存共有JSONは不変。CodeRabbit最終3/3指摘0、Chrome合成表示の通常幅/390pxとキー操作を確認。製品outbox・実配置・有効化は未完。

中央API・共通契約・vectorはCSDC/Codexが継続所有する。製品側のConnector・storage・CLI・tests・serviceは同じHerdrのMCS/Codexへ引継ぎ受領済みで、`~/.mcs-wt/v1.1.0` の所有者が実装する。独立clone `/Users/yusuke/workspace/hermes-mcs-sdc` は416件の候補として凍結し、CSDCから並行編集しない。以下のPR06観測・旧候補は履歴として保持する。

2026-10-23: ユーザー指示によりClaudeからCodexへPR06を引継ぎ。専用D1・2 Workers・Access・自社Macの定期送信が稼働中。配備時の変更を独立レビューし、概要のMCS停止検知を修正。89合成pass。24時間の継続観測は独立sessionへ移管し、[最終結果](docs/release/r1-pr06-final-observation.md)を約24時間・290標本で固定。固定項目の異常は観測されず、exit codeは不明・性能は未測定。詳細は [PR06引継ぎ結果](docs/release/r1-pr06-results.md)。

FileVault無効/専用ユーザーなし、workers.dev等はユーザー判断で記録した検証上の逸脱。CPU/RSS/FD・業務p95・実機のoffline/鍵交換/撤去などが未受入。R1正式受入とMVP readyはfalse、R0 enforceもOFF。WAFはユーザー判断で保留。

半日時点の実測: [中間結果](docs/release/r1-pr06-midpoint.md)では13時間50分・168標本、sequence 5→163で通信継続に異常を観測していない。現在版のConnectorは分離した開発cloneで関連90件成功。性能指標はCSVの測定対象外で、測定中にMCS/Pythonの版も変わっている。元の測定結果を保持し、ユーザーの明示判断で後続の開発へ進む。未測定を実測済みへ変えない。

リポジトリ分離: 中央は`/Users/yusuke/workspace/csdc`。R2/R3を開発した独立clone `/Users/yusuke/workspace/hermes-mcs-sdc`（base `e541b697`、branch `csdc/r1-acceptance-20261023`）は最終候補として保持する。[ADR-0002](docs/decisions/0002-repository-separation.md)の分離境界を維持し、製品側の以後の編集は上記MCS所有者へ引き継ぐ。

以下の担当表はPR06より前のローカル段階の完了記録。

R2/R3ではCodexが全体進行・中央integrationを所有し、独立ファイルを内部担当へ分担した。現在の製品側所有はMCS/Codex、中央側はCSDC/Codexであり、同じファイルを並行編集しない。


| ID | 担当・所有 | 作業・受入 |
| --- | --- | --- |
| CSDC-R1-CLOUD | Codex: `fleet/`、Fleet契約・合成試験 | primary CAS、登録/失効/鍵交換、Access管理4画面。87合成pass、独立レビューとOracle助言反映・差分確認完了 |
| CSDC-R1-MCS-RECON | Claude: `docs/design/mcs-integration-assessment.md` | 読取り調査完了。MCS HEAD e8851aad、live checkoutは変更しない |
| CSDC-R1-MCS-IMPLEMENT | Codex: 隔離MCS worktree、`integrations/hermes-mcs/` | stdlib adapter/CLI/既存service接続、無効既定、秘密保護。77関連pass、ruff/10gates/mine/readme/patch check成功 |
| CSDC-R1-CLOUD-REVIEW / MCS-REVIEW | Claude: 読取り専用 | 固定候補を1回ずつ独立レビュー。実装完了後開始 |
| CSDC-R1-CLOUD-VERIFY / MCS-VERIFY | Codex: `docs/release/*-results.json` | 必須試験と候補hashを照合。実環境は別承認のまま |


## 実装順と必須検証

1. **PR-00相当**: 新規基線を固定。完全合成の互換契約試験と安全回帰6件を作成。外部通信禁止。原ZIP由来の旧11件とは区別する。
2. **PR-01相当**: R0の主DBによる許可/CAS、送信意図、結果不明、payload衝突、取消競合を実装。
3. **PR-02相当**: R0の独立解除、ADD/DELETE receipt、ownership/IP/pagination、遅延ADD、migration、停止runbook。全R0試験と作成者以外のレビューで段階gateを判定。enforceはOFF。
4. **PR-03相当**: R0受入後、Fleet専用schemaと登録/失効/鍵交換・固定DTOの拒否試験。命令APIなし。
5. **PR-04相当**: stdlib Connector、専用lock/spool/秘密、既存hermes-mcs責務との接続。実checkoutの指示/SECURITYを先に読む。
6. **PR-05相当**: Access JWT/role管理画面、登録/一覧/詳細/監査、CSRF/XSS/IDOR否定試験。
7. **PR-06**: 承認済み検証Cloudflareと自社Mac1台での実機受入。実配備/クラウド作成/費用/権限は具体化後の別承認。24時間負荷を合成成功で代替しない。
8. **R2**: 公開packageだけの実行環境棚卸し、OSV照会とKEVの固定経路、部分取得時のfinding保持、出典・鮮度・影響軸の表示。R1 heartbeat契約は維持する。
9. **R3**: 動的tenant/role/grant、Keychain、保持・撤去、復元quarantine、共有global quotaと通知をローカル実装・合成検証済み。運用条件は[準備状況](docs/release/readiness.md)で継続追跡する。
10. **R4a〜R8およびR4c**: [実装台帳](docs/release/implementation-matrix.md)の139要件・51＋18シナリオを維持し、依存順に実装する。R4aは[支援契約設計](docs/design/r4-support-contract.md)から機械可読契約・code・合成試験を作る段階。R4cのartifact/R2全経路分離を先に完了したとは扱わない。

## 完了・証拠

実装、合成試験、独立レビュー、実環境受入、顧客有効化を別に管理する。[出典台帳](docs/release/source-inventory.json)、[準備状況](docs/release/readiness.md)、[受入対応表](docs/release/acceptance-map.md)を参照する。

テストは実装の節目でまとめて実行する。開発途中は構文検査と必要な最小再現に限る。既存・並行変更と `AGENTS.md` は保持する。PR06の専用検証配備は明示承認済み。commit/push/公開や範囲外の配備を追加しない。

### R0 の担当

- CSDC-R0-IMPLEMENT: Codex、`src/`・`migrations/`・`test/`・`contracts/`・package/README/設計/runbook。実装と合成49件成功、内容hash固定。
- CSDC-R0-REVIEW: Claude、固定候補の読取り専用レビュー。必須、実装作成者から独立。
- CSDC-R0-VERIFY: Codex、`docs/release/r0-results.json`、同じ候補の成功証拠を再利用し受入項目を照合。
- CSDC-R0-EVIDENCE: Codex、`evidence/`、出典/原仕様hash/候補hash/実行条件/未受入を保全。

## 段階完了

- R0: 新規基線の安全実装、55合成pass、初回/差分の独立レビュー、証拠照合を完了。`evidence/r0-candidate-2.json` が固定候補。歴史的互換性と実APIは未検証、R0の本番書込は未有効化。

- R1ローカル旧候補: Cloud 87pass + Mac関連77pass、独立レビュー指摘を修正・検証。元ZIPとhashはこの時点の履歴として保持。
- PR06: Cloud89pass・観測tool4pass・現行Connector関連90passをユーザーが開発継続のために受入。24時間観測と運用条件の未確認は[準備状況](docs/release/readiness.md)で保持し、R2実装を進める。顧客有効化は未実施。

- R2ローカル実装: 公開inventoryのCLI/定期採取・別枠送信、中央分割受信/hash/CAS、OSV/KEV取得・finding照合・Consoleを両repoで実装。中央137件、Connector関連162件成功、ruff/10gates/mine/生成文書検査成功。読取りレビューの中3件とwire/backoffの統合不整合を修正。証拠[結果](docs/release/r2-results.json)は履歴保持し、R3最終結果で公開版suffix拒否と共有quotaの修正も確認した。実feed/追加配備/顧客有効化は未実施。
- R3ローカル機能: 現tenant/device/environment/grantを同一SELECT/CASで照合。Keychain marker v2のroot/endpoint束縛、破損JSONの副作用前拒否、公開versionの採取/lock/cache/受信/照会/表示/export拒否、保持・停止・解除unknown・復元隔離、通知の6h/max3/未達と受付の区別を実装。[中央234件・Connector416件の結果](docs/release/r3-results.json)、npm check・ruff・10gates・生成/差分検査を固定した。
- R3の独立確認: MCS nativeレビューのmarker copy/private-versionの2所見を修正し416件成功。CodeRabbit初回minor1修正→再0は後のnative修正より前の候補で、新deltaの独立green receiptは未着。第三者セキュリティ監査の完了とは呼ばない。
- 残る運用gate: 実D1 migration 0004以降、実Keychain lock/reboot/ユーザー切替/移行、実顧客同意・公開、実通知delivery、独立backup復旧のRPO/RTO、費用・platform log・MFAは未受入。OPS-RECOVERYは[runbook](docs/runbooks/r3-customer-lifecycle.md)記述まで。診断7日保持はR4 table追加時に実装する。R0 enforce OFF・R1正式受入falseを維持する。

## R4aの中央実装区切り

- 案件・顧客同意・担当grant、Broker専有署名、単一grant消費CAS、再送・取消・unknown、診断7日保持を実装。R1 heartbeatは不変。
- 中央344成功、88path hash一致。Broker/ConsoleのWrangler 4.151.3 dry-run buildも成功。実uploadはなし。
- 生成時刻generated_atと元観測observed_at(null可)を分離し、source不明を成功へ補わない。登録pending期限をDB正本へ固定。
- 製品側の後続実装はMCS所有者。R4b/R4c/R5〜R8は未完了で、依存するgateを満たしてから機能を追加する。

初回local consentのtrusted scopeは、専用purposeの閉じた署名previewと保存済みlocal receiptのacceptanceへ固定し、中央344件で検証した。MCS所有者が新digestを受領・製品接続中。旧298件のcore候補は履歴として保持する。

- R4a bootstrap区切り: preview/端末同意receipt登録/個別approval返却/device_epoch必須/本文なしstatusを中央実装。344/344、88path固定、local dry-run2本成功。MCSへ重要連絡cc8909f76ef2469eab0977a8560a3e03で正本8digestと阻害判断を共有。製品runner/interop/実機pin・配備・顧客有効化は未完。既存298 coreは履歴として保存。

- 検証対象の校正: 生成bundleとtool cacheをsandboxから除外し、harness source込み88path tree e1c6f270b2dacdb5db11dd27ed88aacd6635f94a2190483635937f3f7824dd69へ再固定。Node344/344、Python source選択1/1、前後の対象集合/hash一致。公開契約とapplication sourceは不変。旧89path票も履歴保持。

- R4bの契約準備: [接続契約](docs/design/r4b-restart-contract.md)。MCS ownerの静的事実225f8138（packet SHA06147648）を受領し、32桁UUIDv4のruntime世代、秒→ms射影、未来を許さない15秒鮮度、実drain副作用と既存supervisorを整理。対象計画/現在owner観測の純検査14件を[結果](docs/release/r4b-contract-results.json)へ固定。service登録・個別変更同意・owner一回開始/因果receiptは未接続。R4a相互接続・実機・配備のgateを維持。

- R4c-1の契約準備: manifest/transferの独立registration・完全scope・size/7日期限・固定ID/hash/方向・最大4試行・terminal復活拒否を純検査16件で固定。[追加30件＋既存344件の一括374成功](docs/release/r4c-contract-results.json)、失敗/skip0、94path tree a75e9b2e7cd13bbefcf035e83a1f36c56598edfd6966ede783206343b4bb6369 前後一致。本文DTO/認証API/D1/R2/quota/照合削除は未実装。[ADR-0006](docs/decisions/0006-support-contract-preparation.md)に従い、機能接続・受入の順序を変えない。

- MCS側のR4a進捗: 所有者d71c730eがpreview/validator/projection/local state/OS cryptoの対象682合格を報告（親の中央374とは別集計）。専用7POST transport・runtime runner・人の同意CLI・最終独立結果・実機pin/有効化は未完。

## R4a回復・R6中央componentの追加区切り

- MCSのadmit ACK不明後の回復gapに対応し、保存済みadmitと正確なACKを持つ既知pregrantへの本文なしstatusを追加。全15件（追加7件）、現在資格・scope・commit競合を検証。[結果](docs/release/r4a-pregrant-status-results.json)。field/型/署名vectorは不変、control schema/OpenAPI説明digest更新。nullだけでは未開始とせず、local永続未開始証拠と中央canceled/expiredを照合する。
- ZAITAKU所有者のsource factsに基づき、R6の中央観測専用Worker・登録asset/producer・専用HMAC・明示閲覧grant・quota・保持を実装。[46件の結果](docs/release/r6-central-results.json)、[ADR-0007](docs/decisions/0007-independent-web-observer.md)。製品outbox・実配置・Console UI・実環境受入は未完。製品repoは変更せず、R0/R1/WAFへ接続しない。
- 上記と既存をまとめて427/427、失敗・skip 0。Node22.16固定offline Docker、102path前後hash一致、既存AGENTS不変、npm checkとWrangler4.151.3のR6 local dry-run成功。追加配備・実資格登録・顧客有効化なし。旧344/374証拠は保持。
- MCS Wave9はowner報告1033合格・19path・CR1所見0、独立所見修正済み。durable receipt/単一alive owner/runner/provider/report接続中で、実機pin/初期provisionは別gate。CSDCから製品WTを編集しない。

## R4bの新wire component（合成検証済み）

[個別変更wire候補](docs/design/r4b-restart-wire.md)と[ADR-0008](docs/decisions/0008-restart-wire-preparation.md)で、確認したpreview payload hash/個別local receipt hashを非循環に結び、新署名3用途・登録service/revision・因果launch/ready結果を独立実装した。新38件を含む一括465/465が固定offline環境で成功し、失敗・skip 0、109pathの前後hash一致。[結果票](docs/release/r4b-wire-results.json)に初回のassert/fixture修正と最終証拠を保存した。MCSのhotfix試験終了後に通常slotを取得し、終了後返却済み。既存R4a JSON/routes/codecと製品repoは未編集。

v1の最終grantは既存Runtimeの同一生存continuationが取得する。foreground grantのmailbox移譲は含めない。native仕事の実寿命/同期admission・update入口の短いCAS・実終了/因果witnessは製品ownerの未完条件で、ID/構文だけで証明しない。中央API/DB/current-guard/Console/保持と実機・配備は未接続。


## R4b中央API・DBの接続区切り

専用8 device POST・self/customer各5 admin POST、migration 0013、登録service、個別変更preview/accept、現在許可CAS、診断と共有する未解決枠、metadata status、結果7日保持を接続した。新規58件（API16・DB13・中央統合29）を既存465件とまとめ、523/523、失敗・skip 0。[固定結果](docs/release/r4b-central-results.json)と[ADR-0009](docs/decisions/0009-restart-central-integration.md)に記録する。

初回26件の拒否は読取り認可SQLの現在時刻展開漏れ。共通処理1行を修正し、失敗26件→最終一括の順で確認した。認可条件・旧共有JSON・既存AGENTSは変更していない。116pathの前後hash一致、syntax、sandbox対象選択、Broker/Console dry-runも成功。テスト枠は返却済み。

MCSのR4a固定受入（43f624b1、1333合成成功、CodeRabbit20/20・指摘0）は所有者報告として別記録。R4bの製品Runtime、native/update admission、SPENTから同一生存継続での一回開始、因果receiptはMCS側の接続対象。実HTTP/実鍵/Mac/D1受入、0013の実適用、配備・有効化はこの区切りに含めない。

## 本番準備の現在作業

- PR06の[約24時間の最終状態観測](docs/release/r1-pr06-final-observation.md)を290標本・原CSV hashで固定。状態異常0、正式性能/障害/復旧受入は残る。observerの新規起動・サービス変更なし。
- 中央R4bは固定packet97a68f57をMCSが受領済み。既存所有分担でRuntime接続の具体的な阻害を照会、製品repoは並行編集しない。
- 独立した既存残件WEB-OBSERVEのConsole閲覧画面は[中央537件の合成検証](docs/release/r6-console-results.json)と限定画面確認を完了。専用web.read/current-guard/保持/quotaを再利用し、実asset登録・配備は未実施。
- 本番阻害台帳は139要件・69シナリオ・24所見を保持。FileVaultは現在もOFF。本番host/費用・本人設定・実施窓が必要な項目とコードの未接続を分け、stage別に受け入れる。

## R4b 初回登録基線の補完

MCSの初回inspectionに必要な真正 `service_revision` の供給を、[独立した追加1 POST](docs/design/r4b-registration-read.md)で具体化した。既知案件・保存済みlocal receipt、現在の鍵/claim/全scope/世代・登録をcommitでも検査し、成功取得60回/device/UTC日の専用枠を使用する。旧R4a/R4b JSON・旧OpenAPI・expected15と通常heartbeat予算は維持する。

[結果票](docs/release/r4b-registration-results.json)に固定候補の検証を記録する。中央source/機械契約はCSDC、製品callerと耐久保存・planning同意・Runtime接続はMCSが所有。登録の取得を実行許可へ昇格せず、真正origin/pin運用配布、実HTTP/D1/Mac、顧客・本番有効化のgateを保持する。当時はERR追加範囲の回答待ちで、実装しなかった。後述の中央ユーザー追加承認で別件として着手した。

中央最終555/555、失敗・skip 0、120path前後hash一致。追加は契約8件・runtime10件。初回は親が追加したfixtureの不正UPDATEが既存DB保護に拒否され1件失敗し、正常APIでの登録期限到達とimmutable改変拒否を分けて修正した。実装・DDLの変更やassert緩和はなく、失敗選択35/35後に最終一括を実施。CodeRabbitは最終9/9・指摘0、syntax・対象選択・Broker dry-runも成功。テスト枠は返却済み。

## 2026-10-24 中央実装全体レビューと本番先の確定

ユーザーの「全体レビューして問題なければ本番適用」に対応し、32実行JS・16migration・31契約JSONと試験等120path、非機密の設定例5pathを固定した。[全体結果](docs/release/full-review-20261024.md)に、self owner降格後commit、R4b poll競合分類、通知競合集計、inventory Schema整合の4件を修正して記録する。旧sourceで失敗を再現し、対象確認後の最終一括は559/559・失敗/skip/cancel 0。125pathの前後hash一致、runtime tree `c8b786302c17fb060d86bbd92f77b3e2a9f2ffc0a6332807d401e314f1ad7d75`。

CodeRabbitは全125/125を2回レビューし、最終exit0/completed。最終サービス後のSchema/test 2fileは別担当が読取り確認し問題なし。raw最終6所見は既知R0制約2、既存R4a契約と衝突する提案1、署名前の期限分類2、修正したSchema1として全件判定した。AGENTS、migration、R1/R4 wire/vector、139要件/69シナリオ/24所見/41章は保持。テスト枠は返却済み。

ユーザーは**既存の自社workers.dev検証環境を本番先に指定**。独自domain選定は今回の前提とせず、未指定の追加費用から新しい課金資源・プラン変更を承認済みとはしない。本人依頼の[Mac設定手順](docs/runbooks/mac-production-preparation.md)を作成したが、FileVaultは読取り確認でOFF、専用ユーザー/製品移行は未完。実D1は0001〜0003のみ、最新候補のuploadは未実施。性能・障害・rotation・撤去・backup/復旧等の正式受入が残り、本番適用は保留する。

MCS Wave19の同alive部品2244成功、Wave20 read部品1518成功は所有者報告として受領。初回基線/caller・因果receipt・真正origin/pin/provisionの未完を保持し、中央から製品repoは変更しない。R2 Schema digest変更は限定通知し、真正配布の未実装/所有/採用条件は同じサーバーのMCS担当へ一通で回答した。R4c以降やERR追加範囲を今回のレビューに混ぜて有効化しない。


## 2026-10-24 初回provision・ERR追加承認の受入区切り

- 中央ユーザーがERR-01〜07追加実装を明示承認。R1のDTO/予算、旧R4wire、既存139要件を保持して独立機能を統合。製品repoはMCS所有のまま。
- [provision結果](docs/release/provision-results.json): 認証済Consoleの個別配布、enrollment/root/用途/世代、immutable ACK/失効、現在authorityの支援CAS、flag戻し競合、期限・quota。
- [ERR結果](docs/release/diagnostics-results.json): 別同意、固定DTO、同ID同bytesreceipt/metadata照合、案件別digest/size承認、閲覧監査・7日/180日保持・停止/承認済削除・quarantine。observerは期限付き注入まで、実sink未設定。
- 最終660/660、失敗/skip/cancel0。追加はprovision63＋ERR38。152path前後一致、AGENTS不変。CR2巡33/33 completed、初回4minor修正、最終一覧quotaのminorは契約明記・native照合。syntax/source-selectionと3Workerのlocal dry-run成功。
- 実配布/実鍵/MCS caller/実D1/Mac/復旧/顧客有効化は未受入、配備・課金変更なし。新機能OFFと全該当本番gateを維持し、[初回導入手順](docs/runbooks/initial-provision.md)へ残条件を明記。

## 2026-10-24 R4c-1 中央ローカル実装（進行中・Claudeが一時進行役）

- Codexからの引継ぎにより、Claudeが一時進行役（task.md に記録）。範囲は ADR-0003 の内側の R4c-1 だけで、実R2 bucket・配備・鍵の発行・課金・顧客での有効化・製品repoは含めない。
- [ADR-0013](docs/decisions/0013-r4c-local-integration.md) で次を固定した：本文の静的登録表、R4c 専用の署名family、本文受信前の宣言hashの認証、再利用しない乱数key（fenceなし）、2軸の状態と operation intent、不明な writer の保持、deleted の確定条件、復元時に閉じたまま扱うこと。Oracle（匿名、files 0）の結論と一致。
- 分担：DESIGN/PAYLOAD は Claude、OBJECT（transfer-store）は Codex、WIRE/CENTRAL は DESIGN の後に割り当てる。COMPONENT/CENTRAL の独立 review と VERIFY は必須。
- 基線は 660/660（152path tree `cf7a78f2…`）。新しい部品は節目の一括で検証し、準備の段階を R4c-1 全体の受入とは扱わない。

### R4c-1 中央ローカル実装の区切り（2026-10-24）

- 部品（PAYLOAD/OBJECT/WIRE）と中央（API・D1 0016・R2 store・照合/GC/保持・Console）を接続した。最終一括は 763/763（失敗・skip 0）、161path tree `ffd79da4…` が前後一致。[中央結果](docs/release/r4c-central-results.json)・[部品結果](docs/release/r4c-storage-results.json)。
- 独立レビュー：OBJECT は Claude、中央は Claude（C1/C4/C6 修正、C5 撤回）、PAYLOAD は Codex。CodeRabbit は2巡で終了。
- 未完：MCS の provider/保存先と Connector、実R2/D1、専用鍵とpin配布、登録owner、実機、費用、顧客での有効化（PROD-14）。R4c-2、R5〜R8 は未実装。

## 2026-10-24 R4c-2 設定差分（設計を確定）

- [ADR-0014](docs/decisions/0014-r4c-configuration-local-integration.md) と [設計](docs/design/r4c-configuration.md) を、root の必須 DESIGN-REVIEW（CLARIFY・DEADLINE の修正を含む）で受け入れた。[設計の検証結果](docs/release/r4c-configuration-design-results.json)。
- 次は CONTRACT：WIRE（Claude）と SIGNATURE（root）、それぞれの独立 review、CONTRACT-VERIFY。runtime の API・DDL・配備にはまだ着手しない。MCS の support-poll owner に関する事実の照会は回答待ち。

### R4c-2 契約部品の区切り（2026-10-24）

- config wire（閉じた intent / approval / preview / 端末の同意receipt / 受付ACK / admission / grant / report / terminal writer / outcome、承認chainの照合）と、専用の PS256 署名 family を固定した。最終一括は 793/793（失敗・skip 0、+30）、169path の hash が前後一致。[契約結果](docs/release/r4c-configuration-contract-results.json)。
- review：root（DESIGN / WIRE）と Claude（WIRE-FIX / SIGNATURE）、CodeRabbit は2巡。次は R4c-2 CENTRAL（0017・API・Console・未解決枠）。MCS の owner に関する事実、登録、pin の配布、製品側の適用・復帰は未受入。

### R4c-2 中央の区切り（2026-10-24）

- 中央 API（端末7経路・管理4経路）、migration 0017、状態管理・保持、Console の読取りモデルとダッシュボード、R4a/R4b と共通の未解決枠を接続した。最終一括は 894/894（失敗・skip・中断 0）、184path tree `645a5daa…` が前後一致、AGENTS 不変。[中央結果](docs/release/r4c-configuration-central-results.json)・[運用手順](docs/runbooks/r4c-configuration.md)。
- 初回 886/894 は、R4a 実行許可の確定 SQL が D1 上限を超える 101 bind（root が guard を1 bind に束ねて修正）と、Node 22.16 の trigger 順に依存した assert 7件。原因修正・失敗分の確認後に一括を再実行した。3 Worker の local dry-run と、本物のモジュールによる合成画面（1200／390、reduced-motion、focus）も成功。
- review：Claude（REVIEW2・修正差分・補足・D1 上限差分）、root（UX・読取りモデル・MACHINE-FIX）、CodeRabbit は2巡。新 gate PROD-15 は blocked で、`SUPPORT_CONFIG_ENABLED=false` を維持。
- VERIFY4（2026-10-24）：実 Console の秘密が `CSRF_SECRET` だけである配備前照合から、Console は公開 pins/kid/policy のみ・署名 private と HMAC KEK は Broker のみへ分離し、R4c-1 転送承認は中身の固定だけにして Broker が poll 時に署名する形へ修正した。最終一括 904/904（初回通過）、184path tree `013ff2f9…` 前後一致、3 build・公開設定だけの Console による合成画面も成功。VERIFY3 の 894 は履歴。
- 未完：製品 owner の適用・復帰、owner/端末の登録と真正 pin、実 D1（現 0001〜0003）への 0004〜0017 適用と退避・復元、旧 binary 互換（不明）、Time Travel 復元（未試験）、FileVault（OFF）、実機・顧客での有効化。390px の端末表の列の折り返しは後続の UI 改善候補。R5〜R8 は未実装。

- 2026-10-24 R4c-2中央ローカルをroot集約受入：904/904・184path tree `013ff2f9…`、3 Worker dry-run、public-only Consoleで設定提案/承認/適用後復帰待ちの有効化合成UI（1200/390）。[受入票](docs/release/r4c-configuration-central-results.json)。共有枠未取得の手順逸脱は保持し、MCS回答では該当時間帯の新しいtimeout/OOM等は未観測（host無影響保証ではない）。再suiteなし。R5は別文書の設計中・実装前で、製品owner/実D1R2/pin/Mac/本番gateは未受入。

## 2026-10-24 R5a 純契約と署名検証

- 2026-10-25、同タブユーザーの「R5a中央を進めて」により中央読取り配布・耐久anti-rollback/current CASを再開。`CSDC-R5A-CENTRAL-DESIGN-20261025` はClaudeが新 `docs/design/r5a-central-layout.md` を所有し、必須 `CSDC-R5A-CENTRAL-DESIGN-REVIEW-20261025` はCodexの独立レビューとする。設計受入後に実装の正確な所有範囲と必須検証を登録する。R5b・署名API・製品repo・実鍵・D1実適用・配備は範囲外、顧客更新OFFを維持する。
- 初回設計レビューは修正要（R5C-1〜6）。本文上限、復元とquarantine、commit時鮮度、DBの逐次更新、冪等再送の現在認可、端末stateを作らない中央binding検査の整合を修正する。必須 `CSDC-R5A-CENTRAL-DESIGN-FIX-20261025` と `CSDC-R5A-CENTRAL-DESIGN-FIX-REVIEW-20261025` を登録済み。所見は `test-results/r5a-central-design/review.json`。設計受入前のコード・migration・試験追加は行わない。
- 修正後の設計 `2ff02fe8…` を独立受入（`test-results/r5a-central-design/acceptance.json`）。最大32段のroot鎖・期限切れ中間版の追上げ・同batchの逐次current CAS・複合FKを保持する。必須の中央IMPL（Claude・11path）、独立IMPL-REVIEW、EXTERNAL（最大2巡）、VERIFYを登録し、実装開始を連絡した。明確化docのclaim前編集は手順逸脱として記録し、技術受入と分ける。実装・試験・実環境はまだ未受入。

- 設計（[R5](docs/design/r5-release-updates.md)）を独立レビュー後に確定し、WIRE（Claude）と検証専用 SIGNATURE（root）を分担。WIRE は独立レビュー6点（回復後のH<F、履歴不明/未観測/導入済み/時間の開始阻害、await前の複製とnow必須、同sequence別IDの409、artifact を `git-bundle-v2` に固定）を修正し、外部レビュー2件（事前確認の鮮度の負例、Planの期限をAttestation/Trustで上限）も修正した。
- 最終一括 1014/1014（+110）、191path tree `23050f95…` 前後一致、既存184path不変。[結果](docs/release/r5a-contract-results.json)。
- 2026-10-25 R5a中央をローカル部品に限り受入。実装・独立レビュー・CodeRabbit 2巡を完了し、正式一括の再実行は1028/1028成功（失敗・skip・中断0、58.7秒/上限90秒）、3 Worker dry-run成功、現196pathのhashをrootで照合。[結果](docs/release/r5a-central-results.json)。初回の固定認証source違反は共有readerを完全復帰して解消し、失敗証跡を保持した。再実行前manifestの保存と台帳要約の整合も確認済み。実行直後のhash比較は担当によるプロセス内確認で別ファイルの保存が無い旨を結果票に明記し、rootの現物照合と区別した。追加のsuite・外部レビューは行わない。
- 2026-10-25 試験の不足補完も受入。専用HTTP拒否試験と使い捨て合成鍵による同epoch版3の試験を追加し、正式一括1030/1030成功（失敗・skip・中断0、74.2秒/上限90秒）。196pathの保存済み前後manifest・比較票・現物hash・tree `91472469…` をrootが照合した。実装不変のため既存3 Worker buildとCR2巡を再利用。証跡は `test-results/r5a-central-gaps-verify/root-evidence-check.json`。maximum_nowのHTTP入口は凍結CSRFの制約により未試験のまま。
- 現在の未完：製品の bundle 制限検査と既存Git owner接続、実D1（32段batch・guardを含む）、署名秘密隔離の実環境、真正root配布、DB復元後の回復、R5b、実機・配備。顧客更新はOFF、R5全体・本番受入は未完。正式runnerの上限90秒は変更していない。


## 2026-10-25 R5b中央のローカル開発

- 同タブでユーザーの着手承認を確認。範囲は機械契約・中央のreceipt/認可、顧客の個別承認、Plan固定、grant CASの設計・ローカル実装・合成検証。まず新 `docs/design/r5b-central-layout.md` の設計と独立レビューを行い、受入前にはコード・migration・試験を追加しない。
- 実D1 0018はユーザー回答により保留。配備・実鍵・顧客更新の有効化、製品updater接続・実機・canaryは今回の範囲外。顧客更新OFFを維持する。
- 設計補足の独立レビュー完了（`a08c1fb5750ce1ecce78ba4b54347a310ce19a6ffeeb32bebb841d69fd80fd61`）。初回の完全結果・unsupported成功形のunknown採用・既知fact・遅着履歴の順序、grant時の新stateと製品ownerの消費前照合を固定した。設計のみ受入。CONTRACT 7新path→独立レビュー→CENTRAL 13path→独立レビュー→CodeRabbit最大2巡→固定一括検証→独立証跡確認を必須登録し、Claude主実装で続行する。実D1の旧保留は下記0004〜0018に限り解除、0019は未承認。
- CONTRACT初回独立レビューはchanges_required。`validateApplyOutcome` が別operation/payloadのadmissionを受理する反例と、開始前失敗でslotを解放した後に遅着した開始factをholdにしない反例を純粋関数で再現した。CONTRACT-FIX（必要な契約・回帰試験・設計追補）と独立FIX-REVIEWを必須登録。CENTRALはこの修正受入まで開始しない。
- CONTRACT-FIXの独立レビュー完了。admissionのoperation/payload/時刻束縛と、開始前解放を保存する `released_prestart` による後着開始factのholdを、前回の反例で確認した。開始factなしのhistory・同hash duplicateは維持。機械契約のみローカル受入とし、登録済みCENTRAL 13pathの実装へ進行可。0019はローカル試験だけで、実D1適用・顧客更新ONは含まない。
- CENTRAL初回独立レビューはchanges_required。合成HTTPで、不正Planハッシュの保存（async検証のawait漏れ）、過去sequence衝突の503・hold欠落、同一取消の再送409を再現した。Trust更新に追加するtriggerは不採用とし設計のCAS＋期限処理へ戻す。表の有無による旧DB互換と、旧family grantのDB hold保護は維持。CENTRAL-FIXと独立レビューを必須登録し、provision取消・4family合計20件・停止/破棄/quarantineの未確認必須経路も合成検証する。修正受入までCodeRabbit・最終一括は開始しない。
- CENTRAL-FIXの独立レビュー完了。Plan検証await、過去sequence衝突のhold、取消の冪等再送を合成HTTPで再確認。provision有効時のsupport発行・ACKから失効後の新規poll/grant拒否・既知report/status継続までの補足試験を確認し、中央のローカル候補を受入。根拠は `test-results/r5b-central-fix-review/root-review.json`。次は登録済みCodeRabbit最大2巡、その後の固定一括検証と独立証跡確認。0019実D1・製品接続・実鍵・配備は未受入、顧客更新OFFを維持。
- CodeRabbit初回の3指摘を修正し独立レビュー完了。設計のcontrol版名、Console 4routeの401説明を整合。過去reportで導入済みfactがある場合は後続の開始前失敗でも枠を保持し、DB制約も全5factで保護する。対象31/31と静的検査は作者結果を再利用し、Codexは枠保持/全null解放を純関数で確認。次はCodeRabbitの2回目（上限）、固定一括検証、独立証跡確認。
- 最終独立証跡レビュー完了、R5b中央は `accepted_local_components_only`。正式一括1062/1062、fail/skip/cancel 0、controls PASS、exit 0、72.5秒/上限90秒。207pathの実行前後・現在hashとtree `64bdce8eacb5d23a8b46b135f61bafb78e0b079d6a1815c50a25989874786fad` を独立照合（旧196から新11/既存変更7）。CodeRabbit 2/2完了・各21/21、4所見修正、追加CRなし。設定例F4と3 Worker dry-run/config/bundle hashも確認。根拠は `test-results/r5b-central-verify/root-evidence-check.json`。UIはテストのみでブラウザ目視未確認。製品owner接続・実鍵配布・0019実D1・実HTTP/実機/配備/更新ON・手動hold解除は未受入、R5/MVP全体未完・顧客更新OFFを維持。

## 2026-10-25 既存self-test D1の検証準備

- ユーザーの最新承認により、`sdc-fleet-self-test` の0004〜0018適用と合成の実環境試験について旧保留を解除。まず指定DBの読取りと検証手順を具体化し、独立レビュー後に実書込みへ進む。0018のimmutable表は削除できないため、保護を緩めずrollback検証等を計画する。他DB・既存Worker再配備/停止・route/secret変更は対象外。
- PREP-FIXの独立レビューでfinal件数・実bind計測・selectionIsを確認。timeout後にも次のbatchをdispatchする残件を検出し、限定TIMEOUT-FIXと独立レビューを必須登録。技術手順の受入までmigration/proxy/writeは開始しない。
- TIMEOUT-FIXの独立レビュー完了。送信前の期限検査、異常時の後続batch停止、timeoutのinconclusive判定とローカル3ケースの証跡、migration/config/probe関連20hashを照合して準備を受入。承認済みREAL-D1実行と独立結果レビューを必須登録した。実行直前にpendingが0004〜0018だけで0019以降が無いことを再確認する。実D1の結果はまだ未取得。
- 実D1の初回は0004成功後、0005のSQLITE_AUTHで停止。0005〜0018未適用・probe未実行で、失敗票を保持した。rootの追加読取りでは相関pragmaは通常テーブルで成功し、内部テーブルを除くと全体も成功したため、内部テーブルへの事前検査が原因候補となった。最新の同タブユーザーは0005の互換修正を承認。最小修正→独立レビュー→固定一括試験1回・新manifest→独立証跡レビュー→同DBの0005〜0018再実行/probe→独立結果レビューを必須登録。既存保護・過去票・顧客更新OFFを維持する。
- 0005互換修正の独立レビュー完了。内部表 `_cf_KV` の完全一致だけを走査から除外し、他の安全検査を維持。新0005 `c08cf1a8…` と回帰試験 `e7c3b3f8…` の差分を逆変換し、旧hashへの一致を確認した。通常/類似名テーブルのCASCADE拒否、authorizerでの旧拒否・新成功、実D1読取りの許可を証跡で確認。正式一括検証へ進行可、実D1の再適用は引き続き検証・独立確認待ち。
- 互換修正の正式一括と独立証跡確認が完了。1031/1031、fail/skip/cancel 0、controls PASS、exit 0、74.0秒（90秒上限不変）。196pathの実行前後と現在hash、tree `6fb9dd664e0571ca5760a2a2fe4b2209b4c7ec4d3623a2ea7cd0c62f547e9af6` を独立確認した。旧1030候補との差は0005とその回帰試験の2path。旧票は保持し、既存self-test DBの0005〜0018再適用とprobeへ進行可。実環境の結果は未取得、R5b WIP・製品接続・本番の受入ではない。
- 実D1再試験をSQL/batch層だけ受入。0005〜0018適用成功、全18本適用済み、4probe成功・各post/最終件数0・dispose成功。32段は64write/70文/3,272,907 bytes、最大16bind、selectionIsは最大22bind。rootが20hash・生出力/JSON・適用履歴/metadata・旧失敗票不変を独立照合した（[結果票](docs/release/r5a-real-d1-retry-results.json)、`test-results/r5a-real-d1-retry/root-evidence-check.json`）。結果票保存前の完了報告と後からの補完は手順逸脱として保持。元13表は件数のみ観測、3親表の内容保存はmigration内assertによる。R1 Worker・実HTTP認可/global quota・製品接続・鍵・配備・0019・復元回復は未受入、顧客更新OFFを維持する。

## 2026-10-25 R5b 実D1確認と製品接続の準備

- 同タブユーザーの選択承認（Claude共有a76dabd3）に基づき、既存self-test D1の0019適用・rollback合成確認と、製品updater接続の準備を開始。Consoleのブラウザ確認は今回未選択。
- 実D1はPREP（計画・read-only preflight・固定probe）→独立受入→適用/試験各1回→独立証跡レビュー。PREP受入前はmigration/proxy upload/行変更を行わない。
- 製品はMCSへのsource-facts/現所有照会をCodexが担当し、固定コード・owner/lock/journal/結果証拠の意味と編集pathを確定後に実装を割り当てる。実鍵・配備・顧客更新ONは含めない。

- 0019実D1確認は独立レビューまで完了（Claude f9ecdc1e、SQL engineのみ受入）。既存指定DBへ適用1回、schema +11表/+47trigger/+31index、固定7probeは期待停止・全確認行0・proxy破棄成功。初回 `/tmp` 別名起動は本体未実行として別記録、同sourceの実体path起動による実probeは1回。全方向のcross-family・実HTTP/実機・製品接続・有効化/配備は未受入。証跡は `docs/release/r5b-real-d1-results.json` と独立review連絡。

## 2026-10-25 R5b製品P1のローカル受入

- 製品updater接続の承認済み範囲の第1段（純契約/署名）を、R1/R3と同じintegrations patch方式で開発。隔離WTの固定baseは `ff2725232f296f615896d2b3e10b5f3d2b22c64f`。実製品/live/MCS現開発WTへの適用はしていない。
- 初回独立reviewの4所見（binary64数値、巨大exponent例外、出典ID、tree形式）を修正し、FIX-REVIEW ff79da42で受入。最終対象4fileは作者400/400・3.84s、独立コピー400/400・6.23s。独立比較R5b8702/R5a3683/数値26は受理差0と報告。件数は単純合算しない。
- VERIFYで現在WT/別patch再構成の15hash、公開fixture6の同一bytes、patch/tree/試験raw/独立受入を照合。現候補の10/10 gates・mine・ruff5path・生成drift・diff検査も成功。テストは同条件の400件を再利用し追加再実行0。結果は `docs/release/r5b-product-p1-results.json`、固定全patchは `integrations/hermes-mcs/r5b-product/p1-fix/p1.patch`。tree `e558e46bf444bf0f2c6f3f02bec73d6bf415dd0f41e8d63b922629396518e13f`。
- 受入は `accepted_local_pure_contract_signature_components_only`。P2 owner/artifact/updater・P3接続/CLI・統合全suite/CodeRabbit・真正基線/実鍵/端末登録/検証済み成功/顧客ON/merge/push/配備は未受入。中央JSの不正型が固定4xxでなくTypeErrorになる15比較例は別範囲として記録し、中央ソース/過去manifestは変更しない。


## 2026-10-27: R5b製品P2の局所ソフトウェア受入

- MCSの固定候補`8934cf9fa5fcfe147f36ba9211c0ba2c5b2a851b`で、親live owner・現在性・個別同意/取消・受付・admit/grant・一回消費・既存updater・native更新子を接続した。関連13module一括705/705、fail/skip/error 0、exit 0。Ruff、既存10gates、incident coverage、生成文書、source manifestの照合も成功した。
- Claudeの独立読取りと結果照合でblocking 0。指摘された実mergeのGit隔離を修正し、repo/global hookの非実行とPATH・作業先の固定を確認した。完了済みの通常更新journalは履歴を保持し、未完了journalは拒否する。登録証明は排他と読取り専用検査の後に取得する。
- 製品source・試験・初回source manifestの正本はMCS側に置く。CSDCには[中央側記録](integrations/hermes-mcs/r5b-product/README.md)と非機密metadataだけを記録する。旧票と初回41pathの分類は変更しない。
- 受入は合成環境でのP2に限定する。サービス/SDKは合成の境界、実鍵・実登録・実機・P3 CLI/実HTTP・MCS main統合・有効化・配備は未実施。結果unknownと未解決Jを保持し、後継資格を自動で有効化しない。lost_reap時の無期限保持に専用通知はなく、実carrierでの30秒開始余裕も未計測。MVP readyや実運用受入へ昇格しない。

## 2026-10-31 現在のMCSとの接続・診断・遠隔対処

- ユーザーの実装完了指示に基づき、[不足と実装計画](docs/design/mcs-connection-completion.md)を作成。現MCS `bdda250e` では接続エラー観測のprovider引渡し、接続診断の情報源、再起動の製品入口とREPORT/STATUS・後継照合が未接続。中央にも真正配布authorityの運用入口と障害observerの接続が残る。
- ユーザーは今回のMCS側変更をMCSタブの通常登録で実装する例外を指定。引渡し `be2c29e9e0764caab1a0879a0623a9a2` は送信済み、受け手の担当・開始・成果は別に確認する。既報のschema・契約説明・helper fixtureの3件は現候補で修正済みのため重複実装しない。
- 現地の非機密metadataでは監視が有効で登録状態とendpointの記録がある一方、配布・支援・再起動・診断同意の記録はない。実認証・通信成功や実機有効化の証拠にはしない。目標全体は未完了のまま保持する。
- 現地のruntime_mode未指定とコードの既定を照合し、今回の端末はHermesモードと確認。standalone専用再起動だけへ完成条件を縮小せず、Hermesの稼働観測と既存R5/P3の更新・復旧ownerへの接続を計画へ追補した。MCSへ40a67217で共有。最初の引渡しは受領済み、担当取得・実装開始は未確認。
- 中央の非HTTP運用CLIをe07a7cdで実装、45734a0で末尾空行のみ除去。公開JSONの検査は外部接続せず、明示applyだけで承認D1の専用proxyから既存authority helperへ接続。全head失効impact・旧基線・承認ID、unknown/cleanupの保持、専用子process groupの期限と実終了を確認。隔離一括1078/1078・fail/skip/cancel0、構文/source選択、独立review blocking0、文書推敲成功。実proxy/実D1適用・真正配布・MCS実接続は未実施、目標全体を完了にしない。
- 中央の固定エラー出力を07c1b8dで接続。診断フラグ有効時だけ固定4項目をWorker標準ログへ出し、委譲先release/apply/transfer/configurationと定期処理の初回D1障害も共通分類へ接続。隔離一括1084/1084、fail/skip/cancel0、構文/source選択/独立review blocking0/文書推敲成功。実配備・ログ保存・警報は未実施。MCS側は承認manifest照合済み・通常登録準備中との報告で、製品成果の受入は未完了。
- 現MCSの選択sourceと中央Workerを、固定imageの2つのoffline containerで接続する[隔離試験](docs/runbooks/mcs-isolated-interop.md)を追加。合成登録と同意、署名付きheartbeatと時計確認後の観測値保存、応答欠落の重複防止、保存障害の再送、認証拒否の停止、明示切断の6項目が成功した。Python 3.14.10、選択sourceの実行前後hash一致、両containerの正常終了・削除も確認。runnerの選択source/通信期限の回帰6件が成功、独立reviewのblocking3件は修正後0。実HTTP・Mac/Keychain・診断の製品呼出元・遠隔修正は未確認で、目標全体は継続する。
- Hermesの遠隔対処に必要な `configureApplyAuthority` も運用callerがないと判明したため、既存の非HTTP運用CLIを[R5適用authority](docs/runbooks/release-apply-authority.md)へ接続。旧provision schemaを維持し、公開承認JSON・整数revision・既存helper/realm/CAS・同じreceiptの再照合を通す。全tenantの未grant操作取消の影響を明示し、実鍵・配備・端末操作は行わない。隔離一括1091/1091、失敗・skip・中断0、82.0秒/上限90秒、211pathの前後hash一致。初回の90秒停止は受入せず、対象確認後に同じ上限で再実行した。独立レビューは別担当へ依頼中で、MCS製品caller・実環境の受入は未完了。
- b152011の独立レビューはcodex2がローカル候補に限りACCEPT、blocking 0（連絡88d734c3）。1091件とcontrols/runtime、現在commitの210path、Git管理外の固定試験入力1件のhashを照合した。レビュー登録時のfile_hashesはnullで、その時点との比較は未検証。初回Git照合が固定入力で停止した後にverify完了を発行した手順ミスは、全211件を再照合して結果票へ訂正した。実D1・実鍵・配備・実操作とMCS製品経路は未受入。
- MCS側の設計完了と未実装の返却8a61fa65を受領。指定成果のhashを照合し、旧ACKと現在鍵の不一致に加えて、現MCSが初回世代しかimportできない不足を確認した。R1鍵更新はdevice epochも増やすため、旧support/restart資料は期限内でもACK/statusが拒否される。中央の次世代発行と製品側の後継導入を分け、[計画の工程5b](docs/design/mcs-connection-completion.md)へ追加。製品sourceは変更せず、旧receipt・登録のresetや現在性条件の緩和で代替しない。
- 3profile×旧import期限内外の合成6件を追加し、中央R1鍵更新から旧ACK保持・旧epoch拒否・明示次世代発行と現在鍵ACKまで確認。一括1097/1097、失敗・skip・中断0、79.1秒/90秒、211入力前後hash一致。初回の新6件は試験時刻の形式を訂正し、失敗分確認後の一括で成功した。独立読取り0927bceeも旧ACK/初回import限定を確認。Oracleは入力欄待ちで回答なし。MCS製品側の後継導入・診断・実行結果接続は未実装で、目標全体は継続する。

## 2026-11-03 接続完成目標の再開

- CSDCは `721bd0d`、旧MCS checkoutは不在。現在の稼働root `2673b767` と開発WT `ba599c48` は確認時に変更なしで、関連10ファイルのhashも一致した。[計画の現物照合](docs/design/mcs-connection-completion.md#2026-11-03-再開時の現物照合)へ、現在の製品経路と残る実装を記録した。
- 更新pipelineは既存本体へ接続済みだが、native plan/runの製品caller、接続観測のprovider引渡し、Hermes診断、再起動入口とREPORT/STATUS、後継配布の導入・現在鍵ACKは未接続。backoffを新しい通信観測へ読み替えないため、Connectorと関連試験もMCS側の担当範囲を照合する。
- 開発候補の選択sourceで隔離接続6項目が成功。controls、実行前後hash一致、container正常終了・削除を確認し、旧結果も保存した。証跡は `test-results/mcs-connection-20261103/`。実装不変の中央1097件は再実行せず、製品caller・診断・遠隔修正・実環境の受入は未完了のまま追跡する。
- 現行規約に従い、MCSの承認済み実装の担当・所有ファイル・候補SHAはユーザー経由で確認する。独立チーム間の直接送信、別チーム登録、旧codex2の自動移譲は行わない。目標はactiveで、製品候補の返却後に中央の相互接続試験を追加する。

## 2026-11-10 hermes-mcs×CSDC 署名付き自動更新・段階配信 v3

ユーザーの明示指示と `~/dev/csdc-autoupdate-spec/hermes_csdc_autoupdate_devin_v3_1/`（v3.1 Devin専任指示・技術仕様v3.0、SHA256SUMS検証済み）に基づく新工程。仕様書・契約・安全条件はpackage正本、進捗は本節を正本とする。[P0棚卸し](docs/design/mcs-autoupdate-v3-p0-inventory.md)を先行記録。

- 2026-11-10 役割変更: ユーザー指示により **Codex=レビュー・計画、Devin=実装** へ移行（team-rules.md準拠、agmsg `csdc` teamで連絡）。実装・検証・local GitはDevin、差分レビューと受入判断はCodex。C1/C2のレビュー依頼 `devin-20261110-01` 送信済み。
- 2026-11-10 体制再変更: ユーザー直接指示「devinのみで開発するようにしてください」により **Devin単独開発** へ移行（Codex r58/r59）。Codexの継続レビュー・回答待ちは進行条件にしない。設計判断は仕様・コード・承認範囲の証拠に基づきDevinが記録して進め、新規権限・不可逆な仕様変更のみユーザーへ確認。既存の公開/実機/必須独立受入ゲートは未実施を成功扱いせず保持。
- 2026-11-11 タブ分担（ユーザー指示）: **MCS関係はHerdr「MCS」タブのdevin、CSDC関係は「csdc」タブのdevin** が実施。MCSタブへはworktree・branch・完了SHA・残タスク・境界を `herdr agent prompt` で引渡し済み。契約変更が必要な場合は両タブで同期してから実装する。
- 2026-11-11 CSDC側仕上げ: ①SEM04修正(4ca7c84) — reused laneのsource_commitは受入対象でなく証拠出所reused_from_commitと一致が正しい形状(公式composed例で確認)、executed/local_equivalentは対象commit一致を維持。公式full_run/composed例をそのままregisterAcceptanceへ通す試験追加。②cohort hash scalability修正(5f8e58a) — canonical()のwire上限16KiBで約30台超のcohort snapshot/wave member一覧がhash化不能だったため、行digest集合+件数のdigest木へ変更(仕様は1000tenant/4096device許容)。仕様08章N/p表(N=1/2/10/30,p=1/4)の累積cap一致試験追加。③受入台帳を現HEAD証拠へ更新(f0b2cca) — synthetic_covered 6→23、partial 34→47、not_implemented 109→79。④advance割当の重複計上修正(4508597) — planStageTargetsは累積対象を返すため既割当deviceが後続stageのplanへ再出現し、NOT EXISTSで捨てられるINSERT試行数でdevice_assigned counterを二重計上・wave memberへ完了済みdevice混入していた。発行前に既存assignment_id照合で新規のみ発行へ修正し、N=2,p=1でpct10/pct50新規0件(NO_NEW_TARGETS記録・counter非増加・phantom wave無し)を試験。AT121をsynthetic_coveredへ。⑤pilot_minimum_exception実装(d1e3609) — 仕様確認の結果、本要件はwire契約項目でなく運用表示要件(03_CONTRACTS/FIELD_CATALOG/schema未定義)と判明し契約改訂不要。rollout.jsへpilotMinimumException(p>ceil(N/10)かつ次stage=pct10を判定)を追加し、Console rollout詳細ページへ警告panel+advance form内必須checkboxを結線。境界単体試験+HTTPページ試験でAT119をsynthetic_coveredへ。試験で/rollouts/{id}のslice off-by-one(詳細ページ常時400)を検出・修正 — 詳細ページが未試験だった実害。承認はConsole UI層の明示操作で、API直叩きは凍結契約上区別不能(台帳notes記録)。⑥残存partialへの明示合成試験(53e7992,7b83507,3fb70b5,7c090b6,37c70fd) — 末尾にAT040(正署名scope不一致のselect/start網羅拒否・STARTなし)・AT124(進行中rolloutのpublication束縛維持)・AT107(grant期限切れofflineの未解決残存)・AT111(credential rotation後の同一結果bytes dedupe receipt・retiring旧key 401拒否 — auto broker認証時active検査の実装修正を含む)を追加。さらにAT130(未来/過去seq/異bytesのhealth鮮度・integrity)・AT131(health binding違反網羅 — 2c45932)・AT133(grant前offline exclude_unstarted vs 発行後offline未解決の対比)を既存+新規試験の突合で昇格。さらにAT035(署名pin新旧chain・未pin鍵/未来not_before拒否)・AT101(旧版schema_versionのv3経路拒否)をcontracts試験で追加(39881aa)。さらにAT109(signing_reserved→grant commit競合のCAS敗者経路 — afterCommit/beforeBatch注入でpause割込み、署名bytes不返却+released_prestart+slot解放を確認、800570d)を昇格。さらにAT125(rotation後select再poll受理+assignment snapshot不変、da90134)・AT122(profile別canary直列+canarySoakReady soak強制の単体検証、996af0a/03922c3 — start経路e2eはone_active_device制約でfunction-level代替)・AT123(verified解放後の連続startがglobal cap guardを通る往復、bbf7243)を昇格。さらにAT146(別realm/installation enrollment copyのselect fail-closed、204e1e2)・AT104(旧4family共通autoUnresolvedSlotのauto未解決拒否+双方向排他照合、183667e)・AT150(preview後再proposalで古いpreview confirmをPROPOSAL_STALE拒否、438b713)・AT015(未完phase publicationはselect対象外=queueを完了台帳にしない、36aa917)・AT099(CONTRACT_MANIFEST entry hash+bundle_digest仕様計算再現、486dc75)・AT038(payload 8KiB/envelope 16KiB境界、aa15e5e)を昇格。**schema発見**: fleet devicesのone_active_device一意index(tenant_id WHERE active)が仕様の一tenant複数Macモデル(07_CSDC_BACKEND.md:83/08章)と矛盾 — auto schema側は複数device対応済みだがdevice認証がfleet devices JOIN必須のため2台目active deviceを登録不可。AT105 e2e試行はこの制約でrevert、AT105/AT122 notesへ記録。fleet横断影響のため制約緩和は設計判断待ち。 — AT115(N=0はcohort未sealでadvance拒否・completed偽装なし)・AT116(freeze後registry変更が凍結行へ混入しない)・AT117(freeze commit失敗の原子retry・seal後再freeze拒否)・AT118(PROFILE_COVERAGEで昇格拒否)・AT134(全割当除外でもNO_NEW_SUCCESS)・AT141(chunk PUT後D1失敗でorphan非採用・retry収束)・AT145(action batch途中失敗の全体rollback)・AT127(同一health report 24h再送の冪等ack・head不変)・AT106(他tenant未解決opでglobal cap到達時のstart拒否)を個別試験で固定し9件をsynthetic_coveredへ。**target_commitish対応(868aff9)**: spec上「中央で独立検証する実装が存在するなら追加できる」に基づき、registerのGitHub再照合へtag→commit peel検証を実装 — git/ref/tagsで生OID=pub.tag_oid照合、annotatedはgit/tags連鎖を最大8段peelして最終commit=pub.source_commit照合。多段/lightweight受理・循環/非commit終端/8段超過/ref名不一致をGITHUB_TAG_MISMATCH拒否。proof factsへtag_oid/peeled_commit追加。AT004をpartialへ( publisher側resolve_build_requestはMCS依存)。残るgit ancestry(main祖先)はpublisher側隔離Git責務で中央対象外。
- 2026-11-11 C5設計事前確定（rollout.js実装前の判断記録）: ①device_rankはHMACではなく決定的ordinal — (tenant.rank ASC, device scope canonical bytes ASC)で1..M採番（contract公開関数はrankFrozenTenantsのみでdevice側rank関数なし）。②early_adopterはenrollment.consent_raw.early_adopter（StandingConsent由来、03_CONTRACTS.md:249）を写像。③ranking keyは中央私有secret — env.MCS_AUTO_RANKING_KEY_IDがpolicy.rank_key_idと一致必須、env.MCS_AUTO_RANKING_KEYをHMAC鍵に使用（autoSigning同型、実装時に形式確定）。④適格条件: mcs_auto_enrollments state=active AND consent_id/consent_sha256/profile_sha256/qualification_id/qualification_sha256 NOT NULL AND tenant_id!='self' AND scope4列(product/trust_domain/environment/stream_id)がrolloutと一致 AND consent未失効。上限はpolicy.max_tenants/devices/profiles（既定1000/4096/8）、超過はHOLDで切捨てなし。⑤freezeは1回のrepo.commitでINSERT…SELECT複写+cohort seal CAS（status=draft AND cohort_sealed=0 AND revision一致）、cohort_sha256=hashAutoV3('cohort-snapshot', CohortSnapshot canonical)。**2026-11-11訂正**: canonical()のwire上限16KiBで大規模cohortがhash化不能だったため、5f8e58aで行digest集合+件数を束縛するdigest木(cohortSnapshotSha/digestRowSet)へ変更。wave member_set_sha256も同方式。
- 2026-11-11 `one_active_device`制約の完全なblocker棚卸し（複数Mac tenant実現の設計判断材料）: tenantあたりactive deviceを1台に強制する箇所は全コードベースで**2箇所のみ** — ①`fleet/migrations/0001_fleet.sql:17`の`CREATE UNIQUE INDEX one_active_device ON devices(tenant_id) WHERE state='active'`、②`fleet/ingest.js:106`のenrollment confirm guard内`NOT EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND state='active')`（2台目のdevice activationをconfirm段階で拒否）。他の全クエリは`(tenant_id,device_id)`キー設計で複数device互換（support cases/notifications/web observer/provision_headsはdevice_idを属性として保持）。auto側schema（mcs_auto_enrollments PK・mcs_rollout_assignments・mcs_rollout_devices cohort・mcs_auto_tenant_slots）は複数device/tenant対応済み。`one_active_key`等のcredential一意制約は`(tenant_id,device_id)`単位で影響なし。緩和する場合の選択肢: (a) indexを`(tenant_id,installation_id)`単位へ再定義+ingest guardをinstallation単位へ変更、(b) auto専用のdevice provisioning経路を分離しlegacy ingestの1台制約を維持、(c) 仕様側でtenant=deviceモデルへ再確認。いずれもfleet全機能の認証・ingest semanticsへ影響するためユーザー/アーキテクチャ判断待ち。本タスクではschema・guardとも未変更。**2026-11-11 ユーザー承認により案(a)を実装**: migration `0034_devices_active_per_installation.sql`でindexを`(tenant_id,installation_id) WHERE state='active'`へ再定義（index名`one_active_device_per_installation`）、`fleet/ingest.js`のconfirm guardとpending device上限（claim guardの`COUNT(state='pending')<4`、tenant横断だと複数Mac同時onboardingを阻害するためinstallation単位へ）もinstallation単位へ揃えた（0b25109）。1 installation=1 active deviceの不変条件は維持。AT105 e2e（同tenant別installationの2台目deviceがselect candidate・slot占有中start 409・第1op終端後にgrant受理）を追加（5969f2a）。

- 2026-11-11 `contract_digests` deps面の仕様ギャップ分析（M4残件・判断材料）: MCS ownerの`deps.contract_digests()`は`{'config_contract_sha256','data_contract_sha256'}`を返し、①`_attempt_key`（`H("automatic-attempt",{scope,source_target_commit,profile_sha256,config_contract_sha256,data_contract_sha256})`）の構成要素、②`PreparedPublic`の2 fieldへ入る。CSDC側実装確認: 中央はattempt_keyを`request.preflight`の宣言値から**再計算して束縛**（`fleet/releases/auto/releases.js`、AT094）し`mcs_auto_attempts`へ保存するが、Compatibility文書の宣言値との照合は行わない（`publication.js`の照合はcompat内部のbase一貫性のみ）。つまり値の意味は「このinstallationが準備した状態が従うconfig/data契約版の識別子」で、端末側の局所導出が安全側の解釈（Compatibility宣言値のechoは非適合を隠す）。ただしdigest対象の文書集合・canonical化規則はspec（03_CONTRACTS/FIELD_CATALOG/schema）・両repoとも未定義 — MCS製品側の文書選定（config schema・DB schema等）を要する配備・仕様判断待ち。contract変更を伴うため本タスクでは未着手。

- 基準: CSDC `239642c2`（現行main `e3e730f`、+28）/ MCS `e85763b5`（現行 `5337981c`、+126）。強制resetなし。
- worktree: CSDC `/Users/yusuke/workspace/csdc-autoupdate-v3` @ `feat/mcs-autoupdate-v3-central`、MCS `/Users/yusuke/.mcs-wt/auto-update-v2-20261110` @ `feat/mcs-autoupdate-v3-client`。
- 先行commit `a2aefef`: release契約のcaller所有入力を固定4xxへ揃える（全1099試験・npm check成功）。

| task_id | role | repo | base_sha | owned_paths | dependencies | contract_digest | state | test_evidence | handoff |
|---|---|---|---|---|---|---|---|---|---|
| P0 | inventory | both | 上記 | docs/design/mcs-autoupdate-v3-p0-inventory.md, MCS docs/dev-records/p0-auto-update-inventory.md | なし | 未確定 | partial | r41指摘を受けMCS側へP0-a〜d詳細棚卸しを生成（更新経路caller・writer_lock/runtime・実lock DAG G→U→R→A→O・Store filename表）。`_run_native_release` dormant・Q未実装・release-owner.json v1/v3共有を記録。未確認項目は推測せず列挙。C0の前提としては受理、M3着手前の残確認は継続 | C0,M3 |
| C0 | contract freeze | csdc正本+MCS mirror | e3e730f / 5337981c | contracts/mcs-auto/v3/, adapters/sdc/contracts/mcs-auto/v3/ | P0 | 7c97c21d34dee7328a532536bb07185836614c822963b56efa9102704e45c1c3 | done | csdc 8f5ccb0 / mcs 9838e27a、manifest 26entry sha256一致・diff -r byte一致 | C1〜C8/M1 |
| C1 | JS validator/署名用途/strict bytes | csdc | a2aefef→732cae5→8689acd | fleet/releases/auto/{contracts,contracts-schema,signatures}.js, test/release-auto-{contracts,signatures-interop}.test.js, test/fixtures/, test/gen-auto-v3-fixture-js.mjs | C0 | 同上 | done | node --test 7/7、全回帰pass。positive17適合・negative11/15拒否(ReleaseAcceptance4件はC4で固定)・署名round-trip/改竄/purpose違い/expected改竄拒否。8689acdでpin spkiをrsaEncryption OID前提へ修正(DER解析→JWK import、privateJwk引数化) | C2〜C6 |
| C2 | migration/repository/dedupe/budget/slot | csdc | C1後→a25450b,3c3a72f | fleet/migrations/0020+0021, fleet/releases/auto/repository.js, test/release-auto-repository.test.js | C0 | 同上 | done | migration24table適用確認・repository test 4/4 pass。auto→旧family競合guard・slot原子性・durable dedupe実装済。旧family→auto guard組込み(autoUnresolvedSlot)とstart予約TX本体(C6)も完了 | C3〜C6 |
| C3 | standing consent preview/confirm/revoke | csdc | C1,C2後→cb3738e | fleet/releases/auto/{consent,broker}.js, fleet/migrations/0022_mcs_auto_enrollment_profile.sql, fleet/support/broker.js, fleet/console.js, test/release-auto-consent.test.js | C1,C2 | 同上 | done | consent.js+broker.js実装・route結線完了。propose(admin)/preview/confirm/revokeをcommit()経由で実装、preview_id決定的UUIDでdurable dedupe、SEM10束縛検査。0022でenrollments.profile_raw追加。flag MCS_AUTO_ENABLED/MCS_AUTO_ENROLLMENT_ENABLED既定OFF。test 2/2・全回帰1112 pass。CodexレビューR1-R5を457392b(consent再読込・guard/UPDATE束縛・receipt 300秒分離・replay body hash)と112c3a9(global policyをself operator_owner+release.rollout.manage grantへ3層強制、migration 0024)で修正。r2レビューR6(revoke guardへcentral_policy_epoch/enrollment_revision追加)・R7(policy grant期限を$NOW化+読取り分離)を9d9333bで対応、R1-R4/R6/R7回帰試験追加。全回帰1123 pass。r3レビューR8 TX01(commit IDに業務request_id使い回しで過去commitが$COMMITを真にしguard迂回し得る)を70a5102で修正: autoAttemptId()新規UUIDへ全9箇所分離+回帰test、全回帰1124 pass。r4レビューR9(全pin SPKI構造検査)・R10(inode="0"拒否)をf0f0883、R18(policy経路のConsole root到達+contractResponse分離)・R19(enabledへSUPPORT/RELEASE/REALM_EPOCH必須化+credentialRealmGuard/tenantRealmGuard commit AND)を6713e4fで対応。console E2E新規2件・broker flag行列試験追加、全回帰1129 pass。0024 migration受入証跡testをdd538ffで追加。r9-r16レビュー対応: R10補足(UInt64Decimal末尾LF/空白を$ref共通経路で拒否+inode非零を解析後整数値で、JS 11c0c99/MCS 948e26dc)・R21(RolloutPolicy stage厳密順序/bp/health関係/時刻semantic両codec、同上)・R22(deviceConflictGuardをslot_held=1/hold正本へ整合、1cb37fc)・0024 fixture device_id/revoked_at分離(c3df8d9)。r24/r27レビュー対応: policy product_scope照合+device限定grant再検査を3821828で、r32 realm_epochの登録credential束縛を4a69b8aで実装・台帳r13整合(e8f3a08: AT077/AT136 partial降格・evidence実コマンド分離)。r33-r39レビュー対応: admin proposeのrealm束縛をcredential検索からenv.REALM_EPOCH現在realm正本へ修正(旧active credential残存時のstale admission拒否をr39条件で試験)、confirm guardへconsent.expires_at>$NOWのcommit時再検査を追加、Console HTTP経路のpropose受入試験を追加(554b511)。r17-r19指摘(UInt64Decimal直接definition入口の$ref迂回)をdef実体同一性比較で全経路閉塞(c5bd36c/MCS 11f8e82e、直接/root/入れ子3入口試験追加)、台帳AT039 SHA追補(a9d0098)。全回帰1133 pass。R11残件/R20はMCS側で実装済み(MCS fbb9a5f3履歴exact append-only+finalize_verified atomic確定・809d6fce相関束縛/VERIFIED経路集約・d949fd3c再送durable照合+世代束縛、sdc 3227試験pass)。CSDC側の追加実装不要を確認しdoneへ | C6,C8 |
| C4 | publication OIDC/reservation/fencing/chunk | csdc | C1,C2後→881e6b3,11c52fd,339be72,44b7df1 | fleet/releases/auto/{publication,artifact-store}.js, fleet/migrations/0020(phase enum修正)+0025+0027, fleet/releases/contracts.js(validateReleaseCore export), test/release-auto-{artifact,publication}.test.js | C1,C2 | 同上 | done | reserve(決定的publication_id/request_hash冪等・stream seq/fencing CAS採番・同tag409・upstream run両null SEM)・object manifest固定・16MiB chunk PUT(store先行+guard CAS)・verify(増分SHA-256全体再計算→ready CAS)実装済。phase enumを仕様7値へ修正。87ef9a3でrequest_raw保存、44b7df1でv1 core単体validator公開。r8レビュー指摘(signed compatibility-v3 envelopes最大4件・v1 attestation流用不可・ReleaseAcceptance registry/collector・restricted daily signer未実装)を踏まえfinalizeをresolveAcceptance/resolveAttestation注入seamで実装: v1 core validator+code_seq/commit束縛、compatibility scope/target/target_schema/base一貫性(SEM09)検査+payload別署名、bundle必須+core.artifact digest/size束縛+画像のみcandidate、4metadata中央生成、asset_set_sha256確定、sign→CAS二段階、phase=packaged。0027でfinalize_request_hash/response_raw冪等receipt+mcs_auto_publication_assetsへmetadata bytes永続化(RSA-PSS非決定的envelopeの照合用)。**残BLOCKER**: materials解決の実経路(registry/collector・restricted daily signer・attestation新規発行)は未実装。publisher OIDCはgithub-oidc.jsのtoken検証adapter(e42fca9)+publication-broker.jsのroute結線(5c7171f)を実装済。SEM02としてreserveでsource.repository_id/owner_idをOIDC検証済みclaimsの登録値と照合(不一致403・未構成503)。/v3/mcs/publications/{reserve,object-manifests,objects verify,finalize,objects/{sha}/chunks/{index} PUT}をGitHub OIDCのみで認証、jti冪等は0031_mcs_auto_oidc_jti(同jti+同hashのみ許容・別hash409・exp+1h保持・commit毎掃除)、stream=MCS_PUBLISHER_STREAM/workflow closure=MCS_PUBLISHER_WORKFLOW_MAPで供給・未設定503 fail-closed。finalizeは両resolver結線済(attestation=v1 release_attestations 8205109・acceptance=0032表 a22d346)。acceptance経路: /admin/v3/mcs/acceptances/registerがReleaseAcceptance契約+SEM04-06意味検査(6lane一意・lane対象SHA=acceptance commit・executed⇔未実行理由なし・full_runは全lane executed/success+job証拠・composedはfailure解消証拠/reused元SHA+影響レビュー/local_equivalent実測success・未解決失敗0・accepted_at上限60s)後mcs-release-acceptance-v3で中央署名しmcs_auto_acceptances不変表へ保存。self operator_owner+release.rollout.manage grantを入口read+commit guardで二重検査、request_id冪等・同id別内容409、面はMCS_PUBLICATION_ENABLED。register経路(2005c86): /v3/mcs/publications/registerがPublicationRegisterRequest+GithubVerificationを検査し、verifier pin(MCS_VERIFIER_CLOSURE_SHA256/MCS_VERIFIER_TOOLCHAIN_SHA256)・OIDC run_id/run_attempt束縛・acceptance署名source完全一致・asset名集合+各sha256/sizeのplan正本照合の後、github-verify.jsがapi.github.comのrelease+asset digestを再照合(no-redirect・10s timeout・1MiB上限・draft/tag/id/asset過不足拒否、MCS_GITHUB_API_TOKEN+MCS_GITHUB_REPOSITORY設定時のみ有効)→PublicationRecordを0033 register_request_hash冪等でmcs_auto_publication_recordsへ不変登録しphase=registered。同一request hash再送replayed・異要求409・verifyRelease未構成503 fail-closed。残: 実GitHub API疎通・実OIDC e2e・acceptance collector側生成(MCS/運用)・attestation新規発行(restricted daily signer)は本番gate待ち | C6,I5 |
| C5 | cohort freeze/rank/assignment/stage policy | csdc | C1,C2後 | fleet/releases/auto/rollout.js, fleet/migrations/0026_mcs_auto_rollout_create.sql, test/release-auto-rollout.test.js | C1,C2 | 同上 | done | rollout.js新規+0026(request_id/create_request_raw/early_adopter列)+broker route `/admin/v3/mcs/rollouts/create`結線。createはdraft INSERTとcohort sealを同一commit化(対象0件はcohort_sha256=nullの未seal draft、後続freezeRolloutCohort内部stepでseal可)。適格=active enrollment+consent/profile/qualification完備+scope4列一致+tenant!=self+consent enabled未失効、上限超過はCOHORT_LIMITでHOLD。tenant rank=HMAC-SHA256(key,"MCS-ROLLOUT-RANK-v3\n"+CJSON)昇順+slug順、device順序=(tenant.rank,slug,scope canonical)で1..M。pilot=operator選択∩pilot_opt_in、未選択/未opt-inは拒否。cohort_sha256=hashAutoV3('cohort-snapshot',CohortSnapshot)→5f8e58aでdigest木方式へ変更(16KiB上限回避)。receipt=RolloutAdminReceipt、view=RolloutViewをvalidateAutoValue済み。後半: planStageTargetsでstage別対象集合(pilot/pct10/pct50/general cap式・pilot+非pilot先頭cap-p件)・tenant内canary順(各profile最小device_rankを直列先行)・wave_index(max_wave_tenants毎のrank順固定)を凍結行のみから決定的計算するread-only planを追加。assignment行の発行・preview/action route・stage遷移CASはC6へ委譲 | C6,C7 |
| C6 | select/metadata/start/status/cancel/result/signing CAS | csdc | C3,C4,C5後→daceb08,53c4783,ec6f9ea,e3cc8bb | fleet/releases/auto/{broker,signatures,releases}.js, fleet/migrations/0028_mcs_auto_select_requests.sql, apply.js guard | C3,C4,C5 | 同上 | done | select実装: SelectionRequest→scope/credential realm束縛→enrollment/consent/epoch/profile照合→active rollout+凍結assignment(assigned_stage=current_stage・start_by・wave active・target一致)+登録publication+record非suspend+core/attestation/compat asset照合→署名Offer(candidate/none+reason)。compatibility.json内envelopeをsignature検証後scope/target/profile束縛で選択、manifest_digest=hashReleaseManifest(attestation payload)。request_id durable dedupe(mcs_auto_select_requests)で同一bytes replay・異bytes 409 SELECT_CONFLICT、candidate時はrollout epoch/stage/sealをcommit guardへ含め陳腐Offerを保存しない。wave_indexを契約Positiveへ合わせplanStageTargetsを1-based化。broker `/v3/mcs/releases/select`結線(flag既定OFF維持)。metadata実装: MetadataRequest→enrollment active+scope束縛→core_digest=release_id+trust_domain(enrollment正本)+env/stream+phase=registeredのpublicationへ解決、kind=attestationは保存bytes、kind=compatibilityはscope/target.release_id/profile_sha256一致の署名envelopeを選択返却、16KiB上限boundResponse再検査。start実装(3相signing CAS): A.reserve=preflight_sha256/manifest_digest/compatibility_sha256再計算照合+attempt_key中央再計算(automatic-attempt: scope+target commit+profile+config/data contract)・RolloutBinding全項目照合・window/TTL30秒・consent/epoch再検証をstateGuard+reserveGuard(deviceConflict/slot/重複/tenant・global並行上限)の単一commitでsigning_reserved+attempt reserved+slot取得、B.transaction外でmcs-auto-grant-v3署名、C.commit=同stateGuard+自operation signing_reserved+attempt reserved存続のCASでgrant_issued+grant_envelope/assignment in_progress保存、C負けはreleased_prestart+slot解放+attempt terminalで未発行確定(署名bytesを返さない)。request_id dedupe(mcs_auto_start_requests)replay/409 START_CONFLICT。broker `/metadata` `/start`結線。status/cancel-prestart/result/health/artifact実装(e3cc8bb): status=kind別object ID→grant/receipt/outcome hash束縛の署名OperationStatus(mcs-auto-status-v3、not_foundはnull hash)。cancel-prestart=未消費signing_reserved/grant_issuedのみcancelled+slot解放+attempt終端+assignment復帰の単一commit、receipt dedupe+replay。result=SEM24-26整合検査(verified時刻順序/unknown実error/cancelled NO_EFFECT_CONFIRMED)+report_id・sequence dedupe→終端phase遷移(verified/cancelled=slot解放、unknown=保持)+署名OutcomeAck(mcs-auto-ack-v3)。health=束縛+単調sequence→health_heads更新+署名HealthAck(mcs-auto-health-ack-v3)。artifact=ReadArtifactRequest→登録core ReleaseRefへdigest/size束縛→ready object chunk取得・chunk/全体sha256再検証→octet-stream(store未設定503)。broker全8 device route結線・artifact Response直通。test 22/22・全回帰1171 pass。**残(C7/C8へ)**: signing_reserved孤児のreconciler、旧family guardへのmcs_auto_operations組込み(C2残)、activate/advance route(assignment発行=C7) | C7,C8,I2,I3 |
| C7 | health/ready evaluator/scheduler pause/Console | csdc | C5,C6後→8916ae9,3c3a72f,05a31d1,00c32d5,c8aaa0c,6947e2e,2ebd5ec,c0c2481 | fleet/releases/auto/{rollout,broker}.js, fleet/migrations/0029_mcs_auto_rollout_actions.sql, console*.js | C5,C6 | 同上 | done | admin 8 route実装: migration 0029でstatus 7値/stage 5値CHECK修正+pre_pause_status+assignment defer/exclude状態+previews activate_self。rolloutCounters実値化。stageEvaluation(ROL06 blockers: UNSEALED_COHORT/PUBLICATION_HOLD/OUTCOME_UNKNOWN/ACTIVE_GRANTS/NO_NEW_SUCCESS/HEALTH_GAP/SOAK_INCOMPLETE/PROFILE_COVERAGE/CONSENT_HOLD)。previewRollout=評価+300秒preview永続化、rolloutAction=action_id冪等(input_sha256 dedupe+receipt durable)+preview hash束縛+revision/health_revision/epoch CAS単一commit。advance=active→awaiting_approval(health_evidence snapshot+health_revision+1)→次stage active+epoch+1+planStageTargets由来assignment/wave発行(assignment_id決定的導出)。pause=preview不要typed action・pre_pause_status保持、resume=CAUSE_RESOLVED必須、cancel=未解決op有りならcancelling/無しならcancelled、exclude_unstarted=assignedのみdeferred_no_grant。broker admin 8 route結線。test 5件追加・全回帰1176 pass。**残**: health連続区間の精緻化(boot/generation遷移・gap reset・receipt照合)、wave_soak/tenant_canary_soakのwave機械、scheduler pause自動検出(ROL07)、Console UI。signing_reserved孤児reconciler(reconcileOrphanedStarts: TTL超過をreleased_prestart終端化+slot/attempt/assignment解放、replay終端検出でSTART_CONFLICT化、ingest scheduledへ無条件結線)と旧family→auto guard組込み(autoUnresolvedSlotを旧4family propose経路へ追加、0021未適用DBはno-op)を3c3a72f/05a31d1で完了。health連続区間をROL06準拠へ精緻化(00c32d5: verified前提・鮮度600s・受信gap900s・boot/generation/時刻逆行でreset、healthのboot_id grant束縛を解除)。wave soak機械(c8aaa0c: 発行時は先頭waveのみactive・後続forming、reconcileRolloutWavesがforming→active→soaking→completedをCAS遷移、migration 0030で旧データ補正、paused rolloutのwave凍結)。ROL07自動停止(6947e2e: detectRolloutAutoPauseがphase=unknownまたはverified端末health gap>max_health_gap_msでpause+epoch増分、pre-start失敗は対象外、ingest scheduled self scope結線)。tenant_canary_soak(2ebd5ec: 同tenant/profileのcanary完了=verified+healthy_since+soakまで非canaryのselect/startを拒否)。Console UI(c0c2481: /rollouts一覧+詳細、autoAdminMutation同一経路、stageEvaluation export再利用、preview→action 2段フォーム)。全回帰1185 pass | C8,I3 |
| C8 | 運用status/監査/限定result auth/retention/flag OFF | csdc | C6,C7後→44686b5 | fleet/releases/auto/{broker,rollout}.js, test/release-auto-consent.test.js, test/release-auto-console.test.js | C6,C7 | 同上 | done | 面別flag gate実装(44686b5): MCS_ROLLOUT_ENABLED/MCS_PUBLICATION_ENABLEDを新設し4 flag全て既定OFF維持。device面=select/metadata/start/artifactがMCS_AUTO_ENABLED、consent 3 routeがAUTO+ENROLLMENT、receipt系(status/cancel-prestart/result/health)はAUTO OFF後も現行有効credentialの限定認証で受領継続・新規start権限は発行しない。admin面=rollouts/policiesがROLLOUT、publicationsがPUBLICATION、enrollmentsがENROLLMENT。失効credentialはreceipt面も401/403で拒否(broker flag行列試験追加)。運用status=statusRelease署名応答+C7のreadRollouts未解決op集計+Console /rollouts詳細、監査=CONSOLE_VIEWED resource=rollouts+admin receipt durable。retention=runRetentionはmcs_auto_*を対象外、durable dedupeはrequest_commits(24h)を越えmcs_auto_start_requests/mcs_auto_operations PKが正本、health_headsはoperation毎最新headのbounded window、stage昇格evidenceはmcs_rollout_health_evidenceのdigest/範囲/件数snapshot。scheduler=reconcileOrphanedStarts/reconcileRolloutWaves/detectRolloutAutoPauseはLIMIT 50 bounded+ORDER BY決定的。注意: 発行済operationのAUTO OFF下result受領はbroker gate試験+handler試験の合成で担保(結合e2eは未)、wrangler例・publication route結線はC4 BLOCKERに包含、health_headsの明示的期限削除は未実装(per-op最新のみで増殖はoperation数に比例) | I6 |
| M1 | Python validator/transport/署名用途/mirror | mcs | 5337981c→4adb2d70→e256740b | adapters/sdc/release_auto_contract.py, mcs/ops/sdc_support_signatures.py(v3 wrapper), tests/adapters/sdc/{test_sdc_release_auto_contract,test_sdc_release_auto_signatures}.py, fixtures/, gen_auto_v3_signature_fixture.py | C0 | 同上 | partial | pytest 27/27。validator+mirror+canonical/hash parity実測済。W02署名wrapper完了: AUTO_V3_PURPOSES/validate_auto_v3_pins/verify_v3_envelope(kid=sha256hex・payload契約+canonical一致・expected独立照合・pin期間がpayload時刻を内包・historical証拠専用)。JS↔Python双方向envelope検証fixtureで実測。a846bb76でReleaseAcceptance validate_acceptance(SEM04-06・中央acceptance.js semantics()と同一規則をpure Pythonへ移植・6lane一意/SourceRef canonical/policy_sha256束縛)実装・25件pass。transport(W07)は未実装 | M2,M4,M8,I1 |
| M2 | v1保全/owner v3状態/intent/SPENT/terminal/outbox | mcs | C0後→231ea529,724c13f7,d9279ba8,bb75616b | adapters/sdc/{release_auto_state,release_auto_migration}.py, adapters/sdc/{release_auto_contract,storage}.py, tests/adapters/sdc/test_sdc_release_auto_state.py | C0 | 同上 | partial | OwnerState v3 load/save・revision/execution_revision分類(ACK=revisionのみ・安全項目=execution必須)・outbox/spent/StartIntent・MigrationIntent単調phase・require_v3_ready実装。parse_document追加(wire上限超のlocal文書用)。v1 fileのv3読み替え拒否。d9279ba8で安全分類・終端証拠・lock・outbox厳密化(R10/R11-R14)、bb75616bで入れ子semantic再帰+inode境界(R10)、948e26dcでUInt64Decimal末尾LF拒否+RolloutPolicy semantic parity(R10補足/R21)。fbb9a5f3でspent/outcomes exact append-only+VERIFIED終端atomic確定(finalize_verified)を実装、809d6fceでr22/r25/r26反映、d949fd3cでr29/r30反映(再送を過去op耐久証拠照合へ・runtime_generationをcandidate_generation/proofへ一致・grant_id一意)。R20は認証caller(M6)接続までpartial。残り: bridge統合・状態機械遷移本体・v1→v3実移行手順(M7) | M3〜M7,I4 |
| M3 | bridge/全入口loader/Q/config/authority lock DAG | mcs | P0,C0後 | mcs/ops/release_auto_bridge.py, mcs/core/runtime_entry.py等, adapters/sdc/storage.py(Q lock), docs/dev-records/m3-autoupdate-design.md | P0,C0 | 同上 | partial | 設計案8e8e8923→判断6件をDevin確定e12927fd（Q=control root runtime-entry.lock・C参加Q→C・dormant v1不使用でv3新規経路・bypass=親process+継承FD・generation=OwnerState.runtime_generation・W06境界=M4委譲）。Q lock実装0647ef75（NAMES 33→34、install一度のみO_EXCL・非作成open・SH/EX、test6件）＋runtime_entry bootstrap 6ddecb84（v3判定・Q SH生存期間保持・owner/intent fence・lock fingerprint公開、test6件）＋bridge核 c1275567（sidecar分類・v1 blocker・ControlManifest canonical/sha256・baseline OwnerState・MigrationIntent plan・drive位相prepared→verified注入hook・resume、test15件、sdc 3233 pass）。続き: 実hooks 2447ae77（sidecar archive/owner配置/Q inode/closure配備+検証）・bridge CLI+migrate+Q EX保持 6481fb77/827d17b7・全業務入口Q SH配線+子FD継承+adopt a9e81eca・managed入口PYTHONPATH/PYTHONHOME拒否+pycache_prefix公開 33b3c530（bridge24件・runtime_entry18件pass）。残り: RED受入試験残件・task-map最終更新・M5/M6 launcher -I -S/pycache prefix配線 | M4,M5,M7 |
| M4 | prepare/drain/R外network/撤回CAS/停止予算 | mcs | M1,M2,M3後 | mcs/ops/release_auto_*.py | M1,M2,M3 | 同上 | partial | owner実deps面を逐次実装: local facts(96546f6c)/locks(35bf7886)/holds(a5b4ed16)/stage+git(da658077)/wire(6fb1dce7)/local_revoke(b16bfbf9)/backup(07db799b)/offer(9535d842)/services orchestration(04eca81b)/private witness(822362a7)/launchd drain(a61195e2,a18da33f,a92d268d)。280e59d1でconsent hash domain-separated契約式へ修正(CSDC側検出のinterop bug)。73a10e87でv3 journal variant(update_state.jsonのv3節・v1 reader互換・JOURNAL_CORRUPT拒否)、c205421a+70df14d5でdeps factory build_deps全surface合成(未注入面はfail-closed stub・drain labelsはservice_contract正本diagnosed_agent_labelsから導出)を実装。残: contract_digests導出規則はspec/C側とも未定義=MCS側再調査で仕様ギャップ確定(b548ce19・Plans.md:277と同結論)・非launchd service drain・owner tick entrypoint接続(W14 gate) | M5 |
| M5 | v3 capability→共通effect、forward-only bail分離 | mcs | M2,M3,M4後 | mcs/ops/update_apply.py等 | M2,M3,M4 | 同上 | partial | 454fe6af release_auto_apply.py — seal付きcapability経由の一回effect・固定bundle照合・ff-only merge・不一致はUNKNOWN記録で自動rollbackしない。13件pass。呼出側(tick deps.apply_effect)未配線 | M6 |
| M6 | quarantine/activation/generation/pycache/loaded proof | mcs | M5後 | mcs/ops/release_runtime_proof.py等 | M5 | 同上 | partial | e38b3dfd runtime proof(APPLIED→CANDIDATE_READY→ACTIVATING→VERIFIED・ServiceProof/RuntimeProof束縛・finalize_verified atomic)・d738fb78 quarantine親・a69e0536 bootstrap(-I -S・MCS_Q_*検証)・native process面(spawn/proc_info/boot_id実装、default_birth実バグ2件修正)。残: quarantine実depsのowner配線・deployment側-I -S launcher強制 | M7,M8 |
| M7 | recovery entrypoint/support世代/旧sidecar移行 | mcs | M2,M3,M6後 | mcs/ops/release_auto_owner.py等 | M2,M3,M6 | 同上 | partial | c188903a recovery controller(verify_generation全file照合・recover_tick観測的終結・APPLIED以降のみ前進)・closure必須8file部分集合検査・`verify --generation-dir` CLI。14+3件pass。残: trusted recovery driver配線・旧sidecar移行の実機適用(別承認) | I4 |
| M8 | health/rollout binding/status表示/same result再送 | mcs | M1,M2,M6後 | adapters/sdc/release_auto_transport.py等 | M1,M2,M6 | 同上 | partial | health binding snapshot(finalize前耐久化)・report_health(SEM32/AT127同一bytes再送・ACK一致でのみpending消去)・status_dto・legacy_auto_blockedをupdate_cli check/statusへ配線済(state_root解決実バグ修正済)。11+8件pass。残: release_auto_transport.py実装(M1 transport面) | I3 |
| M9 | tagged lock/source manifest/publisher workflow/release notes | mcs | C0,C4後 | deployment/, .github/workflows/, docs/ | C0,C4 | 同上 | partial | release_publish.py 6command(inspect-event/check-acceptance/package/reserve/publish/verify-register・MCS_PUBLISH_EXECUTE=1時のみ実実行)・publication-request CI job・publisher_toolchain実測lock。48a368e7でcreate-bundle(PUB20・git bundle v2生成+header走査/bundle verify/fetch照合の多層検証)実装・a846bb76でvalidate_acceptance。inspect-eventへmain_snapshot_sha入力追加はWIP。残: release-publish.yml新設(環境mcs-release-publish事前作成=PUB04・別承認待ち)・PUB10 resolve_build_request(acceptance取得経路/publisher_policy構造未定義で保留)・manifest非循環順検証(sdc-release-lock.json欠損待ち)・tagged lock/source manifest配備側適用 | I5 |
| I1〜I6 | 製品間統合（契約/中央↔端末/段階/連続/公開/最終） | both | 各task後 | test/, integration相当の隔離試験 | C1+C6,M1〜M9 | 同上 | partial(I1契約+署名層) | I1: 契約層parity(canonical/hash_v3一致・negative同一coverage)+署名envelope双方向検証を実測(8689acd/e256740b、fixture byte一致)。I2(CSDC側): broker結合e2e(06db07b)で実HMAC device認証→select/metadata/start/status/result/healthの署名往復・select replay byte一致・flag OFF時receipt継続受領・未知device/改竄/別host拒否を実測。MCS側transport実装との接続試験はM5/M6完了待ち。I5(CSDC側): publication-chain結合試験でGitHub OIDC面(reserve→object-manifest→chunk PUT→verify→finalize→register/GitHub API合成照合)からdevice面(select→metadata→start署名grant→status→result verified→health healthy_since確立)までを1DB/storeで実測し、register済publicationがdevice lifecycle全域へ結合することを確認。I3〜I6はMCS側task依存 | I7は別承認 |

- 受入traceability: [mcs-autoupdate-v3-acceptance-ledger.json](docs/release/mcs-autoupdate-v3-acceptance-ledger.json) — acceptance-tests.json全150件+G01-G10のstatus/実装/試験/SHA/証跡を機械可読で追跡。synthetic_covered=55, partial=17, not_implemented=77, blocked_external=1（2026-11-11 f0b2ccaでCSDC側実装・試験証拠のある38件を更新、AT121/AT119と残存partial明示試験9件(AT115/116/117/118/134/141/145/127/106/040/124/107/111/130/131/133/035/101/109/125/122/123/146/104/150/015/099/038, 53e7992/7b83507/3fb70b5/7c090b6/37c70fd/75a7238/2c45932/39881aa/800570d/da90134/996af0a/03922c3/bbf7243/204e1e2/183667e/438b713/36aa917/486dc75/aa15e5e/5d0fb35/8d92db4/c001937/5969f2a/16a2aae/8c21610/10a74ed/bd42521/7ea458b/840fe01/d7ca1ce/82c70d7)を昇格。macos_native_required=16件とG09実機は合成で代替しない）。
- flag `MCS_AUTO_ENABLED`/`MCS_ROLLOUT_ENABLED`/`MCS_PUBLICATION_ENABLED`/`MCS_AUTO_ENROLLMENT_ENABLED` は全て既定falseを維持。AUTO_ELIGIBLE=false。
- v1 semantics（個別TTY承認・SPENT/UNKNOWN・DB復元同意・send/billing/attempt budget・安全gate）は変更しない。
- 実施禁止: push/PR/merge/tag/Release公開/Cloudflare本番配備/D1 migration/鍵・権限変更/実機更新・再起動/実データ変更/有料資源。

## 2026-11-11 端末テレメトリ（MCS→CSDC・個人情報なし）

- worktree: `/Users/yusuke/workspace/csdc-telemetry` @ `feat/device-telemetry`（autoupdate-v3 HEAD `a957724` 起点の別feature branch）。
- 目的: MCS側のMacハード情報・ログ・稼働情報を個人情報なしでCSDCへ送り、Consoleで表示する。送信対象の変化に耐えるモジュール構造とする。
- 契約: `contracts/telemetry/v1/`（README+JSON schema）。envelope `sdc.device-telemetry.v1`＋セクション別schema_version（hardware/operations/logs）。新情報種別=新セクション名、既存項目変更=セクション版更新、未知名・未知項目はfail-closed拒否。送信側はセクション毎の独立collectorモジュールを持つ規約。
- 実装: `fleet/telemetry.js`（セクション別validator registry・受理・保存・表示view）、`POST /v2/device/telemetry`（既存device署名認証経路・`TELEMETRY_ENABLED`既定OFF）、migration 0035 `device_telemetry_reports`、Console管理画面 `/devices/<id>/telemetry` とテナント画面 `/tenants/<t>/<i>/devices/<id>/telemetry`（観測時刻と受信時刻を区別・未受信を正常と表示しない・全値escape）。
- 防御: 個人情報・秘密・path・ホスト名・シリアル値・MACアドレスを契約で禁止。logs.messageは512字上限＋email/`/Users/`/`/home/`/`~/`を含むものを拒否（多層防御・完全検出ではない旨を明記）。16KiB上限・entries50/services16・端末毎日288件・保持7日かつ端末毎最新200件・report_id冪等（同一bytes=duplicate・異bytes=409）。
- 試験: `test/telemetry.test.js` 8件（flag gate・受理/allowlist保存・replay dedupe/conflict・検証拒否14パターン・日次budget・保持削除・認証必須・Console escape/他端末分離/空状態）。
- 残: MCS側collector/transport実装はMCSタブの別作業（契約は本branchで確定）。`TELEMETRY_ENABLED`の有効化・本番配備は別承認。

- 2026-11-11 device route error契約の修正（70e9e20）: MCS↔CSDC接続監査で、03_CONTRACTSが要求するerror応答 `mcs.release-error.v3` closed object `{schema_version,code,retry_after_ms}`（最大1KiB）に対し、brokerが内部code `{code,request_id}` を返していた不一致を検出。`fleet/releases/auto/broker.js`のcatch境界で `/v3/mcs/releases/*` のみ `AUTO_ERROR_MAP`（内部code→spec §6固定enum、未定義は5xx=STORAGE_UNKNOWN/他=CONTRACT_INVALID）経由のApiErrorへ正規化。request_id非付与・retry_after_ms=0・admin/publication面は従来shape維持。MCS `release_auto_transport._decode_error` の期待と一致を確認しagmsgでMCSタブへ通知済み。試験: e2eへclosed object形状・enum写像（404→CONTRACT_INVALID/403→SCOPE_MISMATCH/未知device→SCOPE_MISMATCH/422→CONTRACT_INVALID）のassert追加、Node 1250/1250・sandbox 1250/1250 pass。 続くinterop監査で以下も一致を確認: ①device HMAC認証(canonical text/header5種/UUIDv4/±300s)がMCS protocol._signと同一、②署名envelope {alg:PS256,kid,purpose,payload:base64 canonical,signature:PSS-384}がverify_v3_envelope期待と一致、③canonical() JS↔Python実装がbyte同一・hashAutoV3('compatibility')=ENC03 compatibility_sha256一致、④artifact応答header(content-type octet-stream/content-length/encoding無し)がtransport検査と一致、⑤status未知opは署名envelope state='not_found'で返しabort終端判定と整合。MCS側の残gap: Wire.signed_sendがReleaseAutoErrorのcode/status/retry_after_msをWIRE_SENDへ平坦化(spec §6のcode別retry分類をentrypointが適用不能) — agmsgでMCSタブへ報告済み、実装修正はMCS側lane。 追加確認: ⑥署名vector `release-auto-v3-signature-vectors.json`が両repo byte一致(diff -q IDENTICAL)でenvelope暗号interopをvector levelで実証、⑦MCS outbox/healthは`contract.canonical_typed`でwire bytesをcanonical化しておりentry sha256=sha256(canonical)=CSDC report_sha256/observationShaと一致(ack照合が成立)、⑧StatusRequest kind enum(start/prestart_abort/result)はCSDC statusObject全分岐で対応済み。 ⑨実wire検証(2026-11-11): Docker network内でCSDC broker(HTTPS+self-signed CA)↔MCS `ReleaseAutoTransport`(Python urllib)を接続する手動harness(/Users/yusuke/workspace/csdc-wire-test/, repo外)を構築し、status routeで実測 — 署名status request→200+`mcs-auto-status-v3`envelope→`verify_v3_envelope`合格(state=not_found, expected bindings=request_id/nonce/scope/operation_id/kind/object_id全一致)、tampered key→401 SIGNATURE_INVALID、malformed→400 CONTRACT_INVALIDを`mcs.release-error.v3`経由で正しくdecode。HMAC認証・TLS・envelope署名・error契約の実wire一致を確認。host port 443はDocker Desktop proxyがTLSを破壊するためcontainer network内完結で回避。select/result/health等のhappy pathはfixture seed( consent/policy/rollout/publication)が必要で未実施 — I2〜I6正式受入はMCS配線完了後。 ⑩select happy pathも実測(同日): fixtureへconsent/policy/publication/assets/rollout/assignmentの全seedを移植し、MCS `canonical_typed(SelectionRequest)`→HMAC署名→HTTPS POST→CSDCがconsent/policy/rollout/assignment/publicationを全検証して`mcs-auto-offer-v3` envelope返却(2838 bytes)→`verify_v3_envelope`合格、offer.selected.release.release_idがfixtureと一致。署名時刻はfixture NOWに揃える必要あり(broker clock固定のため)。start/result/health/artifact/metadata経路は同一機構で未実測 — harnessはseed追加で拡張可能。 metadata経路も実測: kind=attestation→`sdc.release.attestation.v1` object返却、kind=compatibility→`mcs-auto-compatibility-v3`署名envelopeを`verify_v3_envelope`で検証合格(target.release_id/profile_sha256一致)。metadata応答は署名envelopeではなく生JSON/内側envelope形式でMCS側が内部検証する設計と一致。 start経路も実測: offer.selectedのrelease/manifest_digest/compatibility_sha256/publication_id/rolloutを用い、preflight(PreparedPublic)とattempt_keyを`contract.hash_v3`で構成したStartRequestを送信→CSDCがSEM17/18照合(manifest/compatibility/preflight_sha256/attempt_keyを中央再計算・preflight.target_release/profile/control_closure/rollout canonical一致・consent gate・assignment/wave状態)を全て通過し`mcs-auto-grant-v3` envelope発行→`verify_v3_envelope`合格(SEM18 binding全一致、operation_id一致、grant_id発行)。`local_backup_evidence_id`はUuid型(Sha256ではない)に注意。残: result/health/artifact/consent/cancel-prestart。
 ⑪result/health/artifact/status実op/consent全経路も実測(同日): harnessを拡張し全device routeを実wireで網羅 — ①result: Outcome(state=unknown)をcanonical bytesで送信→`mcs-auto-ack-v3` envelope検証合格、outcome_sha256=sha256(canonical Outcome)一致(MCS canonical_typed修正94bae692の実環境実証)、state=received。②health: HealthObservation(healthy/NONE)→`mcs-auto-health-ack-v3`検証合格、observation_sha256一致。replay(同一bytes)は冪等ACK再発行(received_at一致)、同seq別bytes→409 CONTRACT_INVALID(HEALTH_CONFLICT写像)、seq前進後の旧seq→409 CONTRACT_INVALID(HEALTH_STALE写像)を実測。③artifact: ReadArtifactRequest→`fetch_artifact`で3000bytes octet-streamをsinkへstream、sha256+size完全一致(client側再hashも一致)。object storeはMap模造+2chunk seedでCSDC側chunk digest/結合再検証を通過。④status実op: kind=result(object_id=outcome.report_id)→state=pending+object_sha256=outcome canonical hash一致、kind=start(object_id=grant_id)→object_sha256 present。⑤consent 3経路: enrollment pending seed+in-process proposeEnrollmentでproposal作成後、consent-preview→`mcs-auto-consent-preview-v3`検証合格→preview fieldからStandingConsent構成→consent-confirm→`mcs-auto-consent-receipt-v3`検証合格(status=active, consent_sha256一致)でenrollment実活性化→以降のselect/startが実consentで受理されることを確認(静的seed consentからの置換えで真のend-to-end経路を実証)→consent-revoke→receipt status=revoked。制約確認: installations.installation_idは'self'固定CHECK+one_active_device UNIQUEでtenant当たりactive端末1台のためconsent flowは同一deviceで実施。未実施はcancel-prestartのみ(要第2operation・同一envelope機構は既に15回以上実証)。I2〜I6正式受入は依然MCS配線完了待ち。
 ⑫cancel-prestart含む全11 route網羅(同日): client.pyを2サイクル構成へ再構成 — op1はselect→start→cancel-prestart(PrestartAbort: start_request_id/grant_id/prepare_nonce/execution_revision束縛・reason=PREPARE_DEFERRED)で`mcs-auto-status-v3` envelope state=cancelled_prestart+object_sha256=sha256(canonical abort)一致を検証、assignmentがassignedへ復帰しop2のselect→startが受理されることを実測(op2はconfig/data_contract_sha256を変えてattempt_key分離・ATTEMPT_CONSUMED非抵触)。op2でresult/health4ケース/artifact/metadata両kind/status3種を再検証し全て合格。これでdevice route 11/11(consent-preview/confirm/revoke, select, metadata, start, status, cancel-prestart, result, health, artifact)の実wire検証が完了。harnessは/repo外の手動検証用だが全routeを1コマンドで再現可能。I2〜I6正式受入はMCS owner配線完了待ちのまま。
  ⑬publication方向の実wire検証＋register応答契約修正(同日): publish_client.pyでMCS `release_publish_api.py`実クライアントをCSDC `/v3/mcs/publications/*`へ実HTTPS送信 — ①reserve: RS256 OIDC JWT(issuer/audience/repo/ref/env/run全claim検証+固定JWKS)でpublication予約成功(code_seq/fencing採番)。②object-manifests→chunk PUT(16MiB上限内)→verifyでstate=ready。③finalize: 署名`mcs-publication-plan-v3`envelopeをMCS `verify_v3_envelope`でpurpose/pin/expected binding全一致検証、`decode_plan`合格 — **Python `hash_release_core`とJS `hashReleaseCore`のrelease_id一致を実wireで実証**(e77b6d40…)。④register: `mcs.github-verification.v3`でGitHub release/assetsを中央照合→`mcs.publication-record.v3`登録。⑤publish→device結合: `/__wire/bind`でrollout/assignmentを登録releaseへ結び、fixture_pub.jsonでclient.py全11 routeを再実行 — **公開直後のreleaseをselect→grant→artifact(公開した5000B bundle実bytes)→result/health/statusまで端末側が実wireで完走**。発見・修正2件: (a) CSDC `registerPublication`が`{...record, replayed}`を返しwire schema(mcs.publication-record.v3, additionalProperties:false)違反→MCS `parse_document`がCONTRACT_INVALIDで永久拒否。broker境界で`replayed`を除去し`x-mcs-replayed` headerへ移動(handler戻り値・既存testは不変)。spec contracts-v3.schema.jsonも同schemaでreplayed非含有を確認。(b) MCS `release_publish.authorize()/verify_register()`が1つのOIDC token(同一jti)を全requestへ再利用→CSDC `recordJti`が2件目以降409 OIDC_REPLAY — 実wireで再現確認。spec §7はrequest毎一意jti要求のため**MCS側bug**、agmsgでMCSタブへ報告(修正はMCS lane: token providerをrequest毎に呼ぶ等)。harness注入: JWKS endpoint mock・GitHub API fetcher mock・`/__wire/jwt`でfresh jti発行・memory object store(R2 get/put模造)・`/__wire/ghrelease`/`/__wire/bind` helper。
  ⑭artifactReleaseの256MiB memory merge解消(同日): `releases.js`のartifact経路が全chunkを`parts[]`へ保持し`merged`へ複写するため最大約512MiBのpeak memoryでWorker上限(128MiB)を超過する潜在blockerを解消。検証pass(1chunkずつstore.get→size/chunk_sha256照合→incremental Sha256で全体hash確定、peak≈16MiB)と応答pass(content-addressed keyから順にstore.get→ReadableStream enqueue)の2passへ変更。全体hash/size照合は応答前に完了するため検証 semantics は不変、stream中の欠損はtruncateとしてclient側artifact_sha256再hashでfail-closed。chunk読み出しは2回になるがkeyがcontent-addressedで同一内容が保証される。`Sha256`をartifact-store.jsからimport(循環なし)。試験: release-auto-{releases,artifact,publication-chain} 46/46 pass、wire harnessでartifact route再実測(sha256/size/client再hash一致)。
  ⑮object store get戻り値のraw R2互換(同日): wrangler例が想定するraw R2 bindingでは`bucket.get()`がR2ObjectBody(`.arrayBuffer()`持ち・bytesでない)を返すが、artifact-store.js/release.jsの`store.get`消費側はUint8Array前提で`bytes.length`/`digest(bytes)`が壊れる潜在bugを検出。`objectBytes()`正規化helper(Uint8Array/ArrayBuffer/`.arrayBuffer()`対応)をartifact-store.jsへ追加し4箇所のget消費を統一。`put`はR2 PutOptions.sha256と既に互換。R2ObjectBody形状mockのverify試験を追加しsandbox 1251/1251 pass、wire harness artifact route再実測合格。

## 2026-12-02 セキュリティレビュー指摘の修正

- 目的: main（`cdd6a24`）とConsole再構築PRを対象にしたセキュリティレビューの指摘（中2・低5・情報3）を修正する。認証・テナント分離の構造、DB、既存のerror codeは変えない。
- telemetry（`fleet/telemetry.js`）: セクション名を `Object.hasOwn` で照合し、`constructor` `toString` `valueOf` などの継承プロパティをvalidatorとして引かない。保存済みreportの再送は新規枠（288件/日）を使わないまま、再送を含む全要求を端末ごと1152件/日（resource `telemetry-request:`+device）に制限する。超過は従来どおり `409 STATE_CONFLICT`、duplicate/409 semanticsは不変。自由文の検査を `chip` `os_name` `os_version` にも通し、URL・絶対パス・Windowsパス・MACアドレスを拒否対象へ追加。
- 契約: `contracts/telemetry/v1/README.md` の拒否対象と上限の記述を実装に合わせて更新（schemaは不変）。**MCS側contract copyの同期が必要。**
- Console（`fleet/console.js`）: rolloutフォームの送信へ画面のCSRF tokenを付ける（従来は全操作が `403 CSRF_DENIED`）。顧客概要の監査14日推移を監査一覧と同じ許可範囲で絞る。`escapeHTML` を通していなかった値（fingerprint、同意世代、dropped_events、state_revision、診断ID、端末ID、登録ID）をescape。HTML応答へ `Strict-Transport-Security` `Cross-Origin-Opener-Policy` `Cross-Origin-Resource-Policy` `Permissions-Policy` を追加。
- publication（`fleet/releases/auto/publication-broker.js`）: chunk PUTの本文を数えながら読み、content-lengthがない要求でも16MiBを超えた時点で打ち切る。
- 任意の設定（未設定なら従来どおり）: `MCS_PUBLISHER_WORKFLOW_REFS` でpublisherの `workflow_ref` を完全一致で固定。`R0_HOST` でR0 `/v1/events` の受付hostを固定（不一致は `403 ORIGIN_DENIED`、`contracts/r0-v1.md` に追記）。
- 試験: 回帰試験を7件追加（telemetryの再送上限と拒否パターン12件、rolloutフォームを画面のscriptごと実行する試験、監査推移の範囲、escapeと応答header、chunk上限、workflow_ref、R0 host）。`npm test` 全件pass。
- PRレビューで判明したrollout画面の不具合（CSRFの修正で送信が通るようになり表面化）: 下書きの開始はactionの契約名 `activate_self` を経路に使い `400 UNKNOWN_ROUTE` になっていた。formの `data-api` を送信先にし、契約名と経路名の対応を1か所に置く。新規対象0件で新規成功件数だけが足りないstageには、`NO_NEW_TARGETS` を記録する明示skipの操作を出す（条件はAPIと共有する `stageSkippable`、サーバー側の再評価は不変）。画面のscriptごと実行する試験を3件追加。
- 残: Console再構築PRで追加された監査の時間帯ヒートマップの範囲絞り込みは同PR側で対応。試験用Node image（22.16.0）の更新、`npm run check` の対象漏れ5ファイルは未対応。

## 2026-12-02 telemetry拡張（ errors / performance / jobs / release と fleet集計）

- 目的: MCS側で追加された固定telemetryセクションを中央でfail-closedに受理し、開発判断に必要なerror数・容量・job滞留・配備版をConsoleのfleet集計で確認できるようにする。患者情報・job payload・自由文・pathは対象外。
- 契約: `contracts/telemetry/v1/` に `errors` `performance` `jobs` `release` を追加。未知セクション/未知項目は拒否し、section別validator registry・schema・README・Console表示を同時更新。MCS側contract copyとはbyte一致を維持する。
- 実装: `fleet/telemetry.js` に4 validatorを追加。Console端末telemetry詳細へエラー集計・容量カウンタ・job滞留・版情報表示を追加し、概要へ端末別最新telemetry集計を追加。保存は従来どおりsection名をキーにしたJSONでmigration不要。
- 送信側連携: hermes-mcs側はdurable outbox・同一report再送・5分間隔のerror/critical優先点検を実装。中央は順序強制せず、duplicate/409 semanticsを変更しない。

## 2026-12-02 Console UI/UX 再構築（フェーズ1）

- 目的: 全情報を1か所で把握でき、グラフと対話操作で状況を読めるConsoleへ作り替える。API・DB・権限・実行flag・CSPは不変。
- 設計: [docs/design/console-ux.md](docs/design/console-ux.md)。状況ブリーフィング、バイタルリング、イベントの流れ（全領域の時間軸）、深刻度順の自己再編、検索パレットの5点を軸にする。
- 実装: `fleet/console-ui.js` を配色トークン化しダーク対応。共通script（配色切替・検索・目次・tooltip・キーボード移動・並べ替え・絞り込み）を追加。`fleet/console.js` の自社・顧客の概要、端末一覧、監査画面を新部品へ移行。自社の端末表示は12列tableからcardへ統一。
- フェーズ2（同日・全画面へ展開）: 本文直下の見出しごとのカード化（`sectionize`）、広い画面の2列表示と「全幅で表示」、端末4画面の共通ヘッダーとtab、端末詳細の項目3群化、テレメトリの単位整形・推移線・横棒、構成と脆弱性・Web観測の並べ替えと絞り込み、操作formの枠と危険操作の区別。rollout詳細で `<code>` が文字として表示されていた既存の不具合を修正。
- 試験: `npm run check` pass、`npm test` 1295/1295 pass。全試験が生成した22種の実画面をChromium（1600px/1360px/390px、ライト/ダーク）で描画し、tooltip・検索・並べ替え・絞り込み・全幅切替を確認。`python3 test/run_sandbox.py` は固定imageが無く未実行。
- フェーズ3（同日）: 説明文を折りたたみ（`note`・panelの補足）へ移して重複を削除、inline SVGのアイコン（`icon`）、経過時刻の表示、スマホ幅のナビ折りたたみ、操作欄の横並びと診断本文削除の危険表示、案件・rolloutの共通ヘッダー、rollout画面の日本語化。接続先一覧 `/tenants` を追加（現在 `fleet.read` を持つ接続先だけを接続先ごとの既存guard＋閲覧監査で集計。新しい権限・flag・migrationなし）。
- 試験（フェーズ3後）: `npm run check` pass、`npm test` 1297/1297 pass（接続先一覧の分離・監査・経路の試験1件、新部品の試験1件を追加）。試験が生成した実画面と60接続先の合成画面をChromium（1600px/390px）で描画し、script errorと横はみ出しなし。`python3 test/run_sandbox.py` は固定imageが無く未実行。
- フェーズ3追加（同日）: 画面が主張しない内容の断り書き（「〜を意味しません」「〜とは表示しません」等）を全画面から削除し、手順と操作の影響だけを残した。接続先一覧へ配備版の分布・実行中の版との不一致・閲覧期限・状態chipを追加。並べ替え可能な表へCSV出力、全画面へ表示の経過時間と再読み込みを追加。新しい権限・flag・migration・読取りの追加はなし。rollout詳細の「10%厳守ではありません」は所有者の指示で削除した（受入台帳AT119の記載は後続のPRで現在の表示へ更新した）。
- 試験（フェーズ3追加後）: `npm run check` pass、`npm test` 1298/1298 pass（文言を検査していた試験10件を更新、部品の試験1件を追加、接続先一覧の試験を拡張）。実際のCSP headerを付けた60接続先の合成画面で、chip絞り込み・CSV出力・再読み込みをChromiumで確認。
- 履歴（同日・別PR）: heartbeat受理の間隔が15分を超えた区間を `contact_gaps`（migration 0040）へ受理と同じcommitで1行保存し、保持はheartbeat由来の記録と同じ日数（`heartbeat_days`、既定30日）、顧客データ破棄時にも削除。端末に「履歴」tab（`/devices/{id}/history`、自社・顧客とも）を追加し、接続率・途切れ・状態変化（既存の `heartbeat_transitions`）を表示。接続先一覧の候補は、現在のmembership・契約・grantを同じSQLで確かめ、全ページを通して重い順に並べる。配備はmigration 0040を先に適用する（未適用のままcodeだけ配備するとheartbeat受理が失敗する）。
- 全顧客の稼働（同日・別PR、[ADR-0017](docs/decisions/0017-fleet-health-permission.md)）: global permission `fleet.health.read` を追加（migration 0041、`tenant_id='self'` のinstallation grantだけ。自動付与なし）。このgrantを持つ自社 `operator_owner` には、接続先一覧が契約の有効な全顧客の稼働を出す。guardを含む1回のSELECTで稼働の列だけを読み、閲覧監査 `FLEET_HEALTH_VIEWED` を自社へ毎回、各顧客へ1時間に1行残す。顧客の画面と更新操作は従来どおり接続先ごとのgrantが要る。接続先一覧の要約と描画を2つの読み方で共有する形に整理した。配備はmigration 0041を先に適用する。試験: `npm run check` pass、`npm test` 1311/1311 pass（7件追加）。140顧客の合成画面をChromium（1440px/390px、light/dark）で描画し、script errorと横はみ出しなし。
- 閲覧権限の発行（同日・別PR）: 自社Consoleへ「全顧客の閲覧権限」（`/access`、`CUSTOMER_ENABLED` のときだけ）を追加。自社 `operator_owner` が自分自身に `fleet.health.read` を期限付き（8時間〜30日）で発行・失効する（`fleet/health-grants.js`、`POST /admin/v1/access/health-grants`・`…/revoke`、監査 `FLEET_HEALTH_GRANTED` / `FLEET_HEALTH_GRANT_REVOKED`）。D1へ行を直接追加する作業は不要になる。前提（realm初期化、自社契約の行）が欠けていれば画面に出して発行させない。migration・flagの追加なし。文書の食い違い2件を修正: 受入台帳AT119の記載を現在の表示へ更新、`console-deploy-source-assessment.md` に行番号が評価時点のものである注記を追加。
- 残: サポート案件詳細・段階配信の操作formの型統一、時刻の巻き戻し表示。
## 2026-12-02 telemetry正規化分析と基盤通知

- 目的: 生telemetryの短い保持に依存せず、error・容量・job滞留・版分布を開発判断へ使える形で長期分析し、異常を既存の通知経路で検知する。入力契約・患者情報境界・MCS送信側は変更しない。
- 実装: migration 0042で `device_telemetry_metrics` を追加。受理と同じcommitで `errors` / `performance` / `jobs` / `release` / `mcs` の固定カウンタと固定tokenだけを正規化し、90日保持・顧客破棄時削除。自由文・path・job payload・患者情報は写さない。
- 通知: `TELEMETRY_ERRORS`（直近reportでerror/critical 3件以上）、`TELEMETRY_DISK_LOW`（空き10GiB未満）、`TELEMETRY_JOBS_STALLED`（滞留queue最長待機6時間以上）、`TELEMETRY_MISSING`（一度送信開始したactive端末で26時間以上欠損）を既存policy/consent/outbox経路で日次dedupe。一度も送信していない端末はopt-in状態を中央で区別できないため欠損通知の対象外。
- Console: telemetry集計に直近24時間のerror負荷指標（端末×時間で最大値を取り重複優先reportで膨らまない指標）、配備版分布、error/容量/job滞留の注意端末を追加。
- 配備: migration 0042をcodeより先に適用する。未適用のままcodeだけ配備するとtelemetry受理が失敗する。

## 2026-12-14 v3自動更新の運用統合（provision auto・hardening・運用UI・telemetry拡張）

- worktree: `/Users/yusuke/workspace/csdc-v3impl` @ `feat/v3-ops-integration`。MCS側は `/Users/yusuke/.mcs-wt/telemetry-v3` @ `feat/telemetry-v3-sections`。両方ともローカルcommitのみでpush/PR/mergeは未実施。
- 目的: hermes-mcsの現行機能に対するcsdc側の欠落（調査報告2026-12-13の推奨1〜6）を全件実装する。
- item1 provision auto profile（`5233594`）: MCS mirror由来のauto入りschemaを正本採用し、欠けていた`Bundle.oneOf`のauto変体を正本側で修正。`fleet/provision-contracts.js`のpurposes/maxItemsをauto対応へ拡張。migration 0043でDB CHECK制約にautoを追加（配備はmigrationをcodeより先に適用）。 vectorsは`Three`→`Four known public profiles`へ更新、positive 31/negative 104。
- item2 v3 hardening統合: `feat/v3-ops-gaps`/`feat/v3-publication-reconcile`の9件をcherry-pick（telemetry差分はmain先行のため破棄）。admitOperationのauto slot制限、旧4family guardのauto未解決slot拒否、publication suspend/resume・GitHub再照合・署名鍵用途分離を統合。runbookのmigration一覧を0043まで更新。
- item3 v3運用UI（`cf9526d`）: `/auto`運用画面を追加。enrollment提案・policy作成（JSON貼付→preview→sha256→確定）・publication suspend/resume・acceptance登録・rollout作成フォーム・端末詳細のv3 enrollment状態表示。`MCS_AUTO_ENROLLMENT_ENABLED`/`MCS_ROLLOUT_ENABLED`/`MCS_PUBLICATION_ENABLED`で面別表示。
- item4 telemetry拡張（csdc `ccffa9e`+`cedc52f` / MCS `d55f2866f`）: 契約に`host`/`llm`/`extraction`の3セクションを追加しsections上限8→11。中央は独立validatorでfail-closed維持、raw JSON保存のみで`device_telemetry_metrics`正規化はしない（長期fact化する場合は固定列・保持・削除の同時設計が必要）。Console端末詳細に3パネル追加。MCS側は`collect_host`/`collect_llm`/`collect_extraction`とloopback probe配線を実装し、MCS生成reportが中央validatorを通る相互検証済み。**配備順序: 新MCSが3セクションを送る前に中央csdc側を先に更新する**（逆方向は8セクションsubsetとして受理される）。
- item5 mirror整合修復（MCS `3a7dcf9ec`）: provision/diagnostics/restart-registration/telemetryの写しを正本とbyte一致へ再同期。`artifact-manifest.schema.json`は製品側コードが参照しないため非収録のまま（OpenAPIと同じ出典記録扱い）。`telemetry/README.md`を`sources.json`台帳へ追加。packet_sha256等のcentral配布provenanceは過去の受領記録なので変更しない（前例305e66809の手順）。mcs-auto/v3 treeは全件byte一致済みを確認。
- item6 ログmessage列（`edf3527`）: telemetryログの「内容」列を1件でも`message`がある場合だけ表示する実データ駆動へ変更。MCS senderがmessageを送らない現状では列自体が出ず、契約能力と実態の両方に正直な表示。
- 試験: `npm run check` pass、Node 1391/1391 pass、`test_sandbox_sources.py` OK、`run_sandbox.py`（colima起動・pinned image pull済み）1391/1391 pass。MCS側はruff固定版・`ci/gates.py` 13/13・provision positive 31/negative 104・restart-registration 17/17 reject・frozen assertion全件を直接実行で確認（pytestは稼働MacのI/O競合規約により未実施）。
- 残（設計空隙・次の判断）: ①`mcs_auto_enrollments.profile_raw`をINSERTする正規経路が未実装で、enrollment行自体もテストではSQL直接seed。migration 0022はprovision統合側の所有と書くが実経路がない。②未マージだったhardeningの統合は完了したがrunbook AT148の「証跡が揃う」判定は実機受入時の確認。③両repoともpush/PR/mergeは未実施で、ユーザー承認が必要。

## 2026-12-21 MCS telemetryの隔離相互接続試験

- 目的: Tailscale経由のケアボード導入後も、MCSからCSDCへのデータ連携が端末発の外向きHTTPSで成立することを、実MCS製品コードの署名・collector・senderと中央Workerの実応答で固定する。Tailscale自体は中央送信経路に使わず、inbound公開経路としても触らない。
- 実装: 隔離interopの中央peerへ `/v2/device/telemetry` を追加し、telemetry report/metrics/activityの検査を追加。client側で同意済みtelemetry policyと完全合成のhealth/logを作り、実MCSのcollector・TelemetrySenderから11固定sectionを送信する。現在MCSのimport closureに合わせて選択sourceを更新した。MCS製品コードと中央のruntime契約は変更していない。
- 試験: `python3 test/run_mcs_interop.py --mcs-checkout /Users/yusuke/.mcs` 成功（7項目、Python 3.14.10、container正常終了・削除、source前後hash一致）。`npm run check`、`python3 -m unittest discover -s test -p test_sandbox_sources.py`、`python3 test/run_sandbox.py` 1391/1391 pass。
- 境界: self登録と合成データのwire互換性確認であり、実HTTP/TLS、Cloudflare配備、実Mac/Keychain、顧客有効化、Tailscale/network egressの実測ではない。実環境では中央Workersの公開HTTPS endpointと端末からの外向き443到達が必要。

## 2026-12-21 telemetry Consoleの情報整理

- 目的: MCSから受信できるようになった11固定sectionを、開発・運用で確認する目的別に整理し、未受信端末を含むfleet状態をConsoleだけで読み取れるようにする。API・schema・保存境界・権限・flagは変更しない。
- 実装: 端末telemetry詳細を「最新レポートの整理」「実行状態」「リソース」「処理状況」へ再編し、最新reportの確認条件・対象section数・前回からの変化・メモリ/LLM slot/抽出カバレッジのmeterを追加。error数・semantic待機・通知未確定・ディスク空きの固定閾値をKPIへ集約し、受信鮮度とjob滞留のしきい値を `TELEMETRY_FRESH_MS` / `TELEMETRY_LATE_MS` / `TELEMETRY_QUEUE_STALLED_SECONDS` として共有。受信履歴のsection名を日本語化。
- fleet概要: 未受信端末を集計表から外さず「未受信/未取得」として残し、有効端末のvital strip・状態分布・error負荷・版分布・注意端末へMCS/LLM健全性を追加。狭い画面ではtelemetry KPIを1列にし、端末見出しの長いIDを折り返す。
- 試験: 新規合成試験2件を追加。`npm run check` pass、`python3 -m unittest discover -s test -p test_sandbox_sources.py` pass、`python3 test/run_sandbox.py` 1393/1393 pass、`python3 test/run_mcs_interop.py --mcs-checkout /Users/yusuke/.mcs` pass。合成画面を1200px/390pxで描画し、390pxでdocument/body scrollWidth=innerWidth・`.scroll`外の右側はみ出し0件を確認。
- 補足: Impeccable detectorは既存design systemの側線accent（banner/kpi/chip）を警告したが、今回の変更で新規導入したものではなくConsole全体の既存patternなので、この変更では保持した。`.scroll`内の表は狭い画面で内部横scrollする既存設計を維持する。

## 2026-12-21 telemetry/Consoleのself-test本番限定適用

- 目的: ユーザー明示の本番適用指示に従い、telemetry受信とConsole表示改善だけをself-test本番環境で確認する。MVP全体の本番受入、顧客有効化、支援・更新・防御などの実行系機能有効化は範囲外。
- 適用: `68249aca4bc4008180604e3cd0361f4305715b8a` を `sdc-fleet-ingest` / `sdc-console` へwrangler deploy。D1 `sdc-fleet-self-test` へ `0042_device_telemetry_metrics.sql` と、空表再構築を個別承認された `0043_provision_auto_profile.sql` を適用し、0001〜0043まで揃った。
- 実データ確認: ユーザーが全11固定sectionのtelemetry送信を明示承認。MCS側 consent は active/enabled、初回 `SDC_TELEMETRY_ACCEPTED` を2026-12-21T15:00:10Zに確認し、17:59 UTCまでに5件・5 sequence・11 sectionを中央D1で確認した。ingest `/health` は200、Console未認証requestはAccess loginへ302。
- 記録: `docs/release/telemetry-console-20261221-deployment.json` を追加し、`docs/release/production-gates.md`・`production-gates.public.json`・`readiness.md` を現行状態へ更新した。release-gate試験は限定例外のrecord参照とgate IDを検査する。
- 検証: `npm run check` pass、`python3 -m unittest discover -s test -p test_sandbox_sources.py` pass、`python3 test/run_sandbox.py --name 'production-gates|implementation matrix'` で対象3件 pass（隔離control成功、fail/skip/cancel 0）。
- 残: 独立レビュー、Access/IdP/MFA受入、費用照合、FileVault/専用ユーザー、backup内容検査、rollback/復旧実演、性能・障害・撤去の実受入。PROD-02〜15は閉じない。

## 2026-12-22 telemetry/Consoleのリファクタリング

- 構成: Console共通の値整形を `fleet/console-format.js`、telemetryの表示を `fleet/console-telemetry.js` へ分け、全端末集計のSQLを `fleet/telemetry.js` へ移した。固定しきい値の判定は `telemetryFindings` に集約した。
- 署名: `fleet/releases/apply-signatures.js` にあったRSA-PSS envelopeの複製を削除し、`fleet/support/signature-codec.js` を使う。
- 修正: 報告に無い項目を全端末集計で正常と表示していた誤りを直した。`npm run check` の列挙漏れ5件を補い、実ファイルとの一致を試験する。
- 検証: 整理の前後で合成66画面のHTMLが完全一致（表示修正は対象の2端末だけが変化）。隔離合成試験 1394/1394 pass、MCS相互接続 pass。
- 残: ローカル `main` と `origin/main` の分岐の統合、自社・顧客の概要画面の重複、Consoleの埋め込みscriptの分離。
- 追加修正（同日）: Wranglerのbundleが挿入する `__name` のため、本番ではConsoleの検索・配色・全幅・表の並べ替えなどの補助機能が起動していなかった。dry-runのbundleをChromeで動かして再現し、修正した。26時間超の受信遅延は端末詳細でも要対応にした。
- 独立レビュー（Claude Opus）: 配備可。指摘を受け、MCS実行状態の異常・26時間超の遅延・待機件数の欠けを全端末集計で見落とさないようにした。minifyしたbundleでは補助機能が動かないため、配備で `--minify` を使わない。
- 適用: `638f543` を `sdc-console` へ再配備した（[記録](docs/release/console-20261222-deployment.json)）。隔離合成試験 1397/1397 pass。Access認証後の実画面は未確認。
- 配備後の修正: 受信途絶が7日を超えると報告本文が保持期限で消え、遅延警告も消えていた。受信記録から判定し、途絶と未受信を分けて出す。この修正は `sdc-console` へ未配備。隔離合成試験 1398/1398 pass。

## 2026-12-22 ローカルmainとの分岐の整理

- 調査: ローカル `main` だけにあるコミットのうち、実行コードで `origin/main` に無いのは運営側テナント管理（`424e909`・`ddb1b98`）だけだった。自動更新系の各変更は、別コミットとして `origin/main` に入っている。
- 移植: branch `feat/tenancy-admin-integration` へ統合した。migrationは本番適用済みの `0036_mcs_auto_rollout_scope.sql` と番号が重なるため `0044_tenancy_admin_requests.sql` とした。画面とAPIは `CUSTOMER_ENABLED=true` のときだけ開く。
- 文書: ローカル `main` だけにあった `AGENTS.md`・`CLAUDE.md` の整理と受入台帳の2026-11-20更新も移した。台帳のcommitは `origin/main` 側の同じ変更へ読み替えた。
- 独立レビュー（Claude Opus）: 初回と再確認でmerge不可の指摘を受け、範囲を絞った。有効な契約の停止・失効は `requestTenantStop` だけに任せ、2件目の設置先と端末情報の表示は外した。担当者の失効・役割変更で古い権限を失効させ、変更は顧客の監査画面にも出す。
- 有効化前の判断: 同意期限が切れた契約は、更新も正式停止もできない。運営者が自分へ顧客の権限を付与できる扱いも、ADRで決める必要がある。
- 状態: 0044は未適用、Consoleへの配備もしていない。
