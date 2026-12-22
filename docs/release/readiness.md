# MVP リリース準備状況

更新: 2026-12-21。**MVP全体の本番適用は全該当阻害解消を条件に承認済みで、現在も未準備。R0 enforce OFF。** 例外として、2026-12-21にはユーザー明示に基づき、self-test本番環境へ自社1台のtelemetry受信とConsole表示改善だけを限定適用した。これはMVP全体の本番受入や実行系機能有効化ではない。個別の過去証拠は記載日のsnapshotであり、現行の有効化判断は[production-gates.public.json](production-gates.public.json)を正本とする。

条件付き適用の基本方針は[ADR-0010](../decisions/0010-conditional-production-acceptance.md)。初回対象は現在の自社Cloudflareアカウントと自社Mac1台。後続のユーザー指示で既存のworkers.dev検証環境を本番先に確定した。月額追加費用上限は未指定で、新しい有料資源・プラン変更は行わない。[本番阻害台帳](production-gates.md)を現在の有効化判断の正本とし、下の各段階の過去証拠はその候補・範囲に限定して再利用する。

最新の[中央全体レビュー](full-review-20261024.md)で4件を修正し、559/559、失敗/skip/cancel 0、125pathの前後hash一致を確認。CodeRabbit125/125と後続2fileの独立差分確認を完了した。新候補は未配備で、実D1は0001〜0003のみ。コードの検証完了とMac・性能・障害・復旧の正式受入は別に追跡する。

中央R4bは523/523・116path固定。MCS所有者報告のR4a runner/watch1333成功、R4b純契約/署名588成功は別集計で、製品Runtime接続・実HTTP/実鍵/実D1・Mac受入は未完。R6中央閲覧画面は[追加14件を含め一括537件成功](r6-console-results.json)、CodeRabbit3/3指摘0、合成画面の通常幅・390px表示とキー操作を確認。全仕様139要件の完成や本番有効化を宣言しない。

[最終通信状態観測](r1-pr06-final-observation.md)は約24時間・290標本、固定項目の異常0。性能/通信量/障害/復旧の受入を代替しない。FileVaultは2026-10-24現在もOFF。本人依頼の[Mac設定手順](../runbooks/mac-production-preparation.md)を作成し、設定完了と製品移行の照合を待つ。既存限定検証の逸脱は本番に継承しない。

## 出典

正本は[実装着手仕様 v2.0](../specs/implementation-v2.0.md)。元のcf-autodefense-mvp.zipとレビュー/契約/evidenceは未提供で、ユーザーが新規作成を指示した。[出典台帳](source-inventory.json)に原仕様のSHA-256と未入手原本を記録する。新しく作るファイルを元のZIP/旧11テストや過去の実行証拠と称さない。

## 段階gate

| 段階 | 実装 | 合成試験 | 独立レビュー | 実機受入 | 有効化 |
| --- | --- | --- | --- | --- | --- |
| R0 安全修正 | 新規基線で実装済 | 55成功/0失敗/skipなし | 初回・修正差分の確認済 | 未実施 | OFF、実provider自動write拒否 |
| R1 自社Mac1台の状態監視 | Fleet配備・MCS組込済 | Cloud最新89件、観測tool4件成功。旧Mac候補77件 | 初回・差分・復帰・配備時変更確認済 | D1/Access/登録/定期送信を確認、正式受入は未完了 | 自社検証ON、正式有効化false |
| R2 | ローカル実装済、中央／Connectorを別repoで開発 | 中央137件・Connector関連162件成功、静的検査成功 | 中央integrationの内部読取り1回・指摘修正。第三者監査ではない | 実feed/追加配備は未実施 | 新機能は未配備 |
| R3 | 既存ソフトウェア機能をローカル実装済 | 中央234件・Connector416件成功、失敗/skip各0、固定source不変 | native MCSの2所見を修正。MCS所有者が新delta独立5green・版vector19合格を報告 | 実D1/Keychain/顧客/通知delivery/復旧実測は未実施 | false、通知adapter未接続・既定OFF |
| R4a | 中央実装済、製品runner/watchは所有者1333合成成功。実HTTP相互接続待ち | 中央344成功・fail/skip0・88path固定、Worker dry-run build成功 | 抽象Oracle助言を実装/合成で照合。新規全体監査なし | Mac/OpenSSL相互接続・実D1/配備は未実施 | false |
| R4b | 中央API/DB/Console接続、製品Runtime待ち | 中央全523成功。製品純契約/署名は所有者588成功 | 中央shape/clockと製品scopeの個別確認。全体第三者監査ではない | 実HTTP/実鍵/実再起動未実施 | false |
| R4c-1 | 型付き資料転送の中央ローカル実装（[ADR-0013](../decisions/0013-r4c-local-integration.md)） | [部品結果](r4c-storage-results.json)・[中央結果](r4c-central-results.json)、763/763合成 | 中央のみ。MCS provider/保存先・実R2・実鍵/pin配布は未接続 | 未受入 | `SUPPORT_TRANSFER_ENABLED=false`。[運用手順](../runbooks/r4c-transfer.md)の前提と手動対応を満たすまでOFF |
| R4c-2 | 設定差分（[ADR-0014](../decisions/0014-r4c-configuration-local-integration.md)）。中央API・0017・Console・共通未解決枠まで | [中央結果](r4c-configuration-central-results.json)、904/904合成（[契約結果](r4c-configuration-contract-results.json)は履歴） | 中央のみ。製品ownerの適用/復帰・登録・真正pin配布・実D1 0004〜0017は未接続 | 未受入 | `SUPPORT_CONFIG_ENABLED=false`。PROD-15、[運用手順](../runbooks/r4c-configuration.md) |
| R5a | 署名付きリリースの純契約と検証部品（[設計](../design/r5-release-updates.md)、[構成](../design/r5a-contract-layout.md)） | [結果](r5a-contract-results.json)、1014/1014合成。中央の耐久state・読取り配布は[結果](r5a-central-results.json)、1028/1028合成で受入・専用試験追加後の最新1030/1030（[中央構成](../design/r5a-central-layout.md)、既定OFF） | 製品の取得/検証・bundle検査と既存owner、真正root配布、実D1適用は未接続 | 未受入 | 更新機能OFF。実鍵・配布・実機の受入まで有効化しない |
| R5b〜R8 | 全仕様の実装対象。R5b/v3自動更新は中央・製品の多部品が実装済み、R6は中央実装済み、R7/R8は未実装 | v3自動更新・R6は合成部品中心。R7/R8は未実装 | 範囲ごとに追跡。古い台帳だけで現行を判断しない | 未受入 | 機能ごとのgateを満たすまでOFF。v3はW14起動接続・実wire・runtime proof・実機gateが残る |

2026-10-23の半日時点では、13時間50分・168標本の通信継続に異常を観測していない。現在版のConnectorは独立した開発cloneで関連90件成功（Python 3.14.9）。[中間判定と実測値](r1-pr06-midpoint.md)は当時の記録として保持し、後続の開発判断はADR-0003を適用する。

R0の新規合成基線ではF01〜F06とR0-01〜08、安全不変条件、停止競合、永続化失敗、遅延ADD、所有権、IPv6/ページ不完全を実際の状態遷移で検証する。試験の存在だけでgateを合格にしない。元実装の11件保持/過去6failとの同等性は原本未提供のため検証不能。

## 残る実環境gate

- Cloudflareの費用上限/アラート、edge制限、MFA。既存workers.dev環境の本番利用は2026-10-24にユーザーが明示指定。現在のAccess保護・全公開hostの受入を確認し、WAFは保留。
- 自社MacはFileVault無効・専用ユーザーなしの逸脱で検証中。AUTH-02を満たす正式受入とは扱わない。
- 失効競合、offline、鍵交換中断、CPU/RSSのp95・24時間FD/通信量、撤去と接続前後の業務p95。
- R3の実D1 migration 0004〜0007と故障注入、実Keychainのlock/再起動/ユーザー切替/移行、実顧客同意・公開・通知deliveryは未実施。ソフトウェアのtenant分離/保持/停止は合成検証済みで、実運用受入とは分ける。
- 独立backupの保持・鍵保全・復旧演習、RPO24h/RTO1営業日の実測は未実施。OPS-RECOVERYは手順記述まで。診断7日保持はR4a中央で実装・合成確認済、実D1での保持・削除は未受入。
- 後続署名/更新/防御/支援とcase/artifact/download/R2等の全経路分離は該当段階で別実装・受入。

配備と自社Macの状態送信は承認された範囲で実施済み。患者データ・顧客端末・WAF書込は対象外。ローカル試験や通信の成功から正式受入や医療情報取扱い適合を推定しない。

## 2026-12-21 telemetry/Consoleの限定適用

self-test本番環境で、MCSからの全11固定section telemetryが中央へ実際に受理・保存されることと、再編したConsole表示を含むWorker配備を確認した。D1 migrationは0001〜0043まで揃い、初回受理後も継続したreport受信を観測した。詳細は[限定適用記録](telemetry-console-20261221-deployment.json)と[本番阻害台帳](production-gates.md)を参照する。

この確認はpassiveな監視経路の限定適用であり、R1自社監視betaの正式受入やMVP release-readyを意味しない。Access/IdP/MFA、費用、FileVault/専用ユーザー、独立レビュー、backup/rollback、性能・障害・復旧の実受入は残る。

## R0 の現在の証拠

[固定基線](../../evidence/baseline.json)、[合成試験49件のTAP](../../evidence/r0-synthetic.tap)、[隔離条件](../../evidence/r0-runtime.json)。初回候補の記録。現在の受入証拠は後述のcandidate 2と55件の最終TAPを参照する。旧ZIPの試験結果は含まない。

修正候補: [candidate 2](../../evidence/r0-candidate-2.json)、[55件の最終TAP](../../evidence/r0-final-synthetic.tap)、[初回独立レビューと対応](../../evidence/r0-initial-review.md)。初回の49件・原基線も保持する。

[R0差分の独立レビュー](../../evidence/r0-delta-review.md)で指摘解消・同一hashを確認し、R0のローカル合成受入を完了した。実D1での`changes()`、実API、実負荷、歴史的互換性は未確認のまま。次段階R1の実装は許可範囲内で進める。

## R1 の進捗

Fleet専用primary D1、HMAC、AES-GCM、登録の二重承認、nonce/receipt/sequence、失効競合、鍵交換、受付上限、Access JWT/role/CSRFと管理画面を実装。初回独立レビューとOracle助言を反映した。配備時のredirect/固定User-Agent/概要/JST変更も独立レビューし、要確認一覧のMCS停止見落としを修正。固定Node 22.16.0の隔離runnerで現在89件成功、失敗/skipなし。

MCS読取り調査と隔離候補77関連試験・全域ruff・安全gate10/10・mine/readme検査を経て、ユーザー承認でliveへ組み込んだ。その後MCS側でSDCがcommitされ、確認時HEAD `2464e310`はtracked clean。ConsoleにKEKを渡さず、実行命令API・R2以降のsecret/bindingは作成していない。

実D1のmigration/FK/一括取消、実Access認証、Mac登録/定期送信を確認した。現在の管理画面は390px幅・Tab focus・5画面の表示を確認済み。約24時間の状態観測は[最終記録](r1-pr06-final-observation.md)に固定済み。ただし状態/通信のCSVはCPU/RSS/FDの計測ではなく、接続前の業務基準値もない。正式受入条件を満たしたとは判定しない。[PR06結果](r1-pr06-results.md)、[観測票](r1-pr06-load.json)を参照する。

半日の観測中にMCSのtransport deadlineとPythonの版が更新された。現行HEAD `e541b697`を独立cloneに固定して関連90件を検証したが、過去の全観測が同一候補だったとは主張しない。今回のD1直接再照会はcode 7403で失敗し、ブラウザ操作経路もtimeoutしたため、中央側の最新状態を直接再確認できていない。端末側の最新認証ACKと、過去に実施済みの中央受入は分けて記録する。

中央とConnectorを[ADR-0002](../decisions/0002-repository-separation.md)どおり分離した。R3後は独立clone `/Users/yusuke/workspace/hermes-mcs-sdc` を416件候補として凍結。製品側のConnector/storage/CLI/tests/serviceは同じHerdrのMCS/Codexが `~/.mcs-wt/v1.1.0` で引継ぎ受領済みで、CSDCから並行編集しない。中央API・共通契約・vectorはCSDC/Codexが継続所有する。

## R1 の固定成果物

- [Cloud結果](r1-cloud-results.json): candidate 2、87pass。
- [Mac結果](r1-mac-results.json): candidate 5、77関連pass、[組込みpatch](../../integrations/hermes-mcs/README.md)。既存baseへの`git apply --check --cached`成功。
- [Mac独立レビューと最終停止guardの検証範囲](../../evidence/r1-mac-delta-review.md)。最終の狭い停止guardは指摘案どおり親が反映・回帰検証し、追加のレビュー連鎖は行っていない。
- [PR06の資源・受入・停止手順](../runbooks/r1-self-acceptance.md)。実行承認は受領済み。実際の対象・承認された逸脱・未設定の費用条件は [環境票](r1-pr06-environment.json) で追跡する。
- [現在のPR06候補hash](../../fleet/deploy/pr06-candidate-20261023.json)。上のcandidate 2/5とZIPは、配備時変更より前の履歴として保持する。

全MCS suite/Hermes SDK CIは本タスクでは未実施。FileVault・専用ユーザー、24時間CPU/RSS/FD/実byte量と業務p95、実際のoffline/失効競合/鍵交換中断/撤去は未受入。MVP全体のrelease-ready/enabledとは扱わない。

## R2 の証拠

[結果と固定hash](r2-results.json)、[Connectorの検証](r2-inventory-results.json)、[設計と上限](../design/r2-inventory.md)。取得・保存・照合・表示まで合成で検証した。既存heartbeat契約を維持し、実feed通信、追加配備、顧客有効化を合格と推定しない。R3の最終結果では公開版ラベル拒否と共有quotaの後続修正も固定した。

## R3 の固定成果物と残件

[統合結果](r3-results.json)、[中央の結果](r3-tenancy-results.json)、[Connector最終結果](r3-mcs-marker-binding-results.json)、[公開版検証結果](r3-inventory-version-results.json)を正本とする。中央はNode 22.16.0の固定offline Dockerで234成功、53pathの最終hash一致とnpm checkを確認。ConnectorはPython 3.14.9・pytest 9.1.1の既存隔離runnerで416成功（10.08秒）、25pathのhash一致、全域ruff・10 gates・生成文書・差分検査を確認した。

現在のmembership/grant/tenant/device/environmentをprimary SELECT/CAS内で照合し、Keychain marker v2をroot/endpointへ束縛する。破損JSONは副作用前に拒否し、非公開versionは採取・lock・cache・中央受信・外部照会・表示/exportから除外する。global quotaはinventory/feed/通知と共有し、heartbeatの専用枠と失効・解除の先行処理を維持する。停止・保持・解除unknown・復元quarantine、通知の世代重複抑止/6h/max3/未達と受付の区別を合成検証した。migration 0005の全行保持ASSERTとrollback、0006/0007のDDL/FKも合成の範囲で確認した。

MCS nativeの独立レビューでmarker copyとprivate-versionの2所見を確認し、修正後の416件候補を固定した。CodeRabbitは初回minor1を修正し再レビュー0所見まで実施したが、後のnative修正とは同じbytesではない。新deltaはMCS所有者が24path/hash一致・独立5greenとversion vector19件の開発受入を報告した。当方から製品側テストは再実行していない。Oracleのmigration一般助言は実D1の検証証拠ではなく、第三者セキュリティ監査とも呼ばない。

旧[383件候補](r3-mcs-integration-results.json)・旧patch・途中230件結果は履歴として保持する。R3の `implementation_complete=true` は既存ソフトウェア機能を指し、運用必須条件の完了ではない。実通知adapterは未接続で外部送信なし。実環境gateを残したまま、[R4設計](../design/r4-support-contract.md)に沿う機械可読契約・code・合成試験のローカル実装へ進む。

## R4a 中央の固定候補

[結果票](r4a-results.json): 344成功、fail/skip0、88path全hash一致。case同意/担当/現在権限、署名・一回grant・ACK喪失/同ID衝突、取消のCAS競合、診断7日保持を合成確認した。署名はBrokerだけで行い、Consoleは承認DB記録まで。16個のpending登録CAS競合subscenarioもこの結果に含む。

[機械契約](../api/support-openapi.yaml)と[運用手順](../runbooks/r4a-support.md)をMCSへ引継ぎ済み。制御vectorは規範fixtureで全SUP実行の証明ではない。Mac runner/固定OpenSSL・公開vector相互接続、実機/実D1、追加配備・顧客有効化は未完了。

R4a bootstrap/端末receipt登録/個別approval/device_epoch/本文なしstatusの中央344件・88path固定を追加。製品側の新契約vector/runnerをMCS所有者が受け入れるまで、R4a全体/実機/配備/顧客有効化は未完。詳細 [bootstrap結果](r4a-bootstrap-results.json)。


## 2026-10-24 初回公開設定とERR-01〜07の中央統合

中央ユーザーの追加承認で、初回provisionの個別配布・現在head/鍵ACKと支援CAS、独立同意による固定診断イベント・案件別16KiB資料を接続した。[provision結果](provision-results.json)と[ERR結果](diagnostics-results.json)に固定する。

最終一括は660/660成功、失敗・skip・中断0（既存559＋provision63＋ERR38）。152pathのhashは前後一致し、AGENTSは不変。CodeRabbitは同じ33差分を2回完走、初回4minorを修正。最終minorの一覧60/UTC日制限は運用契約に明記し、native差分で照合した。schemaのrevoke下限、共通error/415、5xx observer、暫定migration読込みのほか、導入後flag戻しと非同期画面拒否も修正した。Console/ingest/Supportのisolated local dry-runと静的検査は成功。合成HTMLの自社/顧客画面をChrome1200pxで確認し、送信操作は行っていない。

実D10014/0015、真正issuer/channel/pinと運用呼出元、独立observer sink、MCSの製品接続・実機・復旧、正式なMac/Access/MFA/費用/性能等の該当gateは未受入。新機能はOFF、本番適用・実鍵発行・追加課金は未実施。[初回導入手順](../runbooks/initial-provision.md)と[Mac準備](../runbooks/mac-production-preparation.md)を使い、合成成功を実環境成功へ昇格しない。
