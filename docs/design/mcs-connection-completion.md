# MCSとCSDCの接続・診断・遠隔対処を完成させる計画

2026-10-31。対象は現在のローカルMCSとCSDC。接続、情報取得、エラー確認、承認した遠隔対処を、それぞれ製品コマンドから結果照合まで通す。実装完了と実環境の有効化を別に判定する。

## 調査開始時の根拠

MCSの調査基点は `bdda250e0f692faabb0ec29afe3159ec25e619be`。主作業ツリーにはopsの配置変更など他担当の差分があるため、調査結果だけでそのツリーを固定候補とは扱わない。

- `adapters/sdc/connector.py` と `mcs/ops/sdc_cli.py` に登録、heartbeat、inventory送信がある。support/restart公開設定の取り込みと診断同意のコマンドもある。
- `mcs/ops/sdc_diagnostic_events.py` はConnectorの固定結果を受け取れるが、tickの呼出し元は観測値を渡していない。接続障害を自動診断へ渡す経路が欠けている。
- `mcs/ops/sdc_support_diagnostics.py` の `connectivity.status.v1` は常に `unknown`。既存の通信結果を観測時刻付きで読む処理が必要である。
- 再起動の計画と個別変更同意はCLIへ接続している。`mcs_standalone/runtime.py` の `restart_execute` は製品から呼ばれず、`adapters/sdc/restart_execution.py` の結果REPORT/STATUSにも製品の呼出し元がない。実行の開始だけの追加では完了しない。
- 中央の登録、配布、定型診断、固定エラー集計、個別再起動のAPIはある。`fleet/provision.js` の `configureProvisionAuthority` を呼ぶ信頼済み運用処理と、中央障害の固定DTOを受ける実observerは未接続である。

このMacの設定を値の出力なしで調べたところ、監視は設定・有効化され、登録状態とendpointの記録がある。一方、公開配布設定、支援、再起動、診断同意の記録はない。これは初回導入の不足を示す観測であり、現在の認証や通信成功を証明しない。欠落した記録を既存の同意として作成しない。

このMacでは `runtime_mode` が未指定で、`mcs/core/mcs_runtime.py` の既定によるHermesモードである。standalone専用再起動の接続だけでは今回の端末の遠隔対処は完成しない。Hermesの確認済み稼働情報と、既存の署名付き更新・復旧ownerへ製品コマンドを接続する作業も対象とする。Gatewayを無条件に再起動したり、standaloneへ自動移行したりして代替しない。

既報の不足schema、契約README、service helper fixtureの3件は、調査基点では修正されている。schemaは中央正本のSHA-256 `32fc9964701b22082a7ba28e3f47e6dbda3d39568738d81038d78b5ae1cffc0c` と一致する。今回その修正や過去の試験を繰り返さず、変更後の統合候補に必要な検証を行う。

## 実装する順序と受入条件

| 工程 | 実装・接続する内容 | 完了を示す証拠 |
| --- | --- | --- |
| 1. 現地の不足表示と接続観測 | 選択したstate rootの登録、配布、診断・支援同意を確認し、不足する既存導入手順を案内する。Connectorの固定codeと元の観測時刻を診断へ渡す | 実tickの合成試験。503、認可拒否、時刻ずれ、再開、同じ観測の重複、欠落・古い情報を確認し、秘密や自由文が出ない |
| 2. 接続・稼働診断 | 既存ownerの確認済み観測から固定DTOを組み立てる。通信の成否、版、通知の状態ごとに情報源と時刻を保持する | 正常・古い観測・不正形式・owner交代での回帰。過去ACKを現在の接続成功へ、組立時刻を観測時刻へ読み替えない |
| 3. 再起動の実行開始 | 本人の開始と個別同意を起点に、同じ生存Runtimeが現在登録・鍵・操作・承認を照合して既存実行部品を一度呼ぶ | 製品コマンドを通る合成試験。正常1回、停止、期限、別世代、更新競合、SPENT後の再実行拒否。grantをCLIのmailboxから引き継がない |
| 4. 再起動の結果照合 | 既存REPORT/STATUSと保存receiptを接続し、実終了から同じlaunch系列の後継起動までを確認する | ACK喪失、同じID/hashの照合、無関係な後継、終了だけ・起動だけの試験。不足する証拠は `unknown` のまま保持する |
| 4a. Hermesでの遠隔対処 | 現モードに対応する既存R5のP2部品を製品コマンド・更新/復旧ownerへ接続し、必要なP3の取得・適用・結果確認を実装する | 現在鍵・受入実装hash・登録証明・個別同意・一回grantを照合する合成試験。適用後のloaded版、失敗/中断時の同じjournal・結果不明を追跡し、standaloneだけの成功で代替しない |
| 5. 初回の真正配布 | 非HTTPのauthority設定helperを信頼済み運用処理へ接続する。期待する旧hash/revision・承認ID・現在realmを照合し、用途別公開設定を既存Consoleから配る | 初回、再送、旧基線不一致、失効・取消・期限切れの合成試験と、承認された実導入でのstatus/ACK照合。真正なpinと外部基線を別に確認する |
| 5a. R5適用authorityの運用 | 既存の `configureApplyAuthority` を非HTTPの運用callerへ接続する。公開pinsとowner・端末登録証拠を含むbinding hash、旧整数revision、承認ID、realmを照合する | 初回、再送、単調更新、旧基線・realm不一致の拒否、応答欠落後の同じreceipt照合、全tenantの未grant取消とgrant済みの保持。実設定・秘密鍵・端末証拠は別途確認する |
| 5b. 鍵更新後の配布確認と後継資料の導入 | 現在鍵・device epochと保存済みACKを区別し、同じroot/enrollment/profileの次世代資料を旧証拠を保持して導入する。中央の既存発行・ACK APIを使い、元のID/bytesを上書きしない | R1のprepare/commitを通る合成鍵更新、旧ACKの保持、旧epoch拒否、現在head/前世代の照合、明示した次世代発行と現在鍵ACK、導入途中の障害とconsumer/未解決操作の保護。期限内外と3profileを確認する |
| 6. 中央自身の障害確認 | 固定enumと10分単位の時刻だけを、D1とは独立した承認済みobserverへ渡す | D1障害、observer停止・遅延・ACK不明、自由文排除の試験。送信先と保持の運用条件は導入前に確定する |
| 7. 相互接続と受入 | 現候補のCLI、validator、耐久receipt、中央認証・認可、provider、結果照合を通す | 隔離した合成相互接続、独立レビュー、候補hash固定。続いて許可された非PHIの実HTTP・Keychain・Macで機能ごとの結果を確認する |

遠隔対処は既存の定型診断、`mcs.standalone` の個別再起動、署名付き更新など、中央と製品の両方で受け入れた操作へ接続する。現時点で任意shell、自由な設定変更、患者情報や生ログの送信を実装済みとは扱わない。再起動で直らない障害には、既存の更新・復旧経路への接続と、その操作に必要な個別承認を追跡する。

## 担当と検証

ユーザーは今回、接続・診断・遠隔修正に必要なMCS側変更をMCSタブの通常登録で実装する例外を選択した。製品source・製品試験・変更fragmentはMCS側、中央契約・API・中央試験・この計画はcsdc側で扱う。別リポジトリ登録の制約を、別identityや空の所有一覧で迂回しない。既存センサーの2ファイルは保持する。

MCS側への引渡しは `be2c29e9e0764caab1a0879a0623a9a2`。送信は成立しているが、担当登録・着手・検証完了は受け手の証拠で確認する。製品の候補SHAと所有pathを受け取り、必要な中央契約差を照合してから共有部分を変更する。

Hermes対象の追補は `40a67217accd442fb2263466ac51d522` で送信した。最初の引渡しは受け手の受領を確認したが、正式な担当取得や実装開始はまだ確認していない。

テストは既存の隔離runnerと完全合成データを使い、関連対象を節目に一括実行する。実DB、実資格情報、Keychain、業務ログへテストを接続しない。成功済みの同一bytesに対する検証は再利用する。配布やサービスの再起動は、実装の試験とは別の実操作として扱う。

## 残る確認と完了判定

目標全体は未完了である。現在のローカル情報だけでは、稼働中中央の設定・鍵・版・経路、真正配布の完了、実診断結果、遠隔対処の完了を確認できていない。実運用の成功を示すには、選択した同じ端末・案件で、認証済み情報の取得、既知の固定エラーの表示、承認した操作の結果までを確認する。

[実D1結果](../release/r5b-real-d1-results.json)は記録時点で0019まで19本・pending 0と固定SQL probe成功を示す。[本番阻害台帳](../release/production-gates.md)と[準備状況](../release/readiness.md)の「0001〜0003のみ」「後続未適用」は古い観測であり、現在のDB状態を示す値として使わない。この過去結果も、現在のDB・HTTP・実機での受入を代替しない。

## 中央の運用CLI候補

工程5の非HTTP callerを `e07a7cd` で実装し、`45734a0` で末尾空行だけを除去した。[運用手順](../runbooks/initial-provision.md)のCLIは、既定では公開承認JSONを検査し、明示した適用時だけ専用proxyから既存helperを呼ぶ。対象DB、旧hash/revision、承認ID、全tenantのactive配布headを失効させる影響を照合する。結果不明と後始末の未確認を保持する。

構文検査、隔離source選択、独立レビュー、期限・子プロセス実終了・symlink起動を含む新10件と既存1068件の一括1078/1078が成功した。失敗・skip・中断は0。初回の1件はJSONオブジェクトのprototype差による比較失敗で、項目と値をcanonical比較するよう訂正し、失敗分の確認後に一括実行した。最後の空行除去に実行時の変更はない。

これは運用callerの合成環境での検証であり、実Wrangler proxy・実D1への適用、真正な外部基線、実配布、MCSの接続を証明しない。MCSへの承認範囲は `03d843465e2545e28a4a6fb3caa4ecc7` のpacketでも引き渡した。製品側の担当・成果、工程1〜4a・6〜7と実環境の確認を続ける。

## 中央の固定エラー出力候補

工程6のアプリケーションからの出力を `07c1b8d` で接続した。既存の診断フラグが有効な場合に限り、schema・固定component・固定code・10分単位の時刻をWorkerの標準ログへ渡す。委譲先のrelease/apply/transfer/configurationと、定期処理の初回D1照会失敗も同じ分類処理を使う。factoryでobserverを省略した場合の未設定状態と、元の応答・例外は維持する。

新6件を含む隔離一括1084/1084、失敗・skip・中断0、構文・source選択・独立レビュー・文書推敲を確認した。ログ保存や外部通知を自動で有効にせず、実配備・ログ受領・永続保存・警報の確認は未実施である。[運用手順](../runbooks/platform-faults.md)に確認方法とmetadataの扱いを記載した。

MCS側は承認manifestの照合を終え、受動観測・不足表示と、製品owner接続を別の束として通常登録する準備中と報告した。登録済みの担当・所有path・候補SHA・実装成果はまだ確認していない。

## 現MCSとの隔離接続試験

指定checkoutのMCS Connector・Store・Transportと中央Workerを、固定imageの2つのoffline containerで接続した。署名とbodyはMCSが作ったbytesをそのまま渡し、中央の実応答を返した。登録と明示同意、heartbeatの受信と時計確認後の観測値保存、応答欠落時の重複防止、保存障害後の再送、認証拒否による停止、明示切断の6項目が成功した。初回の時計未確認heartbeatを正常な観測値へ昇格させないことも確認した。

Python 3.14.10、選択sourceの実行前後hash一致、両containerの正常終了と削除を確認した。runnerのsource読取りと通信期限の回帰6件も成功し、独立レビューのblocking 3件は修正後0となった。結果は `test-results/mcs-interop/result.json`、手順は[隔離接続試験](../runbooks/mcs-isolated-interop.md)にある。

これはself登録と合成データによるwire互換性の結果である。実HTTP・Mac/Keychain・診断の製品呼出元・遠隔修正の受入には使わず、上記のMCS実装と実行条件を引き続き追跡する。

2026-12-21には、同じ隔離経路へ同意済みtelemetryを追加した。実MCSのcollectorとTelemetrySenderが11固定sectionを組み立て、署名済みのbytesを変更せず中央へ渡し、中央の受理・raw保存・`device_telemetry_metrics` 正規化・activity記録と、送信側outboxの空化を確認した。合成canaryは中央へ出ない。中央peerの許可pathへ `/v2/device/telemetry` を足し、現在MCSのimport closureに合わせて選択sourceを更新しただけで、中央の製品runtime契約やMCS製品コードは変更していない。

## R5適用authorityの運用候補

工程4aの中央依存を調べ、`configureApplyAuthority` が試験以外から呼ばれていないことを確認した。MCSの製品callerだけを接続しても、現在authorityが必要な登録証明取得・計画・poll・grantは通らないため、工程5aを追加した。

既存の非HTTP運用CLIへ、専用schemaの公開承認JSONによる適用authorityの設定を接続した。旧provision schemaとUUID revisionを維持し、新schemaの整数revisionと区別する。公開設定だけを受け取り、期待する旧hash/revision・承認ID・realmを既存helperへ渡す。結果不明とproxy後始末を分け、同じ承認の再照合を保持する。[手順](../runbooks/release-apply-authority.md)に、全tenantの未grant操作取消と、grant済み・結果不明の保持を記した。

新7件を含む隔離一括1091/1091、失敗・skip・中断0、82.0秒/上限90秒、211pathの前後hash一致を確認した。初回の全体試験は90秒で停止し、container終了0だけでは試験完了を立証できないため受入しなかった。対象試験を確認した後、途中出力を保存する測定を加えて同じ90秒上限で再実行した。初回の停止原因は確定していない。結果は `test-results/apply-authority-operator/result.json` に保存した。

候補 `b152011` はcodex2が独立に読み、ローカル候補に限りACCEPT、blocking 0と返却した（連絡 `88d734c32c9b42b79406fab8cd17b88e`）。現在commitの管理下210pathと、Git管理外の固定入力 `fleet/deploy/pr06-candidate-20261023.json` 1件を区別して照合した。登録時のfile_hashesはnullで、その時点との比較は未検証である。

初回のGit blob照合はこの固定入力で停止したが、後続のverify完了記録を発行した手順ミスがあった。全211件の保存済みhashと、管理下210件の候補blobを再照合し、固定入力1件を別記録として結果票を訂正した。sourceや試験内容は変更せず、固定入力をstageしていない。

実D1への適用、配備済み設定・実鍵・真正なowner/端末証拠の確認、MCS製品callerと実遠隔対処の受入は残る。

## MCS側の設計返却と鍵更新後の追加不足

MCSの設計タスク `release-v110-csdc-approved-connection-design-20261031` が完了し、成果 `csdc-connection-design-20261031.json` のSHA-256 `d52d9bbfb273cb4ad308c594084343d333b099f9fe1754253d88557737930a0b` を照合した。これはsourceを編集しない設計成果で、製品の実装担当・所有path・候補はまだ未確定との返却である。受動観測、接続診断、本人開始と同じ生存owner、REPORT/STATUSと因果結果、不足表示の5点を既存経路へ接続する計画である。初回表示だけを完成条件にはしない。

設計で挙がった旧ACKの扱いを調べ、中央とMCSの追加不足を切り分けた。R1の鍵更新は `policy_epoch` を増やし、旧support/restart資料は現在のepochに合わなくなる。旧資料のACK/statusは、保存済みreceiptを再照合する前に拒否される。monitorでは過去receiptを再取得できるが、旧key IDを現在鍵のACKへ読み替えられない。中央の現在性の条件は維持する。

中央には現在headのCASで次世代資料を発行する経路がある。一方、現MCSの `provision.py` は読取りと `prepare_import` で初回世代に限定し、既存slotと異なる資料を拒否する。登録後のmonitor再importも保留する。したがって、[初回設定手順](../runbooks/initial-provision.md)に記載した再発行は中央だけでは完了せず、MCSの後継導入が必要である。既存の同一資料の再承認は同じreceipt・ID・時刻を保持するため、新しい現在鍵ACKを自動生成する手段には使わない。工程5bでこの不足と回帰を追跡する。

codex2の独立読取りでも、旧ACKの不変性と初回世代限定を確認した（連絡 `0927bceebd654d7fae2241fe3bc5564a`）。中央の実R1更新によるepochの変更を追加で共有し、期限内なら別IDだけで再ACKできるという案をsupport/restartへ一般化しないよう区別した。OracleはbrowserのGPT-6/Pro指定で開始したが、入力欄待ちのterminal errorとなり、回答は取得していない。

中央のR1 prepare/commitと配布APIを通る3profile×旧import期限内外の合成6件を追加し、一括1097/1097、失敗・skip・中断0、79.1秒/上限90秒、211入力の前後hash一致を確認した。旧ACKを保持し、monitorの履歴再送とsupport/restartの旧epoch拒否を分け、同じroot/enrollmentで明示した次世代資料の現在鍵ACKを確認した。初回の新6件は試験用heartbeat時刻の小数秒が既存形式に合わず失敗し、秒単位形式へ修正して失敗分を確認後に一括を再実行した。中央の製品コード・受入条件は変更していない。結果は `test-results/provision-key-ack/result.json` にあり、MCSの後継導入や実環境の成功を示す試験ではない。

## 2026-11-03 再開時の現物照合

接続・情報取得・エラー確認・遠隔修正を完成させる目標を再開した。以前のMCS checkout `~/.mcs-wt/main-consolidation-20261028` は現存しない。現在の稼働用 `~/.mcs` は `2673b767b9cba56a0ca169eeebe1d0c6c63143e6`、開発用 `~/.mcs-wt/v1.1.1` は `ba599c48e1d498c4e192af7e6e05c1380fbdda72` で、確認時は両方とも変更なしだった。以後の製品実装・検証は、MCSの規約どおり開発用worktreeで扱う。

配布、Connector、再起動の結果処理、CLI、診断、Runtime、更新ownerに関係する10ファイルのSHA-256は、両checkoutで一致した。CSDCは `721bd0d0c209eac74248539c597d2c135777726d` のままで、中央の後継配布、現在鍵の照合、署名付き端末登録の照会、再起動・更新のREPORT/STATUSは実装済みである。今回の不足は次の製品経路に残る。

| 工程 | 現在の不足と次の接続先 |
| --- | --- |
| 1. 観測と不足表示 | `mcs/ops/sdc_cli.py` は `connector.tick()` の返却値を使わず、診断providerへ `connector_observation` を渡していない。登録・配布・各同意の不足をまとめる表示も必要である。`adapters/sdc/connector.py` の状態時刻はcodeが変わったときだけ更新され、backoffでは通信しない。返却codeを現在時刻で包まず、実際の試行時刻と同じ観測の重複を区別する。Connectorと関連試験もMCS側の担当範囲を照合する |
| 2. 接続・稼働診断 | `mcs/ops/sdc_support_diagnostics.py` の接続診断は `unknown` を返す。Hermesでも確認済みownerの観測へ接続されていない。元の時刻、現在owner、情報が欠けた場合と古い場合の扱いを保って接続する |
| 3〜4. 再起動と結果 | `mcs_standalone/runtime.py` の `restart_execute()` と、`adapters/sdc/restart_execution.py` の `metadata_request()`・`record_metadata_ack()` に製品callerがない。同じ生存Runtimeの実行入口から既存REPORT/STATUSと因果結果の照合までを接続する |
| 4a. Hermesの遠隔対処 | `mcs/ops/mcs_update.py` の更新pipelineは、現在はcapabilityから既存の適用・merge・post-mergeへ接続済みである。`release_apply_owner.py` も後継と結果不明を保持する。一方、`_prepare_native_plan()`・`_run_native_release()` に製品callerがない。既存本体を再実装せず、製品入口と現在性・本人開始・個別同意・結果照合を接続する |
| 5b. 後継導入とACK | `adapters/sdc/provision.py` は初回世代と既存slotの同一bytesだけを受け付け、保存ACKを現在資格の確認より先に返す。後継資料の原子的な導入と現在鍵ACKを実装し、旧receipt・consumer・未解決操作を保持する |

開発候補の選択した16ファイルを使い、既存の隔離接続試験を1回実行した。登録・heartbeat・応答喪失・保存障害・認証拒否・明示切断の6項目が成功し、sandbox controls、選択sourceの前後hash一致、両containerの正常終了・削除も確認した。旧結果を保存してから実行した。今回の結果は `test-results/mcs-connection-20261103/interop-result.json`、現物照合は同ディレクトリの `resume-audit.json` にある。CLI、診断provider、後継導入、遠隔実行、実HTTP・Mac・Keychainの受入はこの試験に含まれない。実装が変わらない中央1097件の一括試験は再実行していない。

MCS製品実装は、既承認のMCSタブでの通常の担当登録を引き続き必要とする。現在の担当・所有ファイル・実装候補の返却は未確認である。独立したagmsgチーム間の直接送信は現行の公式手段にないため、今回の依頼はユーザー経由で引き継ぐ。別チームへの追加登録や旧codex2の自動移譲で代替しない。CSDC側は製品候補が固定された後に、上表の製品callerを使う隔離相互試験を追加する。中央mockによる代替や既存の現在性条件の緩和では目標を完了にしない。
