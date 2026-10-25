# R4b: 個別変更同意と再起動wire候補 v1

2026-10-23。**中央API・DB・個別変更同意・現在許可CASを接続し、523件の一括合成試験が成功。製品Runtime接続、実機受入、有効化は未完**。旧R4a JSON/schema/vector、署名3用途と7routeを変更しない。基礎境界は[r4b-restart-contract.md](r4b-restart-contract.md)。本候補の型検査・署名検査は現在許可・人の承認・owner真正性・実行成功の証明ではない。

## 版・用途・共通型

CJSON/厳格UTF-8/ASCII/安全整数/重複key・BOM拒否、深さ8、signed payload 8192 bytes、制御body 16384 bytes。時刻はUTC epoch ms、負のゼロ不可。UUIDは小文字hyphen付きv4、runtime世代はhyphenなし32hexのv4、alive continuationは別の32hex token。hashは64hex SHA-256。

新署名用途は `restart-operation` / `restart-execution-grant` / `restart-consent-preview`。方式はPS256（RSA3072/e65537/SHA256/salt32）、署名文字列は既存と同じ `SDC-SIGNED-v1\n<purpose>\n<kid>\n<CJSON>`。新用途だけの独立pin listを使い、旧pinへの自動追加はしない。署名helperは閉じた型/hashを検証し、Brokerは現在許可CASを保存してから署名済bytesを返す。任意bytes署名APIは追加しない。

共通束縛 `B` は次の18field（schema_versionを除く）:

`product, audience, tenant, installation, device_id, environment, case_id, claim_id, key_id, realm_epoch, policy_epoch, device_epoch, case_epoch, local_consent_epoch, service_revision, params, capability_revision, consent_revision`

product=`hermes-mcs`、capability_revision=`sdc-support-restart-capabilities-v1`、consent_revision=`sdc-support-restart-consent-v1`。scopeとepochの型は既存R4aと同じ。`service_revision`は正の安全整数。`params`は完全に閉じた `service_id=mcs.standalone, expected_runtime_generation=<32hex v4>, effects_profile=mcs.standalone.restart.v1`。候補IDの構文受理を登録済みと扱わない。

`E`（署名verifyの独立expected）の必須15fieldは、Bからproduct/capability_revision/consent_revisionを除いた全項目。追加expectedはpayloadに実在するfieldだけをCJSONで一致させる。空expected、必須欠落を拒否する。Eは登録正本・既存trusted case/local stateから渡し、受信payloadの複製を使わない。

## hash DAGと個別同意

各recordは以下に挙げたfieldだけを持つ。`schema_version`は全て異なり、旧R4a fallbackはない。

- **intent** (`sdc.support.restart-intent.v1`): B + `operation_id,type,purpose_code,requested_by,inspection_id,inspection_hash,completion_timeout_ms,issued_at,not_before,expires_at`。type=`service.restart`、purpose_codeは既存固定5コード、requested_byはactor hash、inspection_idはUUID、inspection_hashは登録時のraw inspection request hash。completion_timeout_ms=`900000`は追跡の初期上限で、性能保証・強制kill・再実行許可ではない。最大30分。
- **approval** (`sdc.support.restart-approval.v1`): B + `approval_id,intent_hash,approved_by,approval_kind,issued_at,not_before,expires_at,approval_hash`。approval_kind=`individual`のみ。最大30分、intentの時刻範囲内。
- **preview** (`sdc.support.restart-consent-preview.v1`): B + `operation_id,preview_id,intent,approval,intent_hash,change_consent_id,change_binding_hash,issued_at,not_before,expires_at`。最大5分でintent/approvalの期限を超えない。Bは内包intent/approvalと完全一致。
- **operation** (`sdc.support.restart-operation.v1`): intentと同じfield（schema_versionのみ変更）+ `intent_hash,approval_id,approval_hash,approved_by,change_consent_id,change_binding_hash,local_change_receipt_id,change_accept_id,preview_id,preview_payload_hash,local_change_receipt_hash,payload_hash`。各IDはUUID。
- **grant** (`sdc.support.restart-execution-grant.v1`): B + `operation_id,intent_hash,payload_hash,approval_hash,change_consent_id,change_binding_hash,local_change_receipt_id,change_accept_id,preview_id,preview_payload_hash,local_change_receipt_hash,grant_id,grant_request_id,receipt_id,admission_id,owner_generation,issued_at,not_before,expires_at`。最大30秒、operation/approval/acceptanceと現在許可の期限へclamp。receipt/admission/ownerは独立したローカル永続admissionと一致させる。

`intent_hash=H(CJSON(intent))`。operationからintentへ戻すときは上記追加12fieldを除きschema_versionをintentへ戻す。`approval_hash`はapproval自身からapproval_hashだけを除いたCJSON。`payload_hash`はoperation自身からpayload_hashだけを除いたCJSON。`preview_payload_hash`は検証済みpreview payload全体（preview IDと一時時刻を含む）のCJSON hash。署名envelopeの認証は別に検証し、PSSのランダムsignature bytesをdigestへ混ぜない。

`change_binding_hash=H(CJSON({schema_version:'sdc.support.restart-change-binding.v1',intent_hash,approval_hash,change_consent_id,claim_id,key_id}))`。preview IDと一時的なpreview時刻は含めない。対象・期限・service・副作用はintent/approval hash経由で束縛される。previewを取り直してもintent/approvalの期限や権限は延びない。個別receiptは実際に確認したpreview IDとpayload hashへ固定する。同じbindingの別previewへ付け替えない。effects profile v1の意味を不変にし、変更は新profile版とservice_revision・再承認で扱う。deviceのHMAC秘密値やそのhashは送らず、不変key IDと現在credential/ciphertextのDB guardで束縛する。

順序は、ローカルの明示的なplanning同意で許可済みの受動metadataをinspectionとして報告→中央が安定intentを作成→中央個別approval→署名preview→人がservice/世代/副作用/期間を確認→端末で個別変更receiptを耐久保存→accept/CAS/ACK保存→operation取得→admit→fresh preflight→grant/CAS→同じalive continuationによるSPENT/直前再検査→実開始。診断receiptは変更許可へ昇格させない。

## 制御要求の候補

全てPOST `/v2/support/restarts/` 配下、transport HMACと固定host/no-redirect/no-proxyは既存の閉じたtransportを継承する。[API schema](../../contracts/support/restart-api.schema.json)・[OpenAPI](../api/restart-openapi.yaml)と中央handlerを接続済み。request schema_version=`sdc.support.restart-control.v1`。

| kind / suffix | schema_version以外のexact field |
| --- | --- |
| inspection / inspections/report | inspection_id, case_id, service_revision, local_planning_consent_id, preflight |
| preview / cases/preview | preview_id, operation_id |
| accept / cases/accept | accept_id, preview_id, change_consent_id, change_binding_hash, local_change_receipt_id, preview_payload_hash, local_change_receipt_hash |
| poll / requests/poll | poll_id, case_id |
| admit / operations/admit | admission_id, operation_id, payload_hash, receipt_id, owner_generation |
| grant / operations/grant | grant_request_id, operation_id, payload_hash, receipt_id, admission_id, preflight |
| report / operations/report | report_id, operation_id, payload_hash, receipt_id, state_revision, state, observed_at, result |
| status / operations/status | status_id, operation_id, payload_hash, receipt_id, report_id |

IDはUUID、hashは64hex。preflightは既存restart-preflight v1のexact shape。inspectionは明示したローカルplanning同意の申告で、中央が人の確認を独立に証明したことにはしない。結果は型付き受動情報だけで、R4a診断へfieldを追加しない。初期inspectionで現在対象を報告することと、変更に同意することは別である。

純control validatorはpreflightの構造・鮮度を検査するだけ。現在の権限・登録・ready判定・同一planの照合は、中央の現在DB CASおよび製品ownerが独立expected/承認済みplanで行う。grant前とdrain前に15秒以内・未来でない正本witnessを取り直す。初回snapshotを個別承認中に使い回さない。

**accept ACK** (`sdc.support.restart-acceptance.v1`) は `accept_id,preview_id,operation_id,change_consent_id,change_binding_hash,local_change_receipt_id,preview_payload_hash,local_change_receipt_hash,state,accepted_at,expires_at`。state=`accepted`、accepted_atは初回DB受理の時刻でpreviewのnot_before以上・expires_at未満、現在より未来を拒否する。expires_atはintent/approvalと現在許可の最小期限。受理済previewは5分経過後も保存済みACKと照合でき、operation/変更同意の期限を5分へ短縮しない。同ID同raw bytesの再送は元ACK、違うbytesは409、再送で延長しない。operationのchange_accept_idはACKのaccept_idに一致。

## service登録と現在権限

**registration** (`sdc.support.restart-registration.v1`) のexact fieldは `product,tenant,installation,device_id,environment,service_id,effects_profile,service_revision,state,realm_epoch,policy_epoch,device_epoch,causal_evidence_supported,not_before,expires_at`。stateはactive/revoked、activeかつ有効期間内・全対象と世代が一致する場合だけ候補となる。causal_evidence_supportedは明示booleanで、真正なsupervisor因果証拠を出せない場合はfalse。falseでも他条件下の再起動開始は可能だが、結果をsucceededへ確定しない。構文検査だけで現在登録や許可を確定しない。中央/製品双方がprofileの実副作用を受け入れるまで実登録はしない。

profileは既存supervisor・lifetime lockを維持し、抽出worker/設定済LINE WORKS等のdrain、scheduledの600秒待ちとTERM後10秒、Connectorの既存終了追跡、更新/command intake/既にrestart中の拒否を含む。具体的なowner hookと保護仕事の競合を製品ownerが受け入れる。中央はcase担当・顧客個別approval・device/key/claim・全epoch・service_revisionをgrantの一回消費CASで再検査する。診断とrestartをまたぐdevice単一未解決枠、未消費取消/期限掃除、消費済みunknown保持を維持する。

## 固定結果と因果証拠

**result** (`sdc.support.restart-result.v1`) はexactで `operation_id,payload_hash,receipt_id,grant_id,service_revision,params,generated_at,start_receipt_id,started_at,drain_completed_at,old_owner_exit_at,handoff_receipt_id,handoff_parent_receipt_id,successor_runtime_generation,supervisor_launch_id,successor_launch_id,ready_observed_at,readiness,error_code`。

receipt IDと各観測時刻、successor世代はnull可。readinessはunknown/ready/not_ready、error_codeはNONE/IN_PROGRESS/PRECHECK_FAILED/START_WINDOW_EXPIRED/DRAIN_INCOMPLETE/HANDOFF_UNKNOWN/READINESS_FAILED/RESULT_UNKNOWN。時刻がある場合はgenerated_at以下、存在する順序は started→drain→exit→ready。handoff IDとparentは両方nullまたは両方UUID、parentはstart_receipt_idと一致する。successorは期待世代と異なるv4。supervisor_launch_idとsuccessor_launch_idはUUIDまたはnullで、後者があれば前者と完全一致する。既存supervisorが実際に観測したexit→当該operationのlaunch対応と、起動されたsuccessorの同じlaunch IDの返答を要求する。予定markerや保存済みoperation IDの転記、新世代/PID/時刻の近さだけでは因果証拠にしない。既存ownerがこの証拠を提供できなければunknown。

report stateはrunning/succeeded/failed/unknown、revisionは正の単調値。resultがあれば外側operation/hash/receipt/observed_atと一致し、generated_at=observed_at。succeededはresult必須、start/drain/旧owner終了の全時刻とstart/handoff receipt、異なる次世代、supervisorのlaunch IDと同じIDのsuccessor確認、ready時刻、readiness=ready、error_code=NONEの全てが揃う場合に限る。NONEの不完全なresultを成功へ補完しない。`validateRestartOutcome`はoperation/grant/receipt/service_revision/paramsの全束縛、開始がgrant窓内であること、現在registrationのcausal_evidence_supportedも照合する。純構造・hash照合は、ownerが生成した因果証拠の真正性や実プロセス終了を証明しない。

SPENTは実開始の証拠ではない。OS終了/起動とdurable receiptを原子的にしたとは主張しない。証拠のcrash窓はunknown、同一grant再dispatch/新ID再実行なし。追跡deadlineは初回acceptのaccepted_at+900000msへ固定し、grantの開始窓もその期限を超えない。15分は能動的な追跡待ちの初期上限であり、時間到達を終了・未開始・再試行可の証拠にしない。副作用を期限超過だけで強制killしない。

case終了・期限後は新しい収集/適用を止める。消費済みreceiptの現在資格による本文なしstatus・固定unknown等のresult:null報告を保持する。succeededに必要な結果が得られない場合はunknownのままとし、案件終了を成功にしない。結果metadataの保持/墓標・既知pregrant照合は中央DB接続時に同時に実装する。

## v1の実行所有者を固定する

MCS所有者の具体的設計所見82b8fb14b399419d88585d9d3911080cを受け、v1は**生存中の既存Runtimeが最終grantを取得し、その同一operation continuationがdrainへ入る方式だけ**を採用する。foregroundは人の確認/ローカルreceiptまでを担い、grantを先取りしてmailboxへ保存・転送する方式をv1へ含めない。

admitのowner_generationはそのRuntime内の復元不能なRAM reservationのtokenで、runtime_generationやlocal consent CAS世代と別。Runtimeが自分の生存予約/現在登録/期待世代/許可/期限を照合し、grant取得、永続SPENT、fsync後の最終再検査、native workの受付閉鎖と実drain遷移を同じownerの直列化境界で行う。最終検査から遷移まで別キュー/待機を挟まない。HMACやtokenの構文はRuntime起源・生存性の証明ではなく、実owner hookと異常回復の受入を要する。

native commandは既存の同期admission gateとqueued/runningの実寿命を扱い、runtime.childrenやasync cancel/Host.closeの返却だけで終了済みとしない。v1 preflightのcommand_intake_in_progressは受付中だけでなくqueued/runningの実寿命全体がbusyであることを含み、update_in_progressはmarker読みだけでなく実admission barrierを正本にする。旧status booleanの名前が同じことを、新しいowner gate受入の根拠にしない。update入口はupdate.lock→run.lockの既存順序を保ち、restart予約との短いCAS/barrierを実入場時に照合する。HTTP/本人入力中にglobal file lockを持たず、保護childのkill短縮・新launcherで競合を隠さない。これらは製品owner実装/検証の未完条件。

## runtimeの必須検証

既存R4a相互拒否、用途/鍵/版/未知field、approvalとintentのhash DAG、対象/世代/profile/service_revision差替え、診断同意流用、accept ACK紛失/再送/期限延長、preflight鮮度・未来・ready拒否、grant時刻/同継続/receipt、取消・復元・key rotation CAS、SPENT crash・因果証拠欠落・結果ACK喪失・保持後のstatusを分けて受け入れる。

[中央統合結果](../release/r4b-central-results.json)はcurrent-guard・migration 0013・Consoleを含む合成証拠である。製品owner・実HTTP/実鍵・非本番Mac・実D1・顧客有効化は未完。共有ホスト警報の診断中は新しい重い試験を開始せず、MCS担当へ連絡してslotと実行時期を調整する。

## ローカル個別変更receiptと保存ACK

localReceipt (`sdc.support.restart-local-change-receipt.v1`)はB + `operation_id,intent_hash,approval_hash,change_consent_id,change_binding_hash,preview_id,preview_payload_hash,local_change_receipt_id,change_accept_id,confirmed_at,expires_at,receipt_hash`。receipt_hash自身だけを除いたCJSONのSHA-256を使う。operation/grant/accept/保存ACKは同じreceipt hashを束縛する。confirmed_atは確認したpreview窓内、server accepted_atはそれ以降かつ同じpreview窓内。local receiptの期限はintent/approval以内、ACKの期限はさらにlocal receipt以内。

保存済みlocal receiptとACKは不変に解決し、IDだけの再割当て・JSONの後編集を許さない。初回acceptが確認したpreviewで期限内に完了したことを現在scopeで照合し、ACK紛失は同じID/bytesで照合する。受信したACKの妥当な範囲内の時刻差替えを純helperだけで検出できるとは説明しない。DB保存ACKとの完全一致、HTTPS認証と現在のCASはruntime gateとして残る。

## Oracle一般助言の採否

`restart-consent-hash-dag`（browser/GPT-6-pro/Pro、2026-10-23 11:41:34 UTC完了）は私有source/実データを含めず相談した。[保存した助言](../../test-results/r4b-wire-oracle-design.md)を根拠に、確認したpreview payload hashとlocal receipt hash、operation単位の単一承認/開始予算、SPENT耐久化後のowner直列化境界内での最終検査、真正supervisorの因果証拠を必須条件へ反映する。既存supervisorが証明できない因果を、新しいlauncherや自動再実行で補わない。

取消の確定点は既存仕様どおり中央のgrant現在許可CAS。以後の最大30秒はin-flightであり、中央caseの即時closeが既発行grantを端末から回収する保証はしない。端末は実開始直前まで現在ローカル許可と期限を検査する。case終了後のreconciliationを新しいinspection/readiness probeの許可へ拡張しない。


## 中央APIの固定と時刻境界

[ADR-0009](../decisions/0009-restart-central-integration.md)と[中央結果票](../release/r4b-central-results.json)が現在の接続正本。8 device POSTと、self/customer各5 admin POSTを専用response schemaへ固定した。statusの現在値は `operation: {state, state_revision}`、未保存reportは `null`。accept ACKは専用acceptance型を直接返す。grant失効は4xxとし、null grantを成功応答にしない。

DBの秒精度とサーバーのミリ秒時刻を照合し、accept ACK→grantの順序を保つ。鮮度/開始期限はDB秒区間末尾でも成立する条件で確定するため最大999ms早く拒否し得る。現在許可・scope・鍵・登録失効のCASは維持し、端末時計のずれを自動補正したとは扱わない。実DBの0013適用と独立restart鍵の真正配布は未実施。
