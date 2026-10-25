# R4c-2 CENTRAL: 設定差分の中央API・保存・共通枠

作成日: 2026-10-24。状態: **中央ローカル実装（実環境未受入）**。対象は中央のローカル実装のみ。正本は [ADR-0014](../decisions/0014-r4c-configuration-local-integration.md)、[R4c-2設計](r4c-configuration.md)、[CONTRACT受入結果](../release/r4c-configuration-contract-results.json)。CONTRACT の793/793は型・署名の合成受入であり、本書のAPI、0017、Console、製品owner、実機の受入ではない。

旧R1/R4a/R4b/R4c-1のwire・署名family・vector、provision v1は変えない。受入済みの `config-wire.js` / `config-signatures.js` と対応schema/vectorを再利用する。新しい汎用実行engine、scheduler、設定全置換、任意path・URL・shell・自由ログを追加しない。

## 1. 有効化と現在権限

`CONFIG_PROFILES` の `support-poll` は候補であり、現在は `registered:false`。30/60秒、1キー、最長30分、`mcs.support-profile` という型だけでは、実在するownerのlock・世代・原子書込み・復帰を証明しない。

実装する外部policyは閉じた `sdc.support.config-policy.v1` とし、正の `policy_revision` と `registrations`（0または1件、空は取消のみ）を持つ。登録tupleは `product/config_profile_id/owner_id/owner_revision/owner_evidence_sha256` のみ。先頭3項目は候補の固定値、owner_revisionは正の整数、evidenceは小文字64hexとする。候補と一致し、製品所有者が確認した実装・受入資料の固定digestがあるtupleだけを許す。digestは承認資料の参照であり、実機attestationではない。現時点ではその資料が未取得なので有効な登録を作らず、提案以降を拒否する。登録実績をfixtureや推測したrevisionで埋めない。

この登録tupleはcode ownerのprovenanceであり、各deviceへの実導入や現在のprofile/capabilityを証明しない。現在それを示す既存の正本は無いので、restart service登録、inventory、enrollment、provision v1から推定しない。外部policyには別の閉配列 `device_registrations` を持たせ、信頼済み導入担当が確認した `registration_id/product/tenant/installation/device_id/environment/claim_id/key_id/realm_epoch/policy_epoch/device_epoch/config_profile_id/owner_id/owner_revision/capability_revision/device_evidence_sha256/not_before/expires_at` を登録する。IDはUUID、scope/値域はpure contract、evidenceは小文字64hex、時刻はepoch milliseconds、件数は最大16件で同一device/profileの重複は禁止。policy全体の厳格JSON raw/CJSONはともに16KiB以下とし、件数・最長scope・bytesを同時に満たすfixtureを実装受入で確認する。内容は固定の導入/owner能力受入資料の参照でありattestationではない。資料が未取得なら空配列とし当該deviceを拒否する。この正本の追加はconfig専用の外部導入設定だけで、製品からの自己申告や新しいHTTP登録口ではない。

外部 `SUPPORT_CONFIG_POLICY`（上記両配列を含む）、専用pin集合・signing kid、audience、固定Support/Console host、`REALM_EPOCH` を束縛する。policyと公開pin集合はそれぞれのCJSONをSHA-256へ落とし、その2digest・signing kid・audience・固定host・realmを閉じたauthority-binding recordで再hashし、0017の `support_config_authority` の現在revision/hashと毎回照合する。管理HTTPに登録・鍵入力APIは増やさず、信頼済みローカル導入関数だけが、旧revision/hash、承認ID、単調増加する新revisionをCASする。`support_config_authority_receipts` は承認IDとrealm/revisionの再利用を禁止する。外部policyの差し替えだけ、DBの復元だけでは有効にならない。これはR4c-1の `transferPolicy/configureTransferAuthority/policyGuard` の方式をconfig専用表へ限定して使うもの（`transfer-state.js:29–64`）。

提案時の `config_authority_revision/config_authority_hash` と照合したdevice registration IDをoperationの不変補助列へ固定する。新規approval/preview/accept/poll/admit/grantの各CASは、現在authorityの有効性だけでなく、この元revision/hash・対象device登録との一致も要求する。registryやpinを差し替えたpolicyへ旧提案を自動移行しない。pure COMMON/署名payloadへfieldを追加せず、保存行とoperation IDへの束縛で実装する。consumed metadataにはこの現在authority一致を要求せず、元の歴史bindingを保持する。

新規操作のguardは次の積とする。初回の読取り確認と、DB時刻を使うcommit時の両方で検査する。

- realmが初期化済み・非quarantine、外部epochと一致し、tenant/installation/device/environmentが一致する。
- 現在の要求者の `case.operate`、案件同意とその承認者、担当grant、個別変更承認者の `case.approve` を別々に検査する。同一人物は許すが、診断同意を変更承認へ昇格させない（`cases.js:59–88`）。
- 現在の鍵・claim・device世代・policy/case/local-consent世代、保存したR4a案件receipt、登録profile/capability、config authority、全絶対期限が一致する。
- 変更固有のintent/individual approval/署名preview/full local-change receipt/accept ACKを保持済み正本に束縛する。元のR4a/R4b payloadをconfig型として受け付けない。
- 有効なprovision authorityがある環境では、既存support profileの現在head/key/claim条件も検査する。ただし、それをconfig pinの真正配布や変更許可の代用にはしない。provision v1のprofileとpurposeは拡張しない（`provision.js:219–236`）。

新規提案・preview・accept・poll・admit・grantには `SUPPORT_ENABLED` と新しい `SUPPORT_CONFIG_ENABLED` が必要。フラグOFF、profile/policy取消の後も、既知receiptのreport/statusを新規実行経路から分離して残す。旧バイナリに戻してAPIが無くなっても、DBの未解決枠は残る。真正なconfig専用pinの製品への配布は別の実有効化gateであり、API応答から自己採用させない。

## 2. 提案の基準と固定する期限

`propose` は同case・同device・同environmentの `config_excerpt` transferだけをIDで参照する。`support_transfers` の方向、payload schema、現在scope、`state=available`、`deny_reason=none`、transfer/content期限、manifest、object versionを検査する。DBに保存した内部keyを使い、`readVerified` で全bytes・size・metadata・SHA-256・versionを照合する（`transfer-store.js:92–116`）。keyやURLはHTTPから受け取らない。

本文を既存の閉じたexcerpt validatorへ通し、`profile_id=support-poll`、正の非null `base_revision`、非nullの30/60秒の現在値を要求する。要求の `changes[0].from` はその値と完全一致し、`to` はもう一方だけ。抜粋をそのまま設定ファイルへ戻さない。R2読取り中のcase取消・transfer失効・policy変更を、最後のD1 CASで再検査する。照合失敗やR2不明は提案を作らない。

intentにはexcerptのtransfer ID/digest、base、変更差分、scope/全世代、`restore=from_if_own_generation` を保存する。`effect_expires_at=min(DB提案時刻+duration_ms, case期限, 案件同意期限, 監視契約期限)` を**intent hash前に一度だけ**固定し、残り期間が1分未満なら拒否する。承認・preview・receipt・ACK・operation・grantはその値をコピーし、再送や再起動で延長しない。previewは最長5分、grantは最長30秒で、承認・pin・ACK・operation・effectの各期限を越えない。

## 3. HTTP契約を固定する

全経路は固定hostへのPOST、no-redirect/no-proxy、UTF-8非圧縮の厳格JSON、BOM・重複key・未知field拒否、depth≤8、raw body≤16KiB。HMACは従来どおりraw bytesを対象にする。各Resultの閉じたshapeにHTTP層だけが `request_id` を加え、`Cache-Control: no-store` を付ける。内部 `{status,data}` はwireへ出さない。各Resultの `schema_version` は `sdc.support.config-<route>-response.v1`（下表のroute名）とする。

以下の略記はすべて受入済みconfig型の全recordを指す。`I`=Intent、`A`=Approval、`P/O/G`=それぞれ専用purposeの署名envelope、`L`=LocalChangeReceipt、`K`=Acceptance ACK、`N`=Admission、`R`=Outcome。別名の自由DTOではない。署名envelopeのpayloadを二重に平文添付しない。

| 端末POST（prefix `/v2/support/configurations/`） | Request | Resultの必須field（schema_version以外） |
| --- | --- | --- |
| `cases/preview`（preview） | pure preview CONTROL | `intent:I, approval:A, preview:P` |
| `cases/accept`（accept） | **`{control: pure accept CONTROL, receipt:L}`** | `acceptance:K` |
| `requests/poll`（poll） | pure poll CONTROL | `context: null または {intent:I,approval:A,acceptance:K,operation:O,admission:Nまたはnull}` |
| `operations/admit`（admit） | pure admit CONTROL | `admission:N` |
| `operations/grant`（grant） | pure grant CONTROL | `admission:N, grant:G` |
| `operations/report`（report） | pure report CONTROLそのもの（R） | `operation_id,receipt_id,report_id,outcome_hash,disposition,operation` |
| `operations/status`（status） | pure status CONTROL | `operation_id,receipt_id,report,operation` |

`disposition` は `advanced/history/duplicate`。`operation` は閉record `{state,state_revision,slot_held,integrity_hold,cleanup_requested}`、最後の3項目はboolean。`report` は `null` または最新の状態根拠の閉record `{report_id,outcome_hash,sequence,phase,state}`。statusは任意report本文・artifact・URLを返さない。report_idはOutcomeのIDであり、HTTP request_idと混同しない。

preview/pollはfull I/Aを返す。平坦なpreviewの自己整合hashだけで個別承認を検証できたとはしない。pollは同deviceの未解決1件だけで、配列や自動paginationを追加しない。P/Lは端末が独立保持する正本を使い、pollには重複添付しない。返却されたK/Nも保持済みローカルreceipt/ACKとの照合用であり、ローカルreceiptを紛失した端末が同意を再構成して実行する根拠ではない。単一op、全scope文字列・数値の最長値、base64 payloadと384-byte PSS署名を含む最大長responseを計測するfixtureを機械可読契約で必須にし、16KiB超過時は省略や別形fallbackをせず503とする。新しい大容量経路や上限引上げは行わない。

accept CONTROL単体には確認時刻が無いので、HTTP wrapperにLを必須添付する。中央はI/A/Pを保存済みrecordから読み、Lのscope/changes/base/effect/hash、preview内の `confirmed_at`、受理締切 `expires_at` を検査する。DB受理時刻もこの締切前でなければならない。端末は「表示した変更を本人が確認し、このreceiptを耐久保存した」と申告するのであり、中央のACKはその申告の受理・保存を示すだけで、本人確認・ディスク耐久性の独立証明ではない。

K、O、N、Gは一度確定したrecord/envelopeのまま保存して再送する。accept締切はpreview期限であり、受理済みoperationをpreviewが古いという理由だけで拒否しない。K・approval・operation・grant自体の現在期限、現在権限は別に検査する。admit/grant双方で申告 `current_revision=base_revision` が必要で、異なれば409。Nはそのexact申告をDB時刻で固定し、grant/outcomeのadmission hashを再計算できる形で返す。

| 管理POST（prefix `/admin/v1/support/configurations/operations/`） | Request | Result（schema_version以外） |
| --- | --- | --- |
| `propose`（propose） | pure ADMIN propose | `intent:I, operation` |
| `approve`（approve） | pure ADMIN approve | `approval:A, operation` |
| `revoke`（revoke） | pure ADMIN revoke | `operation_id, operation` |
| `read`（read） | pure ADMIN read | `case_id,device_id,operations:[管理view]`（同case最大20件） |

管理viewは閉record `{operation_id,config_profile_id,base_revision,changes,effect_expires_at,intent_hash,approval_hash,operation,report}` とし、未承認のapproval_hashはnull。20件の一覧にfull I/Aや署名envelopeを繰り返さない。case/deviceはResult外側に一度だけ含め、20件・最長hash/状態/数値を含むresponse予算も計測する。管理read/表示には毎回残存するcase.read grantとcontent期限を要求する。csrfは既存Console層で検証・除去し、元raw bodyのdigestをhandlerに渡す。自己/顧客Consoleともhandler自身の現在権限をcommitに渡し、selfのfleet.read identity.guardを代用しない。

### 冪等性と拒否

要求IDはpureのpreview_id/accept_id/poll_id/admission_id/grant_request_id/status_id、reportではreport_id、管理ではproposal_id/approval_id/revoke_idを使う。既存 `auth.bodyHash` / admin `requestHash` と同じ**元raw bytesのSHA-256**でrequest receiptを束縛する。空白やkey順だけの変更も同一IDでは409。正規化したrecordのhashはCJSONで計算するが、これをraw request同一性に置き換えない。HTTP認証時刻・nonceを更新して同じbodyを再送できる。

同一ID・同一bytesは保存済Resultへ収束し、現在の認証/正本bindingを再検査してから返す。未確定な署名・時刻を再生成しない。異なるscope/body/kind/receiptは409、未知・越境IDは一律403で存在を漏らさない。構文400、HMAC401、サイズ413、形式415、上限429、保存/正本不明503。新規操作は失効403または既知競合409で停止する。metadata応答のnullや503を未実行・成功と読み替えない。再試行は初回+最大3回で、期限/取消/409時は停止する。

## 4. 0017: 最小の保存モデル

新migration `0017_support_configurations.sql` を追加し、0009/0013/0016は編集しない。すべてtenantを複合キーに含め、installation/environment/device/case/realmと元のkey/claim/各世代を保持する。

| 表 | 正本と変更可能な部分 |
| --- | --- |
| `support_config_authority` / `_authority_receipts` | 現在外部policyのCAS、非再利用の導入receipt。承認履歴は不変 |
| `support_config_operations` | 不変I/hash/元scope/base/changes/effect/excerpt参照、元config authority revision/hash/device registration ID。A/O/Gは各一度だけnull→exact recordへ。state/state_revision、slot_held、最新forward report参照、単調bit cleanup_requestedのみ許可した遷移で更新 |
| `support_config_previews` | operationに束縛した不変P/envelope/hash/期限。preview_id再利用禁止 |
| `support_config_acceptances` | accept_idとfull L/hash、exact K/hash、元preview/operation/key/claim/raw hashを同一batchで保存。1操作の受理を別receiptへ差し替えない |
| `support_config_admissions` | exact N/hashとadmit raw hash。1操作1admission/receipt/owner_generation。不変 |
| `support_config_requests` / `_admin_requests` | kind/要求ID/raw hash/元scope/正規化Result/時刻。grant requestはGと同じcommitで固定、報告ACKも保存 |
| `support_config_reports` | report_id/raw hash/CJSON outcome hash、exact R、元G/Nのhash、sequence、採用区分、DB受理時刻。不変履歴。apply/restoreを上書きしない |
| `support_config_integrity_holds` | device単位の単調な矛盾tombstone。元operation/sequence/既存hash/到着hash/固定reason/時刻のみ。解除APIは今回作らない |

identity UPDATE/DELETE/REPLACEをtriggerで禁止する。nullableの初回publicationと、DBが許す現在状態の更新だけを明示する。request receipt・nonce・監査・state変更を同じ `FleetRepository.commit` batchに入れ、ACKはcommit後だけ。accepted_atはrequest_commitsのDB時刻に揃える。署名準備中に取消・期限到達した場合は最終CASが失敗し、署名bytesを返さない（`repository.js:17–80`、既存 `restarts.js:78–91`）。

### 3familyの単一未解決枠

旧 `support_operations`、`support_restart_operations` と新configを、tenant/device単位の1枠とする。新configの部分uniqueは `slot_held=1`。configのpregrant4状態は保持、grant後の全状態は原則保持する。解放は (a) grant_id IS NULLのexpired/canceled、または (b) 保存した元O/G/Nに完全束縛し、純 `validateConfigOutcome` を通したterminal report（failed/prewrite、restored、restore_conflict）だけ。verified、取消要求、期限到達、裸のboolean、witnessだけでは解放しない。state/terminal report参照/slot_heldを同じCASで変える。

0017で旧2表へのINSERT/UPDATEにもcross triggerを追加する。旧バイナリが新表やflagを知らなくても、新config保持中は旧familyの新しい未解決操作を作れない。旧2表→新表、新表→旧2表の両方向と、同時INSERTをDBで拒否する。caseのoperation総数は**3表合計20件**を全3表のINSERT triggerで検査し、終端行を数から消さない。既存2callerのpropose predicateにも同じ条件を足し、既知競合を409へ写す（`operations.js:43–64`、`restarts.js:153–164`、0013のcross trigger:161以降）。

caseのclose/epoch変更、登録取消では、grant_id IS NULLのproposed/approved/queued/locally_admittedだけをcanceled/expiredへ終端化するtriggerを足す。grantがある行、applying/verified/unknown/restore_pending/restore_unknownは触らない。期限掃除の実行までpregrantが一時blockする限界は残し、新schedulerで補わない。

## 5. 歴史・復旧・矛盾の扱い

report/statusは元operation/payload_hash/receipt/admission/grantが保存済みであることを必須とする。consumedのmetadata照会はcase close/期限・個別承認取消・profile/feature OFF後も許すが、現在のactive device/key、同一tenant/installation/environment、外部realm・非quarantine、HMAC時刻/nonceを再検査する。現在のcase grant、新しい診断同意、config policyの再有効化は要求しない。新しい収集・実行許可は与えない。routerでは新familyを既存の新規作業用 `enabled/signing` より前に分岐し、metadata専用guardへ渡す。当時のCASで発行・保存したexact O/G/Nを歴史の正本に使い、現在config private key/pin/policyが無いことを理由に照合不能にしない。署名し直しや旧operationの現在権限への読み替えはしない。

元signed opのkey_id/device_epochは書き換えない。transport鍵がrotationされた場合は、現在active鍵から元鍵へ `previous_key_id` をたどる保存済みlineage（同tenant/device/realm、generationが各段で厳密に減少、欠落/循環なし、元claimとscope一致）を要求する。読取りは最大64 credential recordで打ち切り、到達不能/上限/欠落/循環時はfail closedとする。登録claimのenrollment.key_idは初回登録時の元鍵を保持する。keys/commitは現在鍵とdevice世代を更新するが、enrollmentを現在鍵へ書き換えないので、歴史guardは到達した元鍵と登録claimを照合する。元鍵の失効時刻を現在の認証鍵の期限として使わない。正当な新鍵を元keyと単純同値にすることも、任意の同device鍵へ広げることもしない。根拠は `device_credentials` のgeneration/previous_key_idと `ingest.js:115–147` のrotation CASであり、他device・別realm・復元後の鍵へ継承しない。旧secret/ciphertextの破棄と、非秘密のkey ID/generation/previous-key/realmというlineage metadataの保持を分ける。この限定guardは新configのknown consumed metadataだけに実装し、共通reader認可や旧familyを拡張しない。現在device/key自体が失効した場合の報告を迂回許可せず、枠を保持する。

並行reportでsnapshotまたはunique制約の競合が起きた場合は、同じreport IDを一回だけ再照合する。新しいforward proofと同sequenceの保存行から矛盾を判定し、409と単調holdへ収束させる。端末操作を再実行せず、再照合自体が保存不能なら結果不明を503で保持する。

known pregrant statusは、grant_id IS NULL、保存済N/admit ACKとoperation/payload/receipt/元scopeの完全一致、state revision=0、報告なし、locally_admitted/canceled/expiredに限定する。任意receiptやplanned local IDだけでは返さない。これは旧 `receipts.js:10–54` の限定方式をconfig正本へ移すもので、`report:null` は報告未登録だけを意味する。

reportはまず `validateConfigOutcome(R,{operation,grant,admission})` で**歴史として**検証する。復帰先着はembedded apply fact（元grant内の開始/適用時刻、SPENT/apply/restoreのsequence、適用世代、復帰の新世代）まで必要。restoredはfromの実行中witnessとterminal writer receipt、restore_conflictはown applied世代より大きい観測世代とterminalが必要。後着applyは正しい歴史として保存できるが、復帰済みの現在状態へ戻さない。

状態採用時だけ最新forward Rを `previous` として渡し、既存state_revision/forward hashをCASする。same sequenceは同outcome hashだけ。SPENT/start/apply/restoreの既知不変factを書き換えず、unknown→applying、restore_unknown→restore_pending、restore→apply、terminal→非terminalへ後退させない。歴史として妥当で、既知factと一致する低sequence/遅延applyは `history` として保存し、state/slotは変えない。これは小さいconfig handlerの採用判定であり、新しい汎用state engineではない。

正当な端末の既知receiptに対して、同sequence別hash、既知apply世代/時刻の改変、異なるSPENT、矛盾するterminalが来た場合、最新の正しいstateを上書きせず409とする。同じbatchで固定hash/理由のintegrity holdと監査を保存し、新規操作・未消費grantを閉じる。構文不正だけで他のoperationを凍結せず、現在認証・known binding・完全なscope・矛盾の立証をholdのINSERT predicateにも必須にする。異顧客/別device/unknown receiptの不正入力ではholdを作れない。同ID別raw bytesの409を「元reportの上書き成功」にしない。

旧operationが既に終端し後続操作が1枠を保持している場合、旧行を再びslot_heldへ変えるとunique衝突するため、device単位のintegrity holdを使う。既存の後続枠を解放/取消したとは扱わず、新しいgrant取得をCASとDB triggerで拒否する。全3表への新規操作INSERTとgrant_idの初回消費UPDATEにもhold guardを付け、旧バイナリからの書込みを閉じる。既に発行したgrantはin-flightとして残る。意図的にR4aの固定診断も含めて新規支援操作を止め、通常のR1監視・MCS業務・WAF解除・既知receiptのmetadata照合は止めない。hold解除・自動manual解決は未定義なので実装しない。

枠解放UPDATEは必ずtenant/device/**当該operation_id/payload_hash/admission_id/grant_id/現在forward hash**をWHEREへ含める。遅れて届いた旧terminalが、別operationの現在枠や新しいreceiptを解放するAPIは作らない。

## 6. 取消・時刻・保持・復元

中央の取消のlinearizationは**grantのcurrent-authority CAS**。取消が先ならgrantを発行せず、grantが先なら最大30秒のin-flightがある。発行後の未配送取消、端末停止、時計の異常を中央から即時観測したとは扱わない。期限・取消による復帰は元receiptが許す「own applied世代から固定fromへ戻す」cleanupであり、現在のcase grantを取り直す新規変更ではない。

consumed後の専用revoke、case close/期限、feature OFF、元authority/policy/対象登録の取消を観測したら、DBの `cleanup_requested` を0→1へ単調更新する。owner申告のstateを中央都合でrestore_pendingへ書き換えない。status/reportも現在の限定認証でこのbitを返すため、flag OFFでpollが拒否されても取消を照会できる。このヒントは新grantや新収集権限ではなく、元receiptの固定from・own世代条件のcleanupだけを指す。false/未取得を効果継続の許可にせず、端末の絶対effect期限は独立に有効。取消の瞬時観測や復帰完了の保証はしない。

値・世代・operation帰属の同一原子CAS、全writerの同一lock、lock後/副作用直前の再検査、復帰で新しい世代を作るABA防止、SPENT耐久化・同alive owner・writer終端はMCSの所有である。中央のtyped witness/terminal receiptは認証済み端末の申告であり、これらの現物証明ではない。effect期限ちょうどの復帰や停止中のcleanup完了は保証しない。

既存retention tickへconfigのpregrant期限終端を足す。元のexcerptは既存R4c-1の7日読取り拒否・24h孤立回収に従い、configのためにR2保持を延長しない。I/A/L/K/O/N/G/Rは自由本文を含まない固定の操作metadataとして区別し、case画面はcase.read/content期限で読取りを止める。監査の初期180日案は既存tenant契約に従う。

未解決効果に必要なcanonical metadata・hash・slot・integrity hold・tombstoneを、case期限や結果本文のpurgeと一緒に消さない。tenant stopは新規操作を止め、consumedを消費前に戻さない。`runRetention` のtenant destruction判定にconfig保持枠/holdが無い条件を追加し、未知効果が残る場合は `deletion_pending` を返して削除完了を主張しない（現判定はR2 transferのみ、`retention.js:161–180`）。未解決状態が契約保持期間を超える際の人によるreturn/delete処理は別の運用判断であり、自動解決や無期限保持の顧客保証を新設しない。

DB復元時は既存外部 `REALM_EPOCH` / quarantineを使用し、旧realmのauthority/approval/grant/receiptを再開しない（`retention.js:189–226`）。0017をdown migrationで消してrollbackすることは禁止し、旧binary rollback時もtrigger/tombstoneは残す。復元DBに新しい未解決行が欠ける場合は、外部epoch変更とquarantineが新grantを閉じる。quarantine解除や旧効果の解決を本機能が自動で行わない。

## 7. Consoleと最短の所有分割

案件詳細の既存 `supportPage`、`supportTransferContent` の直後に小さいconfig表示を追加する（`console.js:161–170`）。自己/顧客の共通hookを使い、GETでは状態変更しない。eligibleなexcerptからfrom/baseを読取り専用表示し、toは30/60の固定選択、期間は1〜30分、effect絶対時刻、復帰条件、unknown/holdを表示する。提案・個別承認・取消は別ボタンで、送信後は保存済hash/状態を再読取りする。自由JSON入力、secret入力、pin自己登録欄は作らない。

既存form scriptは文字列中心なので、config専用dataset分岐だけで数値・1件changes配列の閉DTOを組み立てる。CSRF/Origin/JWTの現在確認、HTML escape、handlerでのcommit認可はそのまま使う。管理forwardingは既存 `/admin/v1/support/*` を利用する。

| 実装単位/担当案 | 所有する最小file |
| --- | --- |
| MACHINE（別作者） | 新 `contracts/support/config-api.schema.json`, `config-api-vectors.json`, `docs/api/configuration-openapi.yaml`, 専用contract test。上記wrapperを固定し、旧pure7fileは編集しない |
| CENTRAL（root） | 新 `fleet/support/configurations.js`（handler/authority/context/receipt）、`config-maintenance.js`（retention writes）、`0017_support_configurations.sql`。長大化した場合だけconfig専用state helperへ分ける |
| 既存の必要hook（root） | `support/broker.js` の新dispatcher/admin委譲、`operations.js` / `restarts.js` のpropose合計/共通hold guard、`retention.js` のtick/stop/destruction条件、`console.js` の共通表示/固定form。既存 `grantWindow` のtable whitelistを汎用化せずconfig専用queryで同じ期限関係を作る |
| VERIFY/独立REVIEW | 新config integration/UI/SQL競合test、sandbox登録、必要なsyntax-check選択、受入記録。開発途中は静的確認と必須redのみ、節目で対象一括1回 |

## 8. 必須の合成受入と残るgate

1. **scope/authority**: SUP-T01/02/03/04/12/18。tenant・device・environment・case・各epoch・pin familyの取り違え、registered:false、外部policyだけ/DBだけの更新、診断同意流用、secret/未知key/任意patchを拒否。current actor降格・案件同意承認者失効・鍵失効をcommit直前に挿入する。
2. **excerpt/proposal**: 同case availableのみ。全bytes/version/digest/size改変、R2不明、null revision/from、R2読取り後取消を拒否。effect固定、1分未満拒否、preview/approval/grant未来時刻・5分/30秒/30分境界、accept期限後replayで延長しない。
3. **receipt/recovery**: SUP-T06/11/13/14。raw同ID同bytes重複と異bytes409、full Lの確認窓、exact ACK/N/G、admit/grant両方のbase競合、grant CAS前取消/期限/権限変更、ACK喪失後status、known pregrantとreport:nullの限定意味を検査する。
4. **history/slot**: 復帰先着embedded apply、後着applyはhistoryのみ、unknown/applying後退拒否、同sequence別hash/既知fact改変のhold、terminalな旧操作の遅延報告が新枠を解放しないこと。definite prewrite/有効terminalだけ解放し、verified/restore_unknown/期限だけでは保持する。
5. **SQL/rollback**: R4a/R4b/configの3表を同時に提案して1枠だけ、全3方向trigger、合計20件、旧SQL/旧binary相当のINSERT/初回grant UPDATE、flag OFF、case close/期限tick、tenant stop/destruction、0017保持のrollbackとDB復元/quarantineを反証する。削除や期限でconsumed/unknownを消さない。
6. **metadata/表示/負荷**: case終了・policy/feature OFF後のconsumed metadata、現在新鍵→元鍵lineage、lineage欠落/循環/別realm拒否、認証後/commit後の鍵失効、CSRF/Origin/権限/UI escaping、最大長16KiBの全wrapper、20件上限を検査する。新規requestは既存restart相当の240成功request/device/caseを新表で数え、同一ID再送は増やさない。この新規要求枠をreport/statusへ転用せず、metadataは既存global admission/認証制限を通す。R1・失効・WAF解除の契約や周期を変更しない。

これらは予定した試験であり、未実行。本書で固定できないのはMCSの真正owner/revision/lock/全writer/復帰能力のsource facts、config pinの真正配布、実device/Cloudflare・復旧受入、未解決効果が残った際の顧客保持/削除の運用決定である。integrity holdの手動解除手順・承認者・必要な証拠も未定義であり、本番有効化前に決定・受入する必須gateとする。自動解除や単なる期限到達で代替しない。device_registrationsの16件上限と追加ごとのauthority CASは自社1台の初期範囲の設計であり、多顧客へ広げる前に上限・更新による既存提案の失効・運用負担を再評価する。各gateが揃うまで外部policyを有効登録せず、実適用・本番配備の完了とはしない。
