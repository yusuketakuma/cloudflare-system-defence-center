# R5b 中央：個別承認・plan固定・grant CASの構成

2026-10-25。状態：**設計（所見R5B-1〜5と明確化C1・C2を反映、明確化レビュー前）**。対象はCSDC側の機械契約と中央のreceipt・認可だけで、すべて合成データとローカル検証で受け入れる。正本は[R5設計](r5-release-updates.md) §5〜§7、[R5a中央構成](r5a-central-layout.md)、[R5a結果](../release/r5a-central-results.json)。手本は[R4b wire](r4b-restart-wire.md)と[R4c-2中央](r4c-configuration-central.md)のhash DAG・現在許可CAS・共通未解決枠である。

製品（hermes-mcs）の既存updater（update.lock→run.lock、journal、quiesce、watchdog）への接続、実機、canaryの実施、実鍵、配備、顧客向け更新の有効化は扱わない。中央は製品のI/F・lock・世代・journalの意味を推定して初期化せず、未確認の点は§9の未受入境界に残す。ローカル開発の承認は、開発後に各顧客が行う個別承認やgrant消費の代わりにならない。

## 1. 決定事項

1. **新family**：`sdc.release.apply-*` の閉じたschemaと、新しい署名purpose `release-apply-consent-preview` / `release-apply-operation` / `release-apply-execution-grant` を作る。R4a/R4b/R4c-2のpurpose・schema・pin、およびR5aの `release-root` / `release-attestation` と相互に代用しない。署名方式は既存と同じPS256・`SDC-SIGNED-v1\n<purpose>\n<kid>\n<CJSON>`。
2. **署名鍵**：上の3purposeはBrokerが持つ専用の操作鍵 `RELEASE_APPLY_SIGNING_KEY` で署名し、端末は専用pin集合で検証する。これは操作の認可であって、リリースの真正性ではない。release manifestの署名秘密（R5設計§2）とroot鍵には触れない。任意bytesを署名するAPIは作らない。
3. **案件の中で行う**：仕様v2.1 §03（変更案の提示→個別承認→短寿命grant）に従い、R4の支援caseを単位にする。要求者の `case.operate`、個別承認者の `case.approve`、担当grant、ローカル同意世代を既存 `caseGuard` / `localConsentGuard` で検査する。診断同意・restart・configの同意を更新の許可へ昇格させない。
4. **planは端末が作り、中央は束縛して検査する**：H/I/Fと事前条件の正本は製品ownerのjournalである。中央はR5aの `validateReleasePlan` と `releasePlanBlockers` で、現在のTrust・保存済みattestation・端末が申告したstateへの束縛を検査する。申告されたH/I/Fを中央の真実として保存・更新しない。
5. **v1で受け付けない入力**：例外mode（`select_below_seen` / `code_rollback`）を含むplan、canary段階 `consented_single` / `customer_batch`、blockerが1件でもあるplanは、propose時に拒否する。v1が受け付けるのは `modes=[]`・`canary_stage=self_test`・blocker 0件の通常更新だけ。例外承認とcanaryの段階進行は、別の契約と受入を経てから追加する（R5設計§5・§6）。
   - `self_test` かどうかは、端末が申告した `plan.canary_stage` の文字列では決めない。v1は **tenant=`self`** に限り、かつ外部policyの `device_registrations` にそのdeviceが登録されていることを要求する（§2）。登録は信頼済み導入担当が確認した自社検証機だけが対象で、policyの検証で `tenant` が `self` 以外の登録を拒否する。顧客tenantのdeviceは、planの申告にかかわらずpropose前に拒否する。
   - 管理routeは顧客Consoleからも呼べる形で置く（§7）が、v1では顧客tenantに登録を作れないので、顧客側の操作はすべて拒否される。routeがあることと、`consented_single` / `customer_batch` が未受入であることは別に記録する。
6. **既定OFF**：新規のplan報告・propose・approve・preview・accept・poll・admit・grantには、`SUPPORT_ENABLED`・`RELEASE_ENABLED`・新 `RELEASE_APPLY_ENABLED` の3つがすべて `true` であることを要求する。既定はfalse。既知receiptのreport/statusだけはflag OFF後も限定認証で受け付ける（§6）。
7. **登録が空なら何もできない**：外部policy `RELEASE_APPLY_POLICY`（§2）の登録が空の間は、plan報告以降をすべて拒否する。製品ownerのsource facts（§9）を受け入れるまで、有効な登録は作らない。登録実績をfixtureや推測したrevisionで埋めない。
8. **provisionの現在認可**：端末の新規操作（plan報告・preview・accept・poll・admit・grant）には、既存R4の `provisionDeviceGuard(env,s,repo,auth,'support')` を必須とする。Support Brokerが `/v2/support/*` に対して行っているのと同じく、commitのguardへ連結する（`broker.js:92–96`）。provision v1に新しいrelease/root用のprofileやpurposeは追加しない。provisionの取消・期限切れの後は新規操作とgrantを拒否する。例外はreport/statusだけで、§6の限定認証で受け付ける。R5aで認めた「provisionなし」は公開metadataの読取り（`/v2/releases/trust` 等）に限った扱いで、applyへは流用しない。

## 2. 外部policyとauthority

`sdc.release.apply-policy.v1` は閉じた形とし、正の `policy_revision`、`owners`（0または1件）、`device_registrations`（0〜16件）を持つ。

- `owners` の要素は `product/owner_id/owner_revision/owner_evidence_sha256`。productは `hermes-mcs`、owner_idは候補の固定値 `mcs.updater`、evidenceは製品所有者が確認した実装・受入資料のdigestで、実機attestationではない。
- `device_registrations` の要素は `registration_id/product/tenant/installation/device_id/environment/claim_id/key_id/realm_epoch/policy_epoch/device_epoch/owner_id/owner_revision/capability_revision/verified_result_supported/device_evidence_sha256/not_before/expires_at`。同じdeviceの重複は禁止する。v1では `tenant` は `self` だけを許し（§1-5）、`verified_result_supported` は明示のbooleanとする（§6）。

P2の初回受入profileでは、`owner_evidence_sha256` を独立受入した初回owner source manifest `H_root` の参照とする。同じ受入根拠を保持する間は固定し、現在sourceの `H_current` と混同しない。中央のvalidatorは引き続きopaque hashとして扱い、実機のsourceや後継資格を検証しない。製品が、同revision/profileの後継manifestを含む固定artifactのCore署名、実source、因果的完了とI/F/Jを照合する規範は [製品統合設計 §5.1](r5b-product-integration.md#51-provider-profileと後継sourceの初回受入規範) に定める。これは初回未受入profileの候補で、既存の登録実績を追加しない。evidenceを差し替えた場合、古いrootからの後継資格を自動継承しない。

policyと専用pin集合のCJSON digest、signing kid、audience、固定Support/Console host、`REALM_EPOCH` を閉じたauthority-binding recordへ再hashする。新しい `release_apply_authority` の現在revision/hashと毎回照合する。管理HTTPに登録・鍵入力のAPIは増やさない。信頼済みローカル導入関数だけが、旧revision/hash・承認ID・単調増加する新revisionをCASする。`release_apply_authority_receipts` は承認IDとrealm/revisionの再利用を禁止する。これはR4c-2の `support_config_authority` と同じ方式を、release apply専用の表へ限定して使うものである。外部policyの差し替えだけ、またはDBの復元だけでは有効にならない。

propose時に照合したauthority revision/hashとdevice registration IDを、operationの不変補助列へ固定する。approve以降の各CASは、現在のauthorityと元のrevision/hash・登録の一致を要求する。policyを差し替えたとき、旧提案を新policyへ自動で移さない。

## 3. hash DAGと期限

共通束縛 `B`（schema_versionを除く）は次のとおり。

`product, audience, tenant, installation, device_id, environment, trust_domain, stream_id, case_id, claim_id, key_id, realm_epoch, policy_epoch, device_epoch, case_epoch, local_consent_epoch, trust_digest, root_version, metadata_epoch, release_id, manifest_digest, target_code_seq, plan_id, plan_hash, capability_revision, consent_revision`

`capability_revision=sdc-release-apply-capabilities-v1`、`consent_revision=sdc-release-apply-consent-v1`。`trust_domain` / `stream_id` と、trust_digest以下の8 fieldは、検証済みplanの値をそのまま写す。`plan_hash` はR5aの `hashReleasePlan(plan)`。Bの `product/trust_domain/environment/stream_id` がR5aのrelease scope（`RELEASE_EXPECTED_FIELDS`）になり、§4のTrust CASはこの4値とBの `root_version/trust_digest` から組み立てる。

**R4bから置き換えるもの**：R4bの `service_revision` と `params`（service_id・expected_runtime_generation・effects_profile）は削除し、上のrelease scope・Trust・plan束縛に置き換える。intentの `inspection_id/inspection_hash` は `plan_report_id/plan_report_hash` に置き換える。previewの構成、local change receipt、accept ACK、`change_binding_hash` の式、admissionの `owner_generation`（ownerのRAM予約token、runtime世代やconsent世代とは別）は、R4bと同じ意味・同じhashの規則をrelease apply用のschema_versionで使う。

**plan報告の入口**：R4bのinspectionと同じく、R4aのcase同意preview（`consentPreviewContext({case_id, preview_id: report_id})`）と `localConsentGuard` を通った端末だけが報告できる。`local_planning_consent_id` は端末が申告するローカルplanning同意のIDで、R4bと同じく申告として保存し、中央が人の確認を独立に証明したとは扱わない。保存後は不変とし、同じreport_idでの差し替えは409にする。

| record | 内容（Bに加えて） | 期限 |
| --- | --- | --- |
| plan report（control `sdc.release.apply-control.v1`、kind `plan_report`） | `report_id, case_id, local_planning_consent_id, state, plan`（state・planはR5aのexact型） | plan自身の `expires_at`（plan_ttl_ms以内） |
| intent | `operation_id, type='release.apply', purpose_code, requested_by, plan_report_id, plan_report_hash, window, canary_stage, completion_timeout_ms, issued_at, not_before, expires_at` | 下の `E` |
| approval | `approval_id, intent_hash, approved_by, approval_kind='individual', issued_at, not_before, expires_at, approval_hash` | intent以内 |
| preview（署名） | `operation_id, preview_id, intent, approval, intent_hash, change_consent_id, change_binding_hash, issued_at, not_before, expires_at` | 最大5分、intent/approval以内 |
| local change receipt | R4bと同じ構成。`receipt_hash` はreceipt_hashだけを除いたCJSON | intent/approval以内 |
| accept ACK | R4bと同じ構成 | local receipt以内 |
| operation（署名） | intentのfield＋`intent_hash, approval_id, approval_hash, approved_by, change_consent_id, change_binding_hash, local_change_receipt_id, change_accept_id, preview_id, preview_payload_hash, local_change_receipt_hash, payload_hash` | intent以内 |
| admission | `admission_id, operation_id, payload_hash, receipt_id, owner_generation, admitted_at` | operation以内 |
| grant（署名） | B＋`operation_id, intent_hash, payload_hash, approval_hash, change_consent_id, change_binding_hash, local_change_receipt_id, change_accept_id, preview_id, preview_payload_hash, local_change_receipt_hash, grant_id, grant_request_id, receipt_id, admission_id, owner_generation, preflight_sha256, state_sha256, issued_at, not_before, expires_at` | 最大30秒 |

`E = min(DB提案時刻+1800000, plan.expires_at, plan.window.ends_at, attestation.expires_at, attestationのsigner鍵.expires_at, Trust.expires_at, device registration.expires_at, case期限, 案件同意期限, 監視契約期限)`。intent hashの前に一度だけ固定する。残りが1分未満なら拒否する。以後のrecordはこの値をコピーし、再送や再起動で延長しない。grantは `min(DB時刻+30000, E, approval/operation/ACKの期限)` で切る。

preflightの鮮度（`observed_at + policy.preflight_ttl_ms`、最大5分）はEに入れない。承認を待つ間にplan内のpreconditionsは古くなるのが普通で、これをEに入れると承認の時間が5分に縮むためである。代わりに、grantの要求に**新しいpreconditions**を必須にする（§4のgrant）。plan_hashは提案時のplanに固定したまま変えない。

各段の期限は次のとおり。DBの `$NOW` は秒単位なので、期限は既存の `freshUntil` と同じく `$NOW+1000<=期限`、開始は `開始<=$NOW+skew` で判定する（skew=Trustの `policy.max_clock_skew_ms`）。各段は表の条件を、読取りの確認とcommitのguardの両方に入れる。

| 段 | 期限・開始の条件（すべてDB時刻） |
| --- | --- |
| plan報告 | plan.expires_at、`observed_at+preflight_ttl_ms`（`$NOW+1000<=`）、`observed_at<=$NOW+skew`。Trustの not_before/expires_at、attestationと signer鍵の not_before/expires_at、registrationの not_before/expires_at |
| propose | plan報告の全条件（preflightを除く）＋ `window.ends_at` が `$NOW+60000` より後、Eの残り1分以上 |
| approve / preview / accept / poll / admit | E、各recordの期限（preview 5分、approval・ACK・operationはE以内）、Trust・attestation・signer・registrationの期限 |
| grant | 上のすべて＋ `window.starts_at<=$NOW`、`$NOW+1000<=window.ends_at`、新しいpreconditionsの `observed_at+preflight_ttl_ms`（`$NOW+1000<=`）と `observed_at<=$NOW+skew` |

`change_binding_hash = H(CJSON({schema_version:'sdc.release.apply-change-binding.v1', intent_hash, approval_hash, change_consent_id, claim_id, key_id}))`。preview IDと一時的なpreview時刻は含めない。previewを取り直しても、期限と権限は延びない。

## 4. 各段のcommit-time CAS

新規操作のguardは、初回の読取り確認と、DB時刻（`$NOW`）を使うcommit時の両方で検査する。packed json_eachで1 bindにまとめ、D1のparameter上限内に収める（R5a §9と同じ `packed()`）。

- **共通**：realmが初期化済み・非quarantineで外部epochと一致すること。tenant/installation/device/environmentの一致、active device・現在の鍵・claim・device世代。3つのflagと、元authorityの一致（§2）。端末の要求には `provisionDeviceGuard(...,'support')`（§1-8）。§3の期限表の当該段の条件。
- **Trust CAS の組み立て**：scopeは `{product, trust_domain, environment, stream_id}`、headは `{root_version, trust_digest}` で、どちらもBの値（＝提案時に検証したplanの値）を使う。呼び出しは `currentIs(releaseScope(B), {root_version: B.root_version, trust_digest: B.trust_digest})` で、R5a `state.js` の `currentIs(scope, head)` の引数の形どおりにする。digestだけを新しい権限の根拠にしない。attestationの確認も同じscopeと `B.trust_digest` で `release_attestations` を引く。
- **plan report**：current Trust（`release_trust_current`）のdigest・root_version・epochがplanと一致し、`currentIs` が成立すること。`release_attestations` に `(manifest_digest, current trust_digest)` があり、attestationとsignerが期限内であること。`bindingFree(scope, code_seq, release_id)` が成立すること。`validateReleasePlan` が通り、`releasePlanBlockers` が空であること。§1-5の制限を満たすこと。stateは端末の申告として保存し、中央のH/I/Fとして扱わない。
- **propose**：plan reportが同case・同device・期限内であること。上記のTrust・attestation CASを再検査する。共通未解決枠（§5）に空きがあり、integrity holdがないこと。
- **approve**：承認者の `case.approve`、intent hashの一致、state=`proposed`。
- **preview / accept / poll / admit**：R4bと同じ順序と束縛（previewの署名、local receiptの全照合、ACKの同一raw再送、同じalive continuationのadmission）。
- **grant**（中央取消の線形化点）：次をすべてguardに入れ、grant_idの一回消費と署名grantの保存を同じbatchで確定する。
  1. 共通の条件と、承認者・要求者の現在の `case.approve` / `case.operate`、保存済みのpreview・local receipt・ACK・admissionとの完全一致（R4bの `authority(...,{accepted:true,auth})` と同じ構成）。
  2. operationの `state='locally_admitted' AND grant_id IS NULL`、admissionのowner_generation・receipt_idの一致。
  3. Trust CAS（上の組み立て）。Trustが変わっていれば `RELEASE_TRUST_STALE`（409）とし、未開始の承認は再計画・再承認になる（R5設計§5）。
  4. attestationが同じscope・`B.trust_digest` の下で保存されていて、attestationとsigner鍵が期限内であること。
  5. §3の期限表のgrant行（実施窓、新しいpreconditionsの鮮度）。
  6. grantの要求に含めた新しいpreconditions（R5aのexact型）について、`observed_at` と `free_bytes` 以外のすべてのfieldがplanのpreconditionsと一致すること。そのうえで、planのpreconditionsをこの新しい値に置き換えて `releasePlanBlockers` を再計算し、0件であること（空き容量・手編集・backup・platform・updater・schemaを再検査する）。1つでも合わなければ409 `RELEASE_PLAN_STALE` で、再計画・再承認になる。新しいpreconditionsのhashは grantの `preflight_sha256` に固定する。
  7. grantの要求に、端末が今読んだ**新しいstate**（R5a `validateReleaseState` のexact型）を必須にする。T（trust_digest・root_version・metadata_epoch）とR（realm_epoch）、tenant・installation・device_idがBと一致し、H/I/F（`STATE_POINTS` の `highest_seen`・`installed`・`highest_installed`）がplanに固定した値とCJSONで一致し、`unresolved` がnullであることを要求する。承認の後にHが上がった（targetが `select_below_seen` になる）、I/Fが変わった、ローカルの未解決Jが生じた、のいずれかなら409 `RELEASE_PLAN_STALE` で、再計画・再承認になる。`releasePlanBlockers` の再計算には、この新しいstateと新しいpreconditionsを使う。新しいstateのhashは grantの `state_sha256` に固定する。
  - これは端末の**申告**どうしの一致の確認であり、中央はこのstateを正本として保存・補完しない。中央のgrantが成功したことを、製品journalの現実の検証が済んだことへ昇格させない。
  - **製品ownerの責務（契約に明記する）**：grantを消費する前に、ownerは自分の排他（既存のupdate.lock→run.lock）の下で、journalの現在の `T/H/I/F/J` とgrantに固定されたplan・`state_sha256` の内容が一致することを確かめる。違えばそのgrantを実行に使わず、`failed`（`PRECHECK_FAILED`、開始前）を報告して再計画・再承認へ戻す。この確認の実装と受入は製品ownerの範囲で、v1では未接続（登録は空）のまま未受入とする。

取消が先に確定すればgrantは発行しない。grantが先なら、最大30秒のin-flightが残る。発行済みgrantを中央から回収できるとは扱わない。端末側の最終再検査（期限・署名・scope・世代・ローカル許可）は製品ownerの責務である。

## 5. 0019：保存モデルと共通未解決枠

新migration `0019_release_apply.sql` を追加し、0009・0013・0017・0018は編集しない。すべての表がtenantを複合キーに含み、installation/environment/device/case/realmと元のkey/claim/各世代を保持する。

| 表 | 正本と変更できる部分 |
| --- | --- |
| `release_apply_authority` / `_authority_receipts` | 外部policyの現在CASと、再利用しない導入receipt |
| `release_apply_plan_reports` | report_id・raw hash・exact state/plan・plan_hash・照合時のtrust_digest。不変 |
| `release_apply_operations` | 不変のI/hash/元scope/plan参照・元authority revision/hash・registration ID。A/O/Gは一度だけnull→exact recordへ。state/state_revision・slot_held・最新forward report参照だけを許可した遷移で更新 |
| `release_apply_previews` / `_acceptances` / `_admissions` | R4c-2と同じく不変。1操作の受理を別receiptへ差し替えない |
| `release_apply_requests` / `_admin_requests` | kind・要求ID・raw hash・元scope・正規化したResult・時刻 |
| `release_apply_reports` | report_id・raw hash・outcome hash・exact R・sequence・採用区分・DB受理時刻。不変の履歴 |
| `release_apply_integrity_holds` | device単位の単調な矛盾tombstone。解除APIは作らない |

identityのUPDATE/DELETE/REPLACEはtriggerで禁止する。request receipt・nonce・監査・state変更は同じ `FleetRepository.commit` batchに入れ、ACKはcommitの後にだけ返す。

**4familyの単一未解決枠**：`support_operations`・`support_restart_operations`・`support_config_operations`と新 `release_apply_operations` を、tenant/device単位の1枠とする。新表の部分uniqueは `slot_held=1`。0019で旧3表へのINSERT/UPDATEにcross triggerを追加し、旧バイナリからでも新表の保持中に新しい未解決操作を作れないようにする。caseのoperation総数は4表合計で20件までとし、全4表のINSERT triggerで検査する。既存3caller（`operations.js`・`restarts.js`・`configurations.js`）のpropose predicateにも同じ条件を足し、既知の競合を409にする。

枠の解放の条件は§6の表で固定する。解放UPDATEはtenant/device/operation_id/payload_hash/admission_id/grant_id/現在forward hashをWHEREに含める。

**integrity holdの伝播（全方向）**：holdは枠とは独立に効かせる。枠を解放した後（例：succeededの後）に矛盾したreportでholdが立った場合も、そのdeviceの新規操作とgrantを止めるためである。0017がconfig holdについて行っている形（`*_config_hold_insert` と `*_config_hold_grant`、`0017:302–339`）をそのまま使い、0019で次のtriggerを追加する。

| 対象の表 | 追加するtrigger |
| --- | --- |
| `support_operations`・`support_restart_operations`・`support_config_operations` | apply holdがあるdeviceへのINSERTと、`OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL` のUPDATEを `RELEASE_APPLY_INTEGRITY_HOLD` で拒否 |
| `release_apply_operations` | apply holdとconfig hold（`support_config_integrity_holds`）のどちらかがあるdeviceへのINSERTと、grant_idの初回設定を拒否 |

slot_held=0でもholdだけで拒否する。caller側のpredicate（`operations.js`・`restarts.js`・`configurations.js` のpropose/grant）にも同じ条件を足すが、旧バイナリの保護はDBのtriggerで行い、callerの変更だけを保護とは扱わない。既知receiptのreport/statusはholdがあっても受け付ける。holdの解除APIは作らない。

caseのclose・epoch変更・登録取消では、`grant_id IS NULL` のpregrant行だけをcanceled/expiredへ終端化するtriggerを足す。Trust変更による未消費行の終端化はgrant CASの失敗とretention tickで行い、新しいschedulerは作らない。そのためTrust変更後も、期限（最大30分）までは枠が一時的にblockされる。この限界は記録して残す。

## 6. 結果・取消・復元

**result**（`sdc.release.apply-result.v1`）の候補は `operation_id, payload_hash, receipt_id, grant_id, release_id, manifest_digest, target_code_seq, generated_at, start_receipt_id, started_at, installed_release_id, installed_code_seq, verified_at, readiness, error_code`。readinessはunknown/ready/not_ready。error_codeはNONE/PRECHECK_FAILED/START_WINDOW_EXPIRED/APPLY_FAILED/VERIFY_FAILED/RESULT_UNKNOWN。report stateはrunning/succeeded/failed/unknown。

`succeeded` の形は、全時刻・start receipt・`installed_release_id=release_id`・`installed_code_seq=target_code_seq`・`readiness=ready`・`error_code=NONE` がそろう場合に限る。installer exit・bytes受領・ファイル存在を検証済みと同一視しない。

**CONTRACTで固定する部分と、受入を止める部分**：

- CONTRACTで固定する：上のresultのfieldと型、report（`report_id, operation_id, payload_hash, receipt_id, grant_id, sequence, state, observed_at, result`）、sequenceの単調性、下の遷移表、既知factの不変性、枠の解放条件。
- 受入を止める：どのfieldが製品の起動証拠・版・health・再接続を表すかの**意味**。これは製品ownerのsource facts（§9）を受けてから決める。それまでdevice registrationには `verified_result_supported=false` だけを許し、`succeeded` の形のreportが来ても、stateは `unknown` として採用する（report自体は履歴として保存する）。R4bの `causal_evidence_supported` と同じ扱いで、推測した成功schemaで本番の成功を名乗らない。v1は登録が空なので、`true` の経路は合成試験だけで確かめる。

**reportの処理順**（同じoperation・同じgrantの範囲）。各reportを次の順で処理し、前の段で止まったものは後の段へ進めない。

1. **形と束縛**：rawの閉じた形・厳格JSON、保存済みO/G/Nとの完全な束縛（operation_id・payload_hash・receipt_id・grant_id・release_id・manifest_digest・target_code_seq）を検査する。外れれば400/403/409で、holdは作らない。
2. **既知factとの照合**：既知factは `start_receipt_id`・`started_at`・`verified_at`・`installed_release_id`・`installed_code_seq`。nullは「未知（まだ報告していない）」を意味する。保存済みの値がnullで、reportが初めて値を持つ場合は受け入れる。保存済みの値があり、reportが**別の値**を持つ場合は矛盾で、409とし同じbatchでintegrity holdを保存する。保存済みの値があり、reportがnullの場合は「再掲していない」だけとして扱い、既知の値を消さない。
3. **採用する状態の導出**：reportの `state` と、元のdevice registrationの `verified_result_supported` から、採用する状態を決める。成功形（`succeeded` の形を満たすもの）で `verified_result_supported=true` なら `succeeded`、`false` なら `unknown`。それ以外はreportの `state` のまま（running/failed/unknown）。reportに書かれた状態（`reported_state`）は履歴として別に残す。
4. **sequenceによる区分**：最新のforward reportと比べる。
   - sequenceが大きい：forwardの候補。下の遷移表で、現在の採用状態から次の採用状態へ進めるかを判定する。進めれば採用し（`disposition=advanced`）、進めなければ409（後退）とし、holdを保存する。
   - sequenceが同じ：同じhashなら重複（`duplicate`、元のResult）。別hashなら矛盾として409、holdを保存する。
   - sequenceが小さい：遅れて届いた履歴。段2で矛盾がなければ `history` として保存し、状態・枠は変えない。後退や矛盾とは扱わない。

**状態遷移**（採用状態どうし。forwardのみ）：

| 現在 | 進める次の採用状態 |
| --- | --- |
| （reportなし、grant済み） | running、unknown、failed、succeeded（完全な成功形が初回に届いた場合も、段1〜3を満たせば受け入れる） |
| running | running、unknown、failed、succeeded |
| unknown | unknown（成功形を `false` の下で再報告した場合や、新しい既知factを含むunknown）、failed、succeeded |
| succeeded / failed | なし（後のforwardは409。sequenceが小さいものは `history`） |

**枠の解放**（採用状態と、保存済みの既知factで判定する）：

| 解放する | 条件 |
| --- | --- |
| する | `grant_id IS NULL` のexpired / canceled / stale |
| する | 採用状態が `failed`、error_codeが `PRECHECK_FAILED` か `START_WINDOW_EXPIRED`、かつ**保存済みの既知fact 5項目**（`start_receipt_id`・`started_at`・`verified_at`・`installed_release_id`・`installed_code_seq`）がすべてnull（どのreportでも開始・導入が報告されていない、確実に開始前の失敗） |
| する | 採用状態が `succeeded`（`verified_result_supported=true` の下でだけ生じる） |
| しない | running、unknown、開始または導入が一度でも報告された後の `failed`、期限到達、取消要求 |

**開始前の失敗で解放した事実の保持**：開始前の失敗として枠を解放したとき、中央は同じbatchで、そのoperationに単調なフラグ `released_prestart=1` を保存する（0019の `release_apply_operations` の列、0→1のみ）。以後は、どのsequenceのreportであっても、開始の事実（`start_receipt_id`・`started_at`・`verified_at`・`installed_*` のどれか）を含めば、開始前としたことと矛盾するので409とし、同じbatchでintegrity holdを保存する。解放した枠を取り戻すことはせず、holdでそのdeviceの新規操作とgrantを止める（§5の伝播、別のoperationが枠を持っていても同じ）。開始の事実を含まない後着は、これまでどおり `history` として受け付ける。純関数 `decideApplyReport` は、この保存値を `stored.released_prestart` として受け取り、解放の判定結果を `releasedPrestart` として返す。保存とCASは中央の責務である。

開始または導入（`installed_*`）が既知になった後のreportが `started_at=null` で `PRECHECK_FAILED` を名乗っても、段2により既知の開始は消えないので、開始前の失敗として枠を解放しない。実行済みのものを失敗や未開始へ読み替えて枠を解くことはしない。開始後のfailedで枠を解放しないのは、製品側で途中まで適用された可能性があるためである。この枠を人の判断で解く手順は未定義のまま残し、自動では解かない。

中央はreportの結果でH/I/Fを更新しない。これらの正本は製品ownerのjournalのままとする。

report/statusは、元のoperation/payload_hash/receipt/admissionが保存済みであることを必須とする。**reportはさらに保存済みのgrantを必須**とし、**statusはgrantがまだ無い（admission済み・grant未発行）状態でも**、同じscope・現在のactive HMAC・元のadmissionへの束縛を満たす読取りに限って応答する。admission前の操作、別device・別scopeの照会は拒否する。case close・期限・flag OFF・policy取消の後も、現在のactive device/key、同一scope、外部realm・非quarantine、HMACを再検査したうえで受け付ける。新しい実行許可は与えない。鍵rotation後の元鍵lineageは、R4c-2の限定guard（最大64 credential record）を同じ条件で使う。

DB復元時は既存の外部 `REALM_EPOCH` / quarantineで旧realmのauthority・承認・grantを閉じる。0019をdown migrationで消すことは禁止する。R5aの中央Trust表を巻き戻してanti-rollbackを回避できないことは、R5a §2の復元holdをそのまま使う。

## 7. HTTP契約

全経路は固定hostへのPOSTで、厳格JSON・raw body 16KiB以下（planは8192 bytes以下）。HMACとrequest ID・raw hashによる冪等性はR4c-2 §3と同じ。各Resultの `schema_version` は `sdc.release.apply-<route>-response.v1`。

| 端末POST（Support Broker、prefix `/v2/releases/apply/`） | Request | Result |
| --- | --- | --- |
| `plans/report` | plan report | `report_id, plan_hash, blockers:[]` |
| `cases/preview` | preview CONTROL | `intent, approval, preview` |
| `cases/accept` | `{control, receipt}` | `acceptance` |
| `requests/poll` | poll CONTROL | `context:null` または `{intent, approval, acceptance, operation, admission|null}` |
| `operations/admit` | admit CONTROL | `admission` |
| `operations/grant` | grant CONTROL（`grant_request_id, operation_id, payload_hash, receipt_id, admission_id, preconditions, state`） | `admission, grant` |
| `operations/report` | report CONTROL（R） | `operation_id, receipt_id, report_id, outcome_hash, disposition, operation` |
| `operations/status` | status CONTROL | `operation_id, receipt_id, report, operation` |

| 管理POST（self/customer共通、prefix `/admin/v1/support/releases/operations/`） | Request | Result |
| --- | --- | --- |
| `propose` | `{proposal_id, operation_id, plan_report_id}` | `intent, operation` |
| `approve` | `{approval_id, operation_id, intent_hash}` | `approval, operation` |
| `revoke` | `{revoke_id, operation_id}` | `operation_id, operation` |
| `read` | `{case_id, device_id}` | 同case最大20件の閉じた管理view |

R5aの `/admin/v1/releases/*`（self `operator_owner` 専用）とは分ける。個別承認は顧客Consoleからも行うためで、既存 `/admin/v1/support/*` の転送と現在権限の検査を使う。拒否の分類は既存どおり（構文400、HMAC401、未知・越境403、409、413、415、上限429、保存/正本不明503）。

**quotaと監査**：新規requestは、既存restartと同じ240件/device/caseを新表で数える。同じIDの再送は数えない。report/statusは既存のglobal admissionで制限する。各commitに `RELEASE_APPLY_<CODE>` の監査を同じbatchで入れる。

## 8. 実装の分割とpath案

| 段階 | 所有する最小file |
| --- | --- |
| R5B-CONTRACT | 新 `fleet/releases/apply-wire.js`（閉じた型・hash DAG・純validator）、`fleet/releases/apply-signatures.js`（3purposeの署名・検証、専用pin）、`contracts/releases/apply.schema.json`、`contracts/releases/apply-vectors.json`、`contracts/releases/apply-api.schema.json`、`docs/api/release-apply-openapi.yaml`、`test/release-apply-contracts.test.js` |
| R5B-CENTRAL | 新 `fleet/releases/apply.js`（handler・authority・CAS）、`fleet/migrations/0019_release_apply.sql`、`test/release-apply.test.js` |
| 既存hook | `fleet/support/broker.js`（`/v2/releases/apply/` の振分け）、`fleet/console.js`（case詳細の表示と固定form、管理転送）、`fleet/support/operations.js`・`restarts.js`・`configurations.js`（4表の枠・合計20件・hold）、`fleet/retention.js`（pregrant期限・stop・destruction条件）、`package.json`（check対象）、`fleet/*.wrangler.example.jsonc`（`RELEASE_APPLY_ENABLED:"false"`・`RELEASE_APPLY_POLICY`） |

R5aの固定部品（`contracts.js`、`signatures.js`、`state.js`、`wire.js`、`0018`、gold vector）と `src/security.js` は変更しない。CONTRACTの独立受入後にCENTRALへ進む。

試験予算：直近の正式一括は74.2秒（上限90秒）。新規試験は合計+5秒以内を目標にする。署名にはテスト用の操作鍵（既存restart試験と同じ合成鍵の方式）を使い、RSA鍵の生成は対象試験の中で一度だけ行う。上限を推測で延ばさない。超える見込みなら、試験を削らずに分割案を先に共有する。

## 9. 必須の合成受入と未受入の境界

1. **scope/authority**：tenant/device/environment/case/各epoch/pin familyの取り違え。登録が空の場合、外部policyだけ・DBだけの更新、診断・restart・config同意の流用は拒否する。commit直前のactor降格・承認者失効・鍵失効でも保存しない。
2. **plan**：Trust digest・epoch・attestation・bindingの不一致、期限切れのplan、blocker 1件以上、例外mode、`self_test` 以外のcanaryを拒否する。plan報告の検証後・commit前にTrustが進んだ場合は保存しない。
3. **期限**：E の固定と1分未満の拒否。5分・30秒・30分の境界、実施窓外、accept期限後の再送で延長されないこと。
4. **grant CAS**：approve後にTrustが更新されると409 `RELEASE_TRUST_STALE`。取消・期限・権限変更がgrantの前にあればgrantは出ない。同時grantは1件だけ成功する。
5. **receipt/history**：同じID・同じbytesは元のResultへ収束し、別bytesは409。ACK喪失後のstatus、報告の後退拒否、矛盾報告のintegrity hold。
6. **SQL/枠**：4表に同時に提案しても1枠だけ。全方向のtrigger、合計20件、旧SQL相当のINSERT、flag OFF、case close、tenant stop、DB復元とquarantine、0019を保持したrollback。
7. **HTTP**：最大長の全wrapperが16KiB以内であることを、CONTRACT段階の最大値fixtureで確かめる（grantのfield一覧を閉じた後）。CSRF・Origin・権限・UIのescape。
8. **鮮度**：承認後にHが上がる・I/Fが変わる・未解決Jが生じる各場合に、grantの新しいstateで409 `RELEASE_PLAN_STALE` になること。plan報告の後、承認待ちの間にpreflightが古くなっても、grantの新しいpreconditionsで通る。新しいpreconditionsの `observed_at` が5分を超えて古い・未来、`observed_at`/`free_bytes` 以外の差、置換後のblockerが1件以上のときは409 `RELEASE_PLAN_STALE`。Trust・attestation・signer・registrationの各期限を、それぞれ境界の±1秒で確かめる。
9. **provision・self-test**：provisionの取消後は新規操作とgrantを拒否し、report/statusは受け付ける。顧客tenantのdeviceは、planが `self_test` と申告しても拒否する。
10. **holdの伝播**：apply holdが立った後、旧3表へのINSERTと初回grantがDBで拒否されること。config holdがapplyのINSERT・grantを拒否すること。枠を解放した後のholdでも拒否されること。
11. **結果**：開始前の失敗で枠を解放した後に、開始の事実を含むreportが遅れて届けば（sequenceの大小によらず）holdになること。admissionが別のoperation・payloadを指すか、grantより後の場合は結果を受け付けないこと。progressのreportが届かずに初回で完全な成功形が届く場合（`true` ならsucceeded、`false` ならunknown）、`false` の下の成功形の再報告（unknown→unknown）、unknownの後に既知のstart証拠が初めて届く場合（null→値は受理、値→別の値はhold）、開始が既知になった後の `started_at=null` のfailedが枠を解かないこと、sequenceの小さい遅着が `history` になり後退扱いにならないこと。さらに、遷移表にない遷移、既知factの変更、`verified_result_supported=false` の下の成功形reportが `unknown` として採用され枠を保持すること、開始後のfailedが枠を保持すること。

これらは予定した試験で、まだ実行していない。本書で固定できないのは次の点で、本番有効化の前に別々の受入を要する。

- 製品ownerのsource facts：updaterのowner_id/revision、update.lock→run.lockとrestart予約の関係、journalのSPENT・開始・検証の意味、起動証拠・版・health・再接続のfield、unknownからの回復。MCSタブの所有であり、CSDCから製品を編集しない。照会するときは、非機密のowner・lock・journal・resultの意味だけに限り、実装の移譲やログの収集は頼まない。
- 操作鍵の真正な配布と専用pinの製品への導入。
- 例外mode（select_below_seen / code_rollback）の個別承認、canaryの段階進行（consented_single / customer_batch）と24時間観測。
- 実D1での0019の適用、実HTTP、実機、配備、有効化。integrity holdの手動解除手順。
