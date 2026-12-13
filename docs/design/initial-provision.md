# 初回provision：認証済みConsoleからの個別導入

2026-10-24。実装対象の固定契約v1。配備・実鍵発行・顧客有効化は含まない。実issuer/channel/pinと復元台帳の受入までは既定OFF。R1/R4a/R4b既存wire・署名用途・grant CAS以後最大30秒in-flightを変更しない。

## 目的と初回の真正性

既知の管理画面originへ独立に接続し、Access JWT、現在のowner/tenant_adminとscope、CSRFを検証したConsoleが公開設定を発行する。現地導入者はその認証済み画面で表示された対象/root ID・exact bundleのSHA-256を、導入対象と受信bytesへ照合する。受信JSONの自己申告、HTTPS形式、本人の「はい」、資料自身の署名だけで初回trustを成立させない。実際の担当者・認証経路の確認は運用受入で別記録する。

root IDは製品が私有領域へ保存するUUIDv4。path、path hash、秘密、物理端末の証明ではない。既存rootをunknown/missingから自動freshへ戻さない。復元・紛失は現行正本との再照合・新しい個別発行へholdする。

初回monitor bundleは既存の未使用enrollmentに結び付け、deviceを要求しない。登録後ACKはそのenrollmentで実際にactiveになったdeviceだけが行う。同じinstallationの別deviceによるroot横取りを認めない。monitor更新は、現在headを明示して同じroot・同じenrollmentのactive deviceを確認する場合に限り行う。旧bundleやenrollmentを新端末へ自動移行しない。support/restartは既存active deviceと現在のactive enrollment/claimへ結ぶ。

新provisionは独立したopt-in。authority未設定の既存R4だけが従来の認可を使える。authority設定後にflagをfalse/未設定へ戻しても新規支援は拒否し、同時初期化もCASのauthority不在条件で止める。新コードの配備には0014を含むmigration受入が必要。auto profileの発行・保存には0043のCHECK拡張も必要。古いbinaryそのもののrollback防止は別の配備・復元gateである。初期化済みrealmとDB外REALM_EPOCHを共通安全基線として使うが、顧客R3・R4・R5の有効化を要求しない。従来R1の登録・heartbeatの入力/予算/動作は変更しない。

## サーバーの公開設定と有効化

`PROVISION_ENABLED=true` に加え、`PROVISION_POLICY` のstrict JSONを要求する。exact fields:

`schema_version: sdc.provision.policy.v1`, `issuer_ref`（opaqueな小文字identifier、1〜64字）, `policy_revision`（UUIDv4）, `channel_ref: authenticated-console-manual-v1`, `profiles`（1〜4件）。

profileのexact fieldsは `profile_id`（monitor/support/restart/auto）, `origin`（path/query/fragment/userinfo/非443portのない固定HTTPS origin）, `audience`（既存Fleet規則）, `pins`。profileは重複不可。monitorのpinsは空。supportは既存operation/execution-grant/consent-preview、restartはrestart専用3purposeだけを許す。autoはv3自動更新の専用8purpose（`mcs-auto-offer-v3`・`mcs-auto-compatibility-v3`・`mcs-auto-grant-v3`・`mcs-auto-ack-v3`・`mcs-auto-status-v3`・`mcs-auto-health-ack-v3`・`mcs-auto-consent-preview-v3`・`mcs-auto-consent-receipt-v3`）だけを許し、support/restartの同意を拡大解釈しない。pinは既存のexact `kid,purposes,spki,not_before,expires_at`、RSA3072/e65537/SHA256、最大8件・kid重複不可、profileの必要purposeを網羅する。選択profileの全pinが現在有効で、必要用途を網羅しなければ拒否する。未来のrollover pinを先行配布しない。切替は新しいpolicy revisionの個別承認と再配布を要する。新署名用途やprivate keyを追加しない。

policyのCJSON SHA-256を`policy_hash`とする。Console hostは既存`CONSOLE_HOST`、device status/ACKは既存ingestへ置く。URL/pin/kid/audience/issuerはHTTP requestで指定させない。

DBのsingleton `provision_authority` は `realm_epoch,console_origin,policy_revision,policy_hash` を保持する。信頼済み運用者用の内部helper `configureProvisionAuthority` だけが、初回nullまたは旧policy_hash/旧revisionをCASし、approval UUIDと監査を同batch保存する。公開HTTPから実行しない。同一realmで既発行のpolicy_revisionを再利用しない。policy/realm変更時は既存headをrevokedへ単調変更して世代を進める。旧Worker/configはDBのpolicy_hashまたはConsole origin不一致で失敗する。自己申告の新policyをrequestから登録する経路はない。

## 機械可読bundle

CJSONは既存support canonicalを使い、hashはbundle自身の全fieldを対象とする。bundleにhash自身を入れない。全bodyはUTF-8 JSON・16KiB以下・depth8・未知field/重複key/BOM拒否、no-store。

bundle exact fields（すべて必須）:

- `schema_version: sdc.provision.bundle.v1`
- UUIDv4: `provision_id`（issue_idと同値）, `root_id`, `enrollment_id`, `policy_revision`。`previous_provision_id` はUUIDv4またはnull。
- scope: `tenant,installation`（既存identifier）, `environment`（既存規則）, `realm_epoch`（既存epoch規則）。
- `profile_id: monitor|support|restart|auto`, `generation`（1〜2147483647の整数）。
- `device_id,claim_id` はUUIDv4またはnull、`device_epoch` は非負整数またはnull。monitor初回は3つともnull、support/restart/autoは現在の値が必須。
- `origin,audience,pins` は選択したserver profileの値。
- `console_origin` は既存Consoleの固定HTTPS origin、`issuer_ref,channel_ref` はpolicyの値、`issued_by` はSHA256(CJSON([検証済issuer,subject]))、`validator_revision: sdc.provision.validator.v1`。
- `policy_hash` は64hex。
- UTC epoch milliseconds: `issued_at,import_expires_at,expires_at`。`issued_at` はDB時刻、importは最大30分（monitorはenrollment token期限以下）、authority期限は最大30日かつ選択pinの最短期限以下。import後の継続許可/監視同意とは別。

`bundle_hash = SHA256(CJSON(bundle))`。同じprovision_idのscope/bytes/hash/期限/issuerを変えない。

## POST APIとexact request

管理APIはselfと既存customer installation prefix。既存JWT/CSRFに加え現在の`fleet.manage`、selfでは現在operator_owner、customerではtenant_adminを要求。support_operator/auditorへ配布権限を広げない。

| route | schema_version | bodyの残りの必須field |
| --- | --- | --- |
| `/admin/v1/provisioning/issue` | `sdc.provision.issue.v1` | `issue_id,root_id,profile_id,enrollment_id,device_id,expected_generation,expected_provision_id` |
| `/admin/v1/provisioning/read` | `sdc.provision.read.v1` | `provision_id,root_id` |
| `/admin/v1/provisioning/revoke` | `sdc.provision.revoke.v1` | `revoke_id,provision_id,root_id,bundle_hash,expected_generation` |
| `/v2/provisioning/status` | `sdc.provision.status.v1` | `provision_id,root_id,bundle_hash,local_receipt_id` |
| `/v2/provisioning/ack` | `sdc.provision.ack.v1` | `ack_id,provision_id,root_id,bundle_hash,local_receipt_id,applied_at` |

管理bodyのCSRFは既存共通層だけが扱い、handler requestには含めない。raw request hashはCSRFを含む元bytesを使う。IDは小文字UUIDv4、hashは小文字64hex。expected_generationは0〜2147483646、初回は0/nullの組、更新は現在headの世代/IDを明示する。monitor issueのdevice_id=null、既存enrollmentはissued/未失効・未claim。support/restart/autoはdevice_id非null、当該deviceのactive enrollmentを要求する。任意type/URL/path/pin/期間の入力は不可。

成功handler response（HTTP層のみ既存`request_id`を追加）:

- issue: `schema_version: sdc.provision.issue-response.v1, bundle, bundle_hash`。初回201、保存済み同一要求の再送200。
- read: `schema_version: sdc.provision.read-response.v1, status, bundle`。currentだけbundle、他はnull。
- revoke: `schema_version: sdc.provision.revoke-response.v1, revoke_id,provision_id,root_id,bundle_hash,generation,revoked_at`。世代は失効後のhead世代。
- status: `schema_version: sdc.provision.status-response.v1, status`。
- ack: `schema_version: sdc.provision.ack-response.v1, receipt`。

status exact fields: `provision_id,root_id,bundle_hash,generation,current_generation,current_provision_id,state,realm_epoch,policy_revision,expires_at,receipt`。stateはcurrent/superseded/revoked/expired、世代は照会issuanceと現在headを分ける。receiptは同一local_receipt_idの中央ACKがあればreceipt、なければnull。新trustのbytesやgrantはdeviceへ返さない。

receipt exact fields: `ack_id,provision_id,root_id,bundle_hash,local_receipt_id,device_id,claim_id,key_id,generation,accepted_at,applied_at`。元の値を保存し、再送で期限/時刻/世代を延長しない。applied_atはissued_at以降・import_expires_at未満・現在時刻+5分以下。現地の保存申告を記録するだけで、物理端末やsecret/業務正常性を証明しない。

エラーは既存code/request_idだけ。400 invalid shape/JSON、401現在認証不成立、403 scope/disabled、409 ID改変/CAS/失効・期限/専用quota、413/415共通body、429共通request制限、503設定/保存不能。未知と他scopeのIDは同じ403。legacy realmでこの新経路は拒否する。

## 永続状態と競合

migration0014はauthority singleton、immutable issuance、head、immutable ACK、immutable revoke、authority変更receiptを新設する。scope/installation/enrollment/deviceはFKで照合し、保存済みbundle/receiptはUPDATE/DELETE禁止。headの主キーはtenant/installation/environment/root/profile、世代は減少・再利用・同世代ID差替えをDB triggerでも禁止する。失効は世代+1で同じ最新IDを墓標に保持。次の個別issueはさらに+1し、旧発行は戻さない。

request_commitsは24h cleanupされるため業務receipt正本にしない。同じissue_id/ack_id/revoke_id・同じraw hashは保存済み結果へ収束し、違うraw hashは409。再送にも現在actor/device/realm/policyを検査し、失効済みbundleを再配布/再許可しない。admin read/device statusは常にfresh metadataであり、保存済みread応答で失効を隠さない。

各CASは現在realm/契約/actor/installation、singleton policy_hash、選択enrollment/device、head、期限、専用予算を同batch照合し、receipt/監査と同時に確定する。exportのCAS以後に取消された送信済みbytesは回収できない。headの現在性を示すmetadata照会・再発行を必要とし、statusだけで新trustを適用しない。

support/restartではdevice/profileにつきactive rootは一つとし、別rootへの変更前に旧rootを明示失効する。provisionを有効にした環境のBrokerは、現在head/realm/policy/端末世代・現在鍵のACKを新規preview/accept/poll/admit/grant/inspectionの認可CASにも含める。statusと既知receiptの後着reportは照合専用のまま。旧wireへprovision fieldを足さず、local rootと同意の独立照合は製品所有者が維持する。

専用枠: issueはinstallationごとUTC日10成功、read/statusはroot/profileごとUTC日60成功、ACK/revokeはroot/profileごとUTC日10成功。root IDの作り直しで発行枠を回避させない。各commitは共通global受付枠も使い、同一保存済みreceiptの再送は専用成功数を増やさない。R1 heartbeatのdevice/fleet budgetへ加算しない。管理画面の一覧にもinstallationごとUTC日60成功の専用枠（console/all）を設ける。root/profileの個別read/status枠とは別で、61回目からは翌UTC日まで409となる。監視用の周期reloadには使わず、IDが既知の個別read/revokeはそれぞれの枠で扱う。この初期1台向けの上限は、多担当・頻繁な利用へ広げる前に再評価する。これを費用上限とは呼ばない。

## 更新・失効・復元

初回trustを遠隔更新の鍵へ自動昇格しない。更新/全pin失効/issuer漏洩は独立に認証したConsole/導入経路へ戻り、旧scopeを新値へ自動移行しない。DB外REALM_EPOCH＋DB head/失効墓標を基線とし、DB復元前は既存quarantine手順で外部epochを新発行し、独立失効台帳・期限を照合する。新authority設定の有効化も信頼済み運用者の明示CASで行う。

DB/OS/外部台帳の同時rollbackをDB内counterやローカルhashだけで検出できるとは保証しない。旧epochの結果は新規許可に使えない。復元台帳が不明なら発行/適用をholdし、既知の現行基線から再承認する。外部Keychain writerとlocal latchの直列化は製品所有者の別受入。中央grantの30秒in-flight契約は不変で、provision status照会の成功を即時失効観測の保証へ昇格しない。

初回importの成立は現地の検証済みbytesとローカルreceiptであり、登録後のdevice ACKとは別である。新provisionのACKを従来R1の初回登録/heartbeat完了の前提へ追加しない。Oracleの匿名設計助言（browser/GPT-6-pro/Pro、`review-an-anonymous-device-support`）を、既存epoch/CASとこの境界へ照合した。独立失効台帳だけで最新headの保持も証明したとは扱わない。

## 受入

正常な初回monitor（deviceなし）→通常登録→同じenrollmentのdevice ACK、既存device support/restart、用途別pin/期限、exact hash、同ID改変、ACK喪失後status/replay、issue競合、失効競合、owner降格/CSRF/契約取消/realm変更/policy切替/DB失敗・監査失敗、別tenant/device/enrollment/root、先祖bundle/世代/復元、quotaとheartbeat分離、未知field/PHI/secret/path/rawlog拒否を合成で固定する。実配布・MCS caller・実Cloudflare/D1/Mac・復元演習は別gateであり、合成成功だけで有効化しない。
