# R4: 遠隔サポートの通信・承認・実行契約

2026-10-23。**R4aの中央コード・機械契約は実装・合成検証済み。製品側runner/相互接続は未完了**。Mac実機受入・配備・顧客有効化は未実施で、`SUPPORT_ENABLED` は既定OFF。根拠は [v2.0 第20〜22章・T36〜T41](../specs/implementation-v2.0.md) と [v2.1 第3〜10章・SUP-T01〜18](../specs/remote-support-v2.1.md)。後続R4b/R4c/R5の記述は設計条件であり、実装済みのR4aと区別する。R3の実運用受入を省略して有効化しない。

中央の[最終結果](../release/r4a-results.json)は344成功・失敗/skip各0、88対象pathのhash一致を固定する。段階全体の実装完了・Mac実機受入・配備・顧客有効化はfalse。

契約の正本は [OpenAPI](../api/support-openapi.yaml)、[制御schema](../../contracts/support/control.schema.json)、[operation・approval・grant schema](../../contracts/support/operation.schema.json)、[診断schema](../../contracts/support/diagnostic-result.schema.json)。[制御vector](../../contracts/support/control-vectors.json) と [署名vector](../../contracts/support/signature-vectors.json) は合成資料で、実機成功証拠ではない。中央実装は [Broker](../../fleet/support/broker.js)、[cases](../../fleet/support/cases.js)、[operations](../../fleet/support/operations.js)、[contracts](../../fleet/support/contracts.js)、[signatures](../../fleet/support/signatures.js)、[0008](../../fleet/migrations/0008_support_cases.sql)・[0009](../../fleet/migrations/0009_support_operations.sql)。運用は [R4a手順](../runbooks/r4a-support.md) を参照する。

## 1. 段階と所有者

| 段階 | 今回確定させる契約 | 有効化に必要な別gate |
| --- | --- | --- |
| R4a | case、同意、担当grant、固定診断、操作署名、receipt | R3受入、共通schema/vector、Mac署名adapter実受入、固定診断の非収集確認 |
| R4b | 登録済みserviceの個別承認付きrestart | owner側のoperation束縛受付・一回開始CAS、世代間の因果証拠、終了追跡と再送副作用の受入 |
| R4c-1 | 型付きartifactと転送・取得・保持 | manifest、転送状態、R2/D1途中失敗、quota、削除の別受入 |
| R4c-2 | 許可キーの設定差分 | profile、base_revision、個別承認、原子適用と復旧競合の別受入 |
| R5 | 正式リリースの計画・適用 | 独立release署名、互換性、既存更新所有者、canary |

中央CSDCはcase、担当grant、顧客承認、operation、execution grant、監査と共通schema/vectorを所有する。MCS側は製品別診断provider、ローカル同意、既存lock、永続receipt、操作の開始から終了までを所有する。他リポジトリへの承認や担当を本書から追加しない。

MCS担当からの接続情報では、v1.1.0に `mcs/ops/support_diagnostics.py` の `shared_report()`（`mcs.support-diagnostics.v1`）がある。2026-10-23の製品担当による現HEADのnative読取り調査回答を、第6・7節へ反映した。本書の編集担当は他リポジトリや製品sourceを読んでいない。以下の製品接続情報は**製品担当の調査回答**であり、遠隔provider/owner拡張の実装済み・実機受入済みという意味ではない。

R4a providerは既存の検証済み観測の純粋なsubsetを返す。ローカル共有診断全体をそのまま送らず、中央固定DTOに必要な部分だけを生成元で投影する。`cmd_doctor()` はPython/service probeを含むため、remote要求から全体を実行しない。

## 2. case・同意・担当範囲

caseは `tenant / installation / device / environment / case_id` の完全一致で扱う。所属はcredentialと登録台帳から解決し、要求bodyのtenantや署名済みでない表示名を所属の根拠にしない。初版は1 caseにつき1 deviceとし、別端末・別環境は別caseにする。

R4aのcase台帳と許可は次のとおり。

- `case_id`、対象scope、`product`、`purpose_code`、`state`、`case_epoch`、作成/失効/終了時刻。
- `purpose_code`: `NOTIFICATION_FAILURE / PROCESS_STALL / CONFIG_MISMATCH / UPDATE_FAILURE / HEALTH_CHECK`。自由な理由文・任意添付は持たせない。
- 初回有効期間は最大30分。再承認は `case_epoch` と `local_consent_epoch` を進め、既存operation/grant・旧担当の実行期限を延長しない。担当の再許可も明示的に行う。
- 同意版は `sdc-support-consent-v1`、capability版は `sdc-support-capabilities-v1`。同意は3つの固定診断IDから選び、通常監視の許可と分ける。restart・設定変更へ流用しない。
- 現在の `support_operator / tenant_admin` membership、対象scopeのR3 `support.operate`、当該caseの `case.operate` 担当grantをすべて要求する。作成者の初期閲覧/実行担当行は作成と同batchで保存するが、同意前の収集は不可。担当付与は顧客 `tenant_admin`、selfはそのscopeの `operator_owner` だけ。担当者が既知case IDから自分を追加する迂回は許さない。
- 同意・個別承認は現在の顧客 `tenant_admin`（selfでは `operator_owner`）とR3権限を別途要求する。承認者の現membership/grantも実行時に再照合する。自動事前承認はR4aでは使わず、診断ごとの個別承認で固定する。self ownerを顧客へ昇格しない。

承認台帳は `approval_id / approval_hash / requested_by / approved_by` と、対象intent hash（第4節）、許可範囲、期限、世代を保持する。actorは中央の検証済みidentityへ結び付く不透明な参照とし、メールアドレスや任意表示名をwireへ出さない。担当者と承認者の両方について、署名時・grant消費時に現在権限を再確認する。

caseは `open → closed / canceled / expired`。閉鎖は顧客管理者か現在担当者に限定し、`customer_confirmed: true` は顧客管理者だけが記録する。顧客確認と技術結果は別で、閉鎖しても `unknown` を `succeeded` に変更しない。終了後の閲覧にも現在のR3 `support.read`、当該caseの残存 `case.read`、最大7日の保持期限を毎回確認する。内部identityは現在membershipとの照合用に保持し、wireのactorは `SHA256(CJSON([issuer,subject]))` の64hex参照だけにする。

## 3. 共通wire規則

端末向け制御APIは専用の固定 `SUPPORT_HOST` の **POST `/v2/support/`** 配下だけに置く。`SUPPORT_ENABLED=true` に加え、初期化済みで非quarantineのrealmとDB外の現在 `REALM_EPOCH` を要求する。旧selfの未初期化realmへfallbackしない。R1 heartbeatのbody、endpoint、5分周期、sequence、16KiB契約へ命令・添付を混ぜない。端末で期間限定支援を受け付けるtick/poll予算はMCS所有者が別に実装・受入し、中央コードの存在だけで常時pollを有効化しない。

transportはv2.0の `SDC-HMAC-v1`、既存header、raw body hash、exact path、環境audienceをそのまま使う。HMACは接続者の認証であり支援権限の証拠ではない。固定scheme/host/port/path、no-query、no-redirect、no-proxy、通常TLS検証を維持する。応答に別の取得URLを入れない。

全制御要求・応答はUTF-8の `application/json`、非圧縮、raw bytesで16KiB以下。stream読取中の上限、深さ8、未知field/重複key/不正UTF-8/NaN/Infinity拒否を両側の共通fixtureで確認する。HTTPのGET/HEAD/Rangeや未知routeを代替受付にしない。全応答は `no-store`、エラーは固定codeとrequest_idだけとする。

時刻はpayload内ではUTC Unix millisecondsの安全整数、HMAC headerだけは既存どおりseconds。UUIDは小文字UUIDv4、SHA-256は小文字64hex、epochは既存R3の制約に従う。30秒grantにはHMACの±300秒許容を流用しない。信頼できる現在時刻と誤差上限を判定できない端末は、新規実行を拒否する。

### 初版endpoint

以下は共通の `schema_version: "sdc.support.v1"` を持つ閉じたobject。bodyのcase/operation IDと資格情報・登録台帳から完全scopeを解決し、tenant等の自己申告で許可しない。

| POST path | 要求の固有field | 成功の意味 |
| --- | --- | --- |
| `requests/poll` | `poll_id`, `case_id`, `capability_revision`, `local_consent_epoch` | 自端末の現在許可対象operation envelopeを最大1件返す。空なら `operation: null`。取得自体は実行承認にならない |
| `operations/admit` | `admission_id`, `operation_id`, `payload_hash`, `receipt_id`, `local_consent_epoch`, `owner_generation` | 既存所有者による対象世代の操作予約・受付CAS後の `locally_admitted` receiptを登録する。まだ実行しない |
| `operations/grant` | `grant_request_id`, `operation_id`, `payload_hash`, `receipt_id`, `admission_id` | 現在許可を中央CASで再確認し、一回限りのgrant消費と監査を確定して署名envelopeを返す |
| `operations/report` | `report_id`, `operation_id`, `payload_hash`, `receipt_id`, `state_revision`, `state`, `observed_at`, `result` | receiptの状態報告を保存した証拠。受領を操作成功へ読み替えない |
| `operations/status` | `status_id`, `operation_id`, `payload_hash`, `receipt_id`, `report_id` | 既知の消費済みreceiptまたは保存済みadmitと完全一致する未消費receiptの現在metadataだけを返す。署名・本文・新grantを返さない |

各受付は同じprimary上のread/受付CASでdevice/key、realm、契約、case、担当grant、顧客承認、policy/local consent世代、期限、capabilityを照合する。tenantだけ一致した別device/environmentを許可しない。未知IDと未許可IDのエラーをそろえ、一覧・履歴・通知・exportにも同じ現在case guardを使う。

`*_id` は再送用の不変ID。同じID・同じraw bytesは既存結果へ収束し、違うbytesは409。再送時に変えてよいのはtransportの時刻・nonce・HMACだけ。pollも同じpoll_idの結果を変えず、次の照会は新IDにする。未解決operationに対して次の実行IDを自動生成しない。

読取り専用の`status_id`は不変の実行receiptや応答を予約しない。同じIDの新しい認証済み照会は、より新しいprimary状態を観測し得る。

case終了後はpoll/admit/grantと新規診断結果の受入を拒否する。消費済みoperationだけは、現に認証できるcredentialと不変receiptに束縛した `operations/report` の照合専用subsetを許可する。このsubsetは固定状態・時刻だけを受け、`result: null`、診断収集/新規grant/再実行/延長の能力を持たない。既知pregrantの本文なし照会は別の`operations/status`に限定する。device失効やrealm不一致をこの例外で迂回しない。報告不能な終了はローカル所有者が保持し、信頼した再承認後の照合を待つ。

ConsoleにはPOST `/admin/v1/support/` 配下の `cases/open / consent / assign / close / read` と `operations/propose / approve / read` の8経路を実装した。顧客経路は登録済み `/tenants/{tenant}/{installation}` prefixを付ける。Access JWT、現在membership/grant、同一Origin、CSRFと同batchの対象guardを要求し、端末HMACだけで作成させない。再送hashはCSRFを含む元raw bytesへ束縛する。CSRF期限後に旧要求を書き換えず、現在のreadで保存結果を確認する。

Consoleは要求intentと顧客の個別承認をDBへ記録するだけで、操作/grant秘密鍵を持たせない。`approved` はまだ署名配布済みではない。Brokerの端末pollがDB正本・両actor・現在caseを再確認し、署名と `queued`、再送用応答、監査を同じ保存CASで確定してからenvelopeを返す。

## 4. 不変operationとhash

署名payloadは閉じた `sdc.support.operation.v1` object。R4aの必須fieldは以下。

| field群 | 内容 |
| --- | --- |
| 識別 | `schema_version`, `operation_id`, `product: "hermes-mcs"`, `audience` |
| scope | `tenant`, `installation`, `device_id`, `environment`, `case_id` |
| 操作 | `type`, `params`, `purpose_code`, `capability_revision` |
| 承認 | `requested_by`, `approved_by`, `approval_id`, `approval_hash`, `consent_revision` |
| 世代 | `realm_epoch`, `policy_epoch`, `device_epoch`, `local_consent_epoch`, `case_epoch` |
| 時刻・hash | `issued_at`, `not_before`, `expires_at`, `payload_hash` |

R4aは `type: diagnostics.read`、paramsは `{ "diagnostic_id": "登録ID" }` だけを受ける。IDは `runtime.status.v1 / notification.health.v1 / connectivity.status.v1`。`service.restart` はR4bの別契約・owner受入まで拒否する。任意path、label、pid、argv、URL、shell、sudo、OS再起動、DB復元、投稿を許可しない。

hashの自己参照を避けるため、二段階で固定する。まず `intent_hash = SHA256(CJSON(operation から payload_hash / approval_id / approval_hash / approved_by を除いたobject))` を承認対象にする。operation ID、完全scope、操作、要求者、同意、世代、時刻はこの時点で固定する。承認台帳はこのintent hashと承認者/承認期限を含む閉じたrecordであり、その `approval_hash` fieldを除いたCJSONのSHA-256をapproval_hashとする。最後に `payload_hash = SHA256(CJSON(operation から payload_hash のみ除いたobject))` を求める。承認hashがpayload hashを参照する循環を作らない。

CJSONはobject keyをASCII昇順に再帰整列、余白なし、配列順固定、文字列はschemaで許可した印字ASCIIのみ、boolean/null/安全整数だけ、浮動小数点と負のゼロなし。Pythonの `ensure_ascii=True, sort_keys=True, separators=(',',':')` とWorkersの同じ規則に共通vectorを固定する。JSONの表示順からhashを推定しない。

署名payload自体もこのCJSONで固定する。envelope検証後に復号bytesが厳格JSONとCJSON再生成の両方に一致することを検証する。operationのscope、params、actor、hash、世代、時刻は発行後変更不可。再承認は新operationにし、過去のreceiptを上書きしない。

## 5. 署名envelopeと信頼鍵

envelopeは以下の5 fieldだけを持つ。これは形式説明であり、署名vectorではない。

```json
{"alg":"PS256","kid":"support-operation-1","purpose":"operation","payload":"BASE64URL_CJSON_BYTES","signature":"BASE64URL_SIGNATURE_BYTES"}
```

署名対象は、次の連結による**正確なASCII bytes**。`\n` は1 byteのLF、先頭BOM・CR・末尾改行は付けない。最後のpayloadは復号後の正準CJSON bytesである。envelope.payload自体はそのbase64url表現であり、署名時は復号したCJSONを用いる。

```text
SDC-SIGNED-v1\n{purpose}\n{kid}\n{payload}
```

`kid` は `[A-Za-z0-9_-]{1,64}`、purposeは固定enum、base64urlはpaddingなしの正規形。復号payloadは最大8KiB、envelopeを含む応答全体も16KiB以内。PS256はRSA-PSS 3072bit、SHA-256、MGF1(SHA-256)、trailer 0xbc、saltLength=32。RSA署名は384 bytes。未知alg/kid/purpose、違う用途鍵、期限外鍵、過大入力、重複fieldは拒否し、HMAC等へ降格しない。

| 用途 | 許可する鍵 |
| --- | --- |
| R1 transport | deviceごとのHMAC鍵。以下の署名鍵を兼ねない |
| `operation` | R4操作専用鍵 |
| `consent-preview` | 同じR4専用鍵の明示purpose。5分以内の対象・同意metadataだけを署名し、既存2用途pinへ自動追加しない |
| `execution-grant` | 同じR4専用鍵。署名prefixのpurposeと検証側の固定payload typeでoperationと区別する |
| `release` | Fleet/Admin Workerから利用不能な独立release経路の鍵 |
| `root-keyring` | 別保管3鍵中2鍵の署名。通常配備credentialから利用させない |

公開された任意bytes署名APIはない。Brokerのpoll/grantがprimaryのtyped正本を読み、両actor・現在承認・scope・世代・時刻を照合して内部署名primitiveを呼ぶ。署名前の照合後にも同じ現在条件で保存CASを行い、競合で保存できなかった署名を応答・ログへ出さない。`SUPPORT_PRIVATE_KEY / SUPPORT_SIGNING_KID / SUPPORT_PINNED_KEYS` は承認されたBroker側だけの設定とし、実秘密の配備は未実施。pinはkid・許可purpose・SPKI・有効期間を固定し、合成vectorの公開鍵を本番trust anchorとして流用しない。

R4の初回trust anchorは、承認済み配布・現地導入で固定した公開鍵、kid、許可purpose、版・有効期間とする。未知kidを理由に応答内URLや任意公開鍵を取得せず、下限消失時は新規実行を停止して再登録する。R4の操作/grant鍵はtransport・release・root鍵を兼ねない。遠隔keyring更新はR5の別保管root 2-of-3と単調sequence・失効手順を実装してから追加し、R4の開始条件へ未実装の遠隔更新を循環依存させない。これは独自契約でありTUF準拠を意味しない。

WorkersはWeb Crypto、Macは固定された信頼済みOpenSSL検証adapterを使う。実path、所有者、対応版、入力上限、shell不使用を検査し、PATH探索しない。adapterはR4専用・既定OFF、既存ci/gatesでその範囲だけを許可する。R1の標準ライブラリ経路に新依存を入れない。Mac実機とWorkersの共通正常/異常vectorを受入するまで有効化しない。

## 6. grant・receipt・操作開始の境界

operation状態はv2.0の `proposed → approved → queued → locally_admitted → grant_consumed → running → succeeded / failed / unknown` を維持する。未消費だけ `canceled / expired / denied` にできる。case状態・顧客確認・転送状態と混ぜない。

1. Connectorはoperation署名・完全scope・capability・ローカル同意・期限を検証し、専用私有領域に不変receiptを永続化する。保存できなければ何も開始しない。
2. 製品の既存操作所有者が、自分の既存排他契約の中で対象世代・preflightを検査し、operation/hash/receiptに束縛した予約IDと受付CASによってreceiptを `locally_admitted` にする。wireの予約参照はUUIDv4の `admission_id`、`owner_generation` は小文字32hex。待機中の取消・世代変更・期限切れは受付直前に再検証する。必要なowner APIは製品側で拡張し、adapterが実行中ownerのlifetime lockを外から取得しない。
3. `operations/admit` はreceipt/owner世代との結付きを中央へ保存する。grant要求は同じ世代の有効な操作予約に束縛し、中央のgrant受付直前に現在許可を再確認する。通信待ちには期限を設け、得られなければ未開始の操作予約だけを解放する。実行中ownerのlifetime lockを解放させたり、未承認のdrainを始めたりしない。
4. `operations/grant` はprimaryの現在条件を再検証する。**中央の単一CAS**で当該operationのgrantを一回消費し、固定payload/envelope、receipt結付け、監査を同時確定する。このCASを中央の取消との線形化点とする。監査保存不能なら拒否する。
5. grant payloadは `schema_version: sdc.support.execution-grant.v1`、`grant_id`、`grant_request_id`、完全scope、operation ID/hash、receipt/admission/owner世代、approval hash、全epoch、`issued_at / not_before / expires_at` を持つ。期限は最大30秒かつcase/operation/同意/担当grant/承認の残存期限以下。鍵用途は `execution-grant`。
6. 端末はgrant署名と全結付けを再検証する。既存所有者側のreceipt単一CASで開始権を永続的に `SPENT` にした勝者の同じ実行継続だけがdispatchできる。別thread・再起動後・再送処理がSPENTを読んで開始してはならず、開始済み/不明receiptを開始可能へ戻さない。その後、副作用直前に時刻、ローカル許可、現在owner世代と操作予約を同期確認し、既存所有者だけが一度開始する。restartの実開始境界はownerによるdrain開始であり、adapterの要求ファイル保存ではない。時計誤差上限をuとしたとき `local_now - u >= not_before` かつ `local_now + u < expires_at` を満たさなければ開始しない。そこで失効を検出したら開始せず、消費済みgrantを再利用しない。
7. 所有者は同期処理/subprocessを終了まで追跡する。開始記録後・実処理前のcrashも `unknown` とし、起動時にreceipt/既存journalを照合する。安全に未開始と証明できない操作を自動再実行しない。

grantの初回応答を失っても、同ID・同bytesは保存済みの同一grant/receiptへ収束する。有効な現在許可と期限が残るときだけ同じenvelopeを返し、期限を作り直したり再消費したりしない。同時重複要求も保存済みの同じ応答へ収束させる。取消後/期限後は新しい実行可能bytesを返さず、固定状態の返却または現在認可による拒否とする。別receipt/admission/owner世代への差し替えは409。

ownerの永続化は一時ファイルのfsync、原子的置換、親directoryのfsyncまでの順序と、保証対象のfault modelを製品側で固定する。process crash・OS再起動・電源断を同じ保証と推定しない。各保存境界で故障注入し、SPENT保存後の再開は照合専用にする。ローカルcloseは受付/開始CASと同じ同期境界で確定し、別threadのclose後に新規dispatchする競合を残さない。これらはOracleの一般助言を具体化したowner側の受入条件で、中央実装や実機の証明ではない。

中央消費CASより先の取消は新規grantを拒否する。消費CASより後の取消は `in-flight` と表示する。署名grantの受領後、中央取消を端末が直ちに知る保証はなく、中央D1・端末receipt・製品副作用を完全な分散atomic処理とは呼ばない。最大30秒の実行窓とローカル直前検証が残る制約を承認画面にも表示する。

開始済み仕事はcase終了や通信切断でkillせず、所有者が安全な終了まで管理する。Task取消で同期threadが止まったと仮定せず、closeは新規受付停止と終了待ちを分ける。新しい汎用scheduler、隠れthread、独立更新エンジンを追加しない。

reportの `state_revision` はreceiptごとの単調増加整数。同じreport IDの異なるbytesは409、古いrevisionで最新状態・鮮度を巻き戻さない。`unknown` は不明を示す状態であり、同じ所有者の終端証拠が後で届けば解消できるが、新しい実行を開始しない。中央はunknownを含む未解決operationがあるdeviceへ、別のoperation IDでも次の操作を自動生成しない。`succeeded / failed` の確定結果は不変。特にrestartは受付/exitだけを成功証拠にせず、既存所有者の終了と稼働確認を区別する。

## 7. R4a固定診断DTO

診断結果は `schema_version: "sdc.support.diagnostic-result.v1"`、`diagnostic_id`、`generated_at`、`observed_at`、`status`、`duration_ms`、`error_code` と、その診断専用の閉じた `data` を持つ。DTOも要求全体も16KiB以内とし、入らない結果を切り捨ててcompleteにしない。

`generated_at` はDTO生成時刻で必須。`observed_at` は元witnessの観測時刻で、不明ならnull、非nullなら `observed_at <= generated_at` を要求する。収集時刻や件数から観測時刻を作らない。report外側の `observed_at` はreceipt/report生成時刻で、内容付きreportでは `result.generated_at` と一致させる。所要時間の証拠がなければ `duration_ms` もnullとし、0で埋めない。診断処理の完了と対象の正常性を分け、witness未確認なら診断内容はunknownのまま返す。

| 固定diagnostic | 閉じたdataと証拠 | 送らないもの |
| --- | --- | --- |
| `runtime.status.v1` | mode、process、installed/loaded commitと製品version。下記の証拠がないfieldはunknown/null | 実行path、argv、hostname、user、環境変数、process dump |
| `notification.health.v1` | 検証済みservice witness、credential設定receipt、認証証拠、connector retryの限定射影。未取得はunknown | 通知本文、送信先詳細、token、Cookie、患者件数、Keychain読取り、診断のための通知再送 |
| `connectivity.status.v1` | 現時点では `target_id: sdc-central`、接続unknown、`duration_ms: null` | 任意URL、IP、TLS秘密、内部走査、新規の外部probe |

### 製品担当の調査回答に基づく射影

| field | 採用できる根拠と現時点の扱い |
| --- | --- |
| runtime mode | `mcs_runtime.mode` の `hermes / standalone / unknown` だけを射影する |
| `installed_commit` | `source.disk.revision` が妥当な40hexの場合だけ採用し、それ以外はnull |
| `loaded_commit` | 現 `gateway.source_revision` producerに実際の実行SHAを確認する根拠がなく、通常null。disk commitや起動時刻で補完しない |
| `installed_version / loaded_version` | 検証済み製品versionの証拠がなければnull。中央の `publicPackageVersion` と共通schemaで許可した公開versionだけを受理し、private/local suffixは除去せず拒否する。Python版やConnector版を流用しない |
| process | 対象roleを一意にし、新鮮なstandalone owner statusまたは対応するgatewayの検証済みwitnessがある場合だけ `running / stopped`。stale、role不明、対応根拠なしはunknown |
| notification service | 検証済みworker witnessまたはstandaloneの固定enumを使う。プロセスの存在だけで配送可能としない |
| credential設定有無 | 現shared DTOには根拠がない。Keychainを読まず、設定receiptがなければunknown |
| authentication | 設定の存在をvalidにしない。`slack_identity_unverified` はscope不一致も含むため `reauth_required` へ変換せず、現状unknown。将来の列挙値には用途が一致する明示的な証拠を必要とする |
| retry | 新鮮な `connector.state / retry_at` からbackoffだけを限定射影できる。その他はunknown。接続retryと配送queueのpendingを同じ状態にしない |
| connectivity | 現transportにはTLS/timeout/所要時間を示す受動receiptがない。接続結果unknown・所要時間nullを返し、成功やtimeoutを推測しない |

共通schema/vectorの列挙値だけでなく、各witnessの対象role・世代・元の観測時刻・鮮度・confirmableを製品側で確認する。stale値を現在の正常状態として再包装しない。現時点で証拠のないfieldは、wireの予約fieldがあってもunknown/nullのままである。

`status` と `error_code` は診断ごとの固定enumをschemaで列挙する。自由例外文や「doctor全文を伏字化したもの」をfieldに入れない。`shared_report()` の未知field、ローカル専用情報、将来追加fieldを自動転送せず、中央のstrict schemaでも保存前に拒否する。失敗入力やraw reportをログへ残さない。

診断providerの呼出し自体が患者DB、通知本文、ブラウザprofile、任意ファイルを読む経路でないことを製品側で確認する。remote診断を理由に `auth.test` や外部probeを黙って追加しない。既存の受動観測だけで判断不能ならunknownとし、別の検査が必要なら別承認・別capabilityを検討する。明示的な認証切れ証拠がある場合は顧客の既存ローカル再入力へ案内し、秘密値を遠隔で読み出す機能へ迂回しない。

### R4bの既存restart APIと必要なowner拡張

以下も製品担当の読取り調査回答であり、R4向けの実装・実機受入は未実施である。

- 現 `mcs_standalone.service.request_restart(root)` は新鮮なstatus/generationを検査し、generation・新しいUUID・requested_atを持つ0600の要求をatomic保存してIDを返す。ownerの `Runtime._restart_requested()` は同generation、32桁ID、15秒以内の要求を検査してdrainする。
- この経路にはoperation hash、受付CAS、消費済み記録、完了ACKが未接続である。再呼出しは別UUIDを作るため、遠隔要求の冪等経路として扱わない。現要求の15秒窓とR4 grant最大30秒も同じ期限契約ではなく、owner拡張時に整合させる必要がある。
- `standalone.lock` はserveの全lifetimeにわたりownerが保持する。adapterが同じlockを取得してからgrantを求めるとactive ownerと競合する。`update.lock → run.lock` は更新/marker清掃の経路であり、現restartに接続されていない。既存lock名からR4の新しいlock順序を推測しない。
- 現drainは通常子・orphan・probeの追跡と背景worker停止を行い、通常定期jobは最大600秒後に停止する。update/cmdintakeは中断しない。R4を追加する際はこの終了所有権と保護を維持し、grant失効を理由に開始済み仕事を無条件killしない。

R4bには既存owner側の拡張を必要とする。operation ID/hash・receipt・期待generationへ束縛した受付と一回開始CASを追加し、中央grant受付直前とownerの実際のdrain開始直前の両方で現在許可・時刻・世代を再検証する。adapterで一度検査しただけの要求ファイルをownerが後から無条件実行しない。

grant受付、owner実開始、旧ownerのdrain/終了、次generationの観測、稼働検証は別の証拠として記録する。旧ownerのoperation束縛receiptから次generationへの因果証拠が必要で、要求保存や単なる新generationの存在だけでverified/succeededにしない。応答喪失や因果証拠欠落はunknownのまま照合し、`request_restart()` の再呼出しで解消しない。

preflight候補はmode、statusの鮮度/confirmable、`expected_generation`、`update_in_progress`、`restarting`、`child_work_present`、connectorの固定state、管理対象serviceの所有証拠とする。結果は閉じたenum/boolean/世代/時刻へ投影し、PID/path/argv/任意labelをremote DTOへ入れない。候補fieldの出典・値域・副作用は製品担当とschema/vector固定時に確定する。

service候補 `mcs.standalone` はこの回答だけでは許可済みIDにならない。MCSタブがowner実装を担当する予定だが、本書から担当移譲や実装承認を追加せず、中央のschema/vector固定時に具体的な接続を依頼する。owner拡張、世代間の完了証拠、lock契約、通知再送などの副作用を別gateで受け入れてから有効化する。

## 8. R3の停止・保持・復元との接続

`tenantRealmGuard` / `adminScopeGuard` の現在条件に、case/approval/operationのguardを追加する。事前認可だけで後続SELECTや保存を許可せず、case一覧・診断・audit・通知・exportの対象行をprimary SELECTへcorrelateする。停止/取消は通常のpoll・診断quotaとは別に維持する。支援負荷でheartbeat、失効、既存制限の解除を止めない。

R3の `requestTenantStop / quarantineRealm / runRetention` とR4テーブルを中央で接続済み。停止・復元隔離はcase/同意/担当grantを同batchで無効化し、0009のtriggerで未消費operationを取消/期限切れにする。消費済み/未完了receiptを成功へ変えず、状態照合だけを許す。復元後の新外部realm、quarantine、credential停止により旧署名・旧許可を拒否する。中央の接続は合成検証済みで、実D1復元やMac側の再承認・journal照合は未受入。

`reconcile_only` はここでは処理の制限を表すもので、R4のoperation state enumを増やさない。現在認証可能なdevice/key/realmで、消費済みreceiptへの`result:null`の固定状態reportと、既知pregrantを含む`operations/status`のmetadata照会だけを扱う。副作用、再dispatch、新規診断/grant/延長なし。tenant停止で資格が失効した場合やquarantine中に、通常HTTPから照合する例外を作らない。必要な照合は信頼した運用経路と再承認を別に受け入れる。R3の制限解除receiptとR4の製品操作receiptは別に追跡する。

固定診断出力は中央で7日後の読取を拒否し、retentionで `support_diagnostic_results.result` をNULL化する。operation/hash/receipt・要求応答・失効墓標を保持し、本文の削除で再実行可能にしない。case閲覧はcase作成から最大7日、診断本文も作成から最大7日で、両方の現在条件を要求する。監査は内容ではなくscope/opaque actor/hash/固定状態/時刻を保存し、R3の顧客180日案を契約で確定する。端末の私有領域と物理削除・backupの扱いは製品/運用側の別gate。

中央の初期上限はdeviceごと未解決operation1件、caseごとoperation20件、device/caseごとの制御request240件。不変IDの再送は同じ保存結果を照会する。支援全体の端末/顧客/global admission・通信頻度・料金設定は実有効化前に接続/受入を確認し、この件数上限を請求額保証へ置き換えない。heartbeatの既存予算と失効・解除の先行処理を維持し、unknownから新規操作を作らない。

## 9. Consoleと後続artifact

案件詳細の「概要」「診断」「履歴」をR4aのConsoleへ追加済み。「送受信データ」「変更提案」は該当段階で追加する。scope、目的、担当、顧客承認、残存期限、技術結果、顧客確認、in-flight/unknownを別々に表示する。汎用チャット、任意添付drop領域、SSH terminalを作らない。

R4c-1で `transfers/prepare / transfers/{id}/content / transfers/{id}/status / artifacts/read` を追加するまで、R4aのresultへ添付を埋め込まない。artifactは型付き非圧縮UTF-8 JSONだけ、最大1MiB（設定抜粋16KiB）、1案件10件/10MiB、失敗/受信中も予約枠へ算入する。R2 bucket bindingもその段階で追加する。

転送は `prepared → receiving → staged → validated → available → expired/revoked → deleted`、失敗 `rejected`、保存不明 `reconciling` を別管理する。D1予約→上限/形式検証→不変R2 objectへの条件付き保存→現在許可再検証→D1 CAS確定後ACKとし、R2保存をD1確定や適用成功へ読み替えない。Worker経由の都度認可だけで取得し、public/presigned URLやCDN cacheを初版へ加えない。

R4c-2は設定の完全置換でなく登録profileの型付き差分とbase_revisionを使う。secret/未知keyを保持し、競合は再計画・再承認、lock後と副作用直前に再検証する。更新資材・辞書・実行可能templateを「データ」としてこの経路で実行せず、R5の独立署名と適用承認を使う。

## 10. 検証結果と残る受入

[中央最終結果](../release/r4a-results.json)は296/344成功、失敗/skip各0、88対象pathの最終hash一致。初回の290件中fixture前提1件失敗と対象確認を履歴保持し、署名Broker専有・診断時刻分離・private version拒否・履歴追加後の最終候補へ古い結果を転記していない。Node 22.16.0の隔離runnerと構文検査の証拠を同票へ固定する。

[制御vector](../../contracts/support/control-vectors.json)のpositive17・negative27・response6は規範fixtureであり、全受入シナリオの実行完了を意味しない。MCS側は純粋providerのgenerated_at/source observed_at分離へ追随中。署名adapter・runner・中央/製品interop、Mac実機、配備、顧客有効化は未完了で、段階全体のimplementation_completeはfalse。

有効化前に残る条件は次のとおり。

1. 製品ownerの予約ID、永続SPENTの勝者だけのdispatch、directory fsyncとfault model、同期close・子処理終了追跡を実装・故障注入する。R4bのrestart因果証拠は別gate。
2. 初回公開鍵pin/専用Broker秘密・固定host/realm導入、Mac固定OpenSSLと時刻誤差条件、共通vectorの両側interopを受け入れる。製品providerの非収集・witness品質も確認する。
3. MCSの期間限定受付・case発見・poll/再送予算、支援の端末/顧客/全体枠と費用、ローカル同意と終了を確認する。R1 heartbeatは変更しない。
4. 実D1 migration 0004〜0009、停止・復元・保持/NULL化、backup、実KeychainとR3の未受入条件を残す。中央の344件成功を実機/顧客受入へ昇格しない。

| 受入群 | 最低限の検証 |
| --- | --- |
| T36 / 署名 | 正常vector、prefix/LF/payload改変、別purpose/kid/alg、padding、巨大入力、重複key、期限/世代、salt/key長不一致を両側で拒否 |
| T37 / 現在許可 | 顧客A/B、同顧客別device/env/case、heartbeat鍵だけ、担当/承認失効、事前policy範囲外、signer照合後のCAS競合を拒否 |
| T38 / 開始境界 | owner操作予約待ち中失効、grant受付直前とowner実開始直前の期限/世代検証、取消とgrant CASの両順序、開始記録直後crash、復元旧realmで新規実行なし |
| T39 / 再送 | admit/grant/reportのACK喪失、同ID異bytes409、同grant再消費不可、古いrevision、unknown後の終端照合、終了caseの新規収集拒否 |
| T40 / 所有者終了 | active ownerのlifetime lockと競合するadapter取得を作らず、通信断/Task取消/Connector停止/gateway障害でも開始済み所有者を追跡。旧owner終了→次generationの因果証拠なしはunknown、未追跡thread/subprocessなし |
| T41 / 出力 | 生成元と中央schemaでPHI/secret/path/生log/自由例外/未知fieldを非収集・拒否。無根拠のloaded commit/製品version/認証/接続成功を補完せず、doctor全実行・auth.test・新規probeなし。失敗raw bytesは非保存 |
| v2.1追加 | R4aにSUP-T01〜04/06/13〜15/17〜18の該当境界を対応付け、artifact/設定のSUP-T05/07〜12/16等はR4cの別gateに追加。既存51シナリオを置換しない |


中央コード・機械契約・合成結果と、製品側実装・interop・実機受入・配備・顧客有効化を別に追跡する。今回の文書更新ではコード/schema/他repoを変更せず、追加試験・外部送信・レビュー・配備を実施していない。

補足（中央の遅延確定結果）: state_revisionが新しい同一receiptの確定証拠は、その診断generated_atが先のunknown通知時刻より古くても受け入れる。元の生成・source観測時刻は変更せず、operationの観測watermarkだけMAXで保持する。古いrevisionや終端結果の上書きは拒否する。

## 12. 初回同意と本文なしの受領照合

[ADR-0005](../decisions/0005-support-local-consent.md)で初回bootstrapを固定した。既知origin/pinを先に導入し、人が渡すcase IDで`cases/preview`の署名metadataを確認する。Macは対象・目的・担当・診断・期限を表示し、同意receiptを保存してから`cases/accept`へ固定ID/rawbytesを送る。中央予定epochだけでは端末承認済みと扱わない。初回acceptはpreviewの5分以内、保存済みACKは現在の同意期限まで再取得でき、どちらも期限を延ばさない。中央受付は端末による保存済み同意の申告であり、人の操作の独立証明ではない。

poll/admit/grantは現在device/key/case/全epochと要求者集合に一致する登録を同じCASで要求する。`owner_generation`は操作単位の受付・一回開始に使い、case同意の永続`local_receipt_id`と分ける。operation/approval/grantの`device_epoch`は必須で、省略fallbackはない。pollは個別approval recordを署名operationと同時返却し、approval hash・intent hash・actor・世代・期限を両側で照合する。

案件失効後の診断report ACKは、`operations/status`へoperation/payload/receipt/report IDだけを送って確認する。特定reportのbody hash・状態・revisionと現在operation状態だけを返し、本文やgrantを再送しない。`report:null`は失敗確定ではない。端末資格・realm・tenantの失効とローカル通信停止を迂回しない。

admit ACK喪失後・grant要求前にprocessが終了した未消費receiptも、このmetadata照会で照合する。`grant_id`がnull、`admission_id`が非null、`state_revision`が0、状態が`locally_admitted/canceled/expired`で、保存済みadmit要求のtenant/device/case/operation/admission IDとcanonical ACKの4項目（schema/operation/receipt/`locally_admitted`）が完全一致し、保存raw body hashがSHA-256形式の場合に限定する。`denied`を作る経路は現実装にないため、この未消費照会へは含めない。予定receiptだけ、保存admit欠落・不一致、未消費operationへのreport混入は拒否する。

未送信でも事前永続したreport IDは指定でき、`report:null`・revision 0だけで未開始・未受領とは証明しない。ローカルのprovider未開始証拠と、同じoperation/hash/receiptの中央`canceled/expired`が揃った場合だけ未開始終了へ進める。`locally_admitted`やnull単独では保留中の記録を解放せず、別IDへの差替え・新grant・再実行を認めない。commit前後のprimary読取りは現在device/key、完全scope、ciphertext、device epoch、transport時刻・nonce、realm、tenant有効期限を維持し、case終了・期限後の照会でも資格失効を迂回しない。

未消費4状態はcase終了/epoch変更の0009 triggerと期限sweepで終端化する。cleanup前は新受付を一時停止する。消費済み/running/unknownを自動解放せず、別operationでの再実行も止める。[344件の結果](../release/r4a-bootstrap-results.json)は中央合成証拠であり、MCS runner・実機pin・実D1・配備・顧客有効化の完了ではない。
