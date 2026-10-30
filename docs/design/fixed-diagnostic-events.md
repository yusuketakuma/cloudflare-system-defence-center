# ERR-01〜07: 固定診断イベントの中央契約

2026-10-24。状態：**中央router・Console・retentionへの接続を含む固定候補。最終統合検証中。配備、顧客での有効化、MCS製品側の受入は未完。**

範囲の正本は [error-reporting-scope-proposal.md](error-reporting-scope-proposal.md)。中央ユーザーが ERR-01〜07 の追加実装を明示承認した。R1 heartbeat、既存の R4a/R4b wire と `contracts/support/*` は変更しない。

## 機械契約

| 種類 | 場所 |
| --- | --- |
| Schema（閉じたJSON） | `contracts/diagnostics/diagnostics.schema.json` |
| 合成vector（正14・負25・raw負2） | `contracts/diagnostics/diagnostics-vectors.json` |
| API | `docs/api/diagnostics-openapi.yaml`（JSON形式。YAML 1.2としても読める） |
| DDL | `fleet/migrations/0015_diagnostic_events.sql`（0014に依存しない） |
| runtime | `fleet/diagnostics/{contracts,shared,events,artifacts,broker}.js` |
| 試験 | `test/diagnostics-contracts.test.js`、`test/diagnostics.test.js` |

enum・数値の正本は `fleet/diagnostics/contracts.js`。Schema と DDL がこれに一致することを、契約試験で照合する。

## 送るもの・送らないもの（ERR-01）

event は `component / stage / code / severity / bucket_start / count` の6項目だけで、どれも固定enumか整数。batch は event 1〜64件と `dropped_events`（0〜1000000）・`partial` を持つ。

- `bucket_start` は10分の倍数で、受信時刻の7日前から5分後までに限る。`count` は1〜100000。同じbatch内で同じ組を重複させない。
- 患者情報、秘密値、path、URL、例外文、自由文字列、生ログ、file、commandは、項目として存在しない。文字列はすべてenumで照合する。
- 本文は16384 bytes以下、深さ8以下。BOM、重複key、未知fieldは400で拒否する。最大batchが上限内に収まることを試験で実測している。

## 同意（ERR-02）

- 端末単位で付与する。付与できるのは、self の `operator_owner`、または現在有効な `support.operate` の grant を持つ `tenant_admin` だけ。書込みにはCSRFが必要。端末資格や status の照会からは、同意は生じない。
- 有効期間は60秒〜90日。顧客の場合は、さらに監視契約の期限内に限る。更新すると `consent_epoch` が+1され、前の同意は取り消される。
- 受信時の commit で、次をCASとして再検査する：同意そのもの、device/契約の epoch、realm、付与者の現在の role と grant。取消・更新・付与者の権限喪失・device epoch変更・realm隔離・契約epoch変更のどれでも、その時点で受理が止まる。
- `consents/read` と登録時の応答は、`ConsentScope`（許可する固定項目・対象・期間・除外項目）を本人に表示するためのもので、付与の代わりにはならない。

## 受信・再送・照会（ERR-03/04）

- 同じ `batch_id` で bytes が同一なら、保存済みのreceiptを返す。行もquotaも増えない。bytes が違えば `409 DIAGNOSTIC_CONFLICT`。保存済みIDの照合（認証済みscope→bytes）は鮮度検査より先に行うので、7日を過ぎた同bytesの再送もtombstoneへ届く。鮮度（7日以内のbucket）を求めるのは新規IDだけ。
- ACK を受け取れなかった場合は、`events/status` で照会する。`accepted` が示すのは、一致するreceiptのmetadataが保存されていることだけ。`unknown` も、未送信や消失を証明しない。
- quotaは `admission_usage` の専用resourceで数え、heartbeat の device/fleet 枠は消費しない。すべてのcommitが既存の共通global受付枠（`globalOnly`）を通る。事前確認の後に競合して枠を超えた場合も、429 `REQUEST_LIMIT` として返す。

| 対象 | 1 UTC日あたりの上限 | resource |
| --- | --- | --- |
| 新規batch（device） | 288件 | `diag-events:`+device |
| 新規batch（tenant） | 20000件 | `diag-events` |
| status照会（device） | 1440回 | `diag-status:`+device |

- product の spool に課す契約値：最大1000 Event DTO行・1MiB・7日。超えた分は古い順に捨て、破棄した Event DTO行数を `dropped_events` に加算する。`count=100` の1行を捨てても加算は1で、各 Event の `count` の合計ではない。過去の値を無断で換算しない。`dropped_events` の上限（1000000）を超える加算が必要になる前に新規採取を停止し、`partial:true` で不完全性を示す。値を丸めて採取を継続しない。再送は同じIDで同じbytesを使い、送る前にstatusで照会する。再送は最大3回。

## 保持と削除

- 内容（event本文、artifact本文）は受理から7日で消す。artifactは case の `content_expires_at` を超えて残さない。
- receiptのtombstone（ID、hash、epoch、受理時刻、件数、状態）は180日残す。これは既存監査の初期値を上限にしている。内容を消した後も、同じIDで違うbytesが来れば409を返し、新しい受理にはならない。内容が無いことは `content_state: expired|deleted` で示す。
- 明示削除（`events/delete`）は、1端末分の内容を、監査記録と同じCASで消す。tombstoneは残る。`deletion_id` ごとに不変のreceipt（ID、端末、actor hash、時刻。180日保持、本文なし）を保存する。同じbytesの再送は、保存済みreceiptを返すだけで、後から受信したeventを消さない。bytesが違えば409。ACKを受け取れなかった場合は、`events/deletion` でmetadataだけを照会する。未知のIDと他scopeのIDは、同じ403を返す。
- root の retention から `diagnosticsRetentionWrites(s,{mode})` を呼んでもらう。`expire` は定期処理、`stop` はテナント停止（同意と承認を失効させる）、`destroy` はデータ破棄に対応する。realm の隔離・復元の後に古い同意が再開することはない（`realm_epoch` が一致しなくなるため）。

## 中央自身の障害（ERR-05）

`platformFault(observer,{component,code},now)` は、固定enumの `component`/`code` と10分単位の時刻だけを、注入された observer へ渡す。待つのは固定期限（2000ms）までで、その際 `AbortSignal` も渡す。期限切れ・reject の場合は `unavailable` を返し、遅れて完了した送信も成功や再送可とは扱わない。D1 には書かず、例外を外へ投げず、本文・例外・環境値も渡さない。observer が未設定・throw・`true` 以外を返した場合は `unavailable` を返す。中央 D1 の障害を、同じ D1 への保存成功で証明しない。実際の送信先と秘匿設定は、root と環境の側で決める。

## 案件別の固定資料（ERR-06）

既存の case 同意（30分の一般同意）だけでは、資料の送信を許可しない。

1. case approver が `case-artifacts/approve` で、資料のID、固定種別、SHA-256、byte数、case/local consent の epoch を束縛する。承認は最長30分で、1回だけ使える。上限は1 caseあたり8件。
2. 端末は `case-artifacts/submit` で資料を送る。中央は1回のCASで次をまとめて照合する：
   - 既存の `consentPreviewContext`（case同意・assignee・approver・enrollment）
   - `localConsentGuard`（端末側の受付receipt）
   - approver の現在権限
   - 未消費の承認行
3. 送信側がdigestを正しく計算していることは、bytesを識別するだけで、同意の証拠にはしない。

既存の export 済み guard は import して再利用し、SQL は複製しない。新しい `diagnostic_id`、転送状態機械、R2、R4c後段、任意転送は追加しない。

## 権限の再検査と閲覧監査

保存済みの admin 結果（grant / revoke / approve / delete）は、再送の場合も、競合後の照合の場合も、現在の権限を再検査してから返す。権限を失った後に200が返ることはない。再送の照合は「現在の権限 → scope → bytes」の順に行うので、他scopeにはIDの存在が分からない（403）。consents / events / case-artifacts / deletion の閲覧は、それぞれ監査のCAS（CSRFなし、JWTと現在のroleで確認）を記録する。

## 中央への接続

- 共通routerは既存Support hostからdevice3経路、Consoleからadmin8経路へ接続済み。
- Consoleは端末別の独立同意・閲覧・停止・削除照合、案件別のdigest/size個別承認を表示する。
- retentionの期限回収・顧客停止/承認済削除・realm隔離へ同一CASで接続する。
- Console/ingest/Support/diagnostics/retentionに、固定DTOだけを渡す期限付きobserver注入点を置く。既定Workerの標準ログへの接続は[固定エラー確認手順](../runbooks/platform-faults.md)を参照する。factoryの未設定時は `unavailable` を維持する。
- 共通fixtureが0015を読み込み、試験側の暫定execは除去済み。
- packageのcheckと隔離source選択へ新module/OpenAPIを含める。

## 未完・制約

- 合成試験だけで確認しており、実 D1、実 MCS 製品、実機、配備、顧客での有効化はいずれも未確認。
- 既定Workerは固定DTOだけを標準ログへ出す。ログ呼出しの受付と実環境の受領・永続保存・通知は別であり、後者は未確認。外部observerの送信先は未設定である。
- 数値（90日、64件、10分、quota、spool 1MiB、tombstone 180日）は設計初期値として固定したもので、費用上限としての受入は済んでいない。
