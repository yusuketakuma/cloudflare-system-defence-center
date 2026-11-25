# 実装台帳：仕様 v2.0 + 追加 v2.1

機械可読正本は [implementation-matrix.json](implementation-matrix.json)。全139要件（必須138・後続任意1）、v2.0の51試験・v2.1の18試験、24所見と全41章の参照を保持する。要約で原仕様の条件を任意化しない。

**時点注意:** この台帳の個別statusは `recorded_at` 2026-10-24時点のsnapshotである。R5b・R6以降・v3自動更新・publisher/MCS clientの後続実装を反映しないため、現行の有効化判断は[本番gate](production-gates.md)と[production-gates.public.json](production-gates.public.json)を正本とする。以下の「未実装」表示を現行コードの断定へ直接使わない。

最新の固定中央一括は[1030/1030成功](r5a-central-results.json)（R5a中央の専用試験2件＝release経路の415/EMPTY_BODYと同一epochのv3を追加、196path前後manifest一致・比較receipt保存）。その前の1028/1028成功（R5a中央の耐久state・読取り配布の14件を追加、196path前後hash一致。初回の全体実行は、固定された認証source（`src/security.js`）を変更したため1件失敗した。復元後に再実行し、失敗の証跡も保持）。その前の[1014/1014成功](r5a-contract-results.json)（R5a純契約/検証部品110件を追加、191path前後hash一致）。その前の[904/904成功](r4c-configuration-central-results.json)（R4c-2中央API/0017/Console・共通未解決枠、Consoleの公開policy分離、R4c-1転送のBroker署名を含む、失敗・skip・中断0、初回通過）、184path前後hash一致（tree `013ff2f9…`）。VERIFY3の894/184path（tree `645a5daa…`）は当時の固定sourceの成功として履歴に保持する。旧[793件・169path](r4c-configuration-contract-results.json)、R4c-1中央の[763件・161path](r4c-central-results.json)、初回provision・追加承認ERRの[660件](provision-results.json)、[全体レビュー559件](full-review-20261024.json)は履歴として保持する。R4c-2は純契約・専用署名部品に加え、中央API/0017/Console・共通未解決枠を独立review・VERIFY3で合成受入。製品設定owner・適用/復帰・真正pin/登録・実D1は未接続。実機受入・本番適用・顧客有効化・全仕様完了はfalse。R0/R1の開発継続受入と未測定項目は維持する。

中央API・共通契約・vectorはCSDC/Codexが所有。製品Connector・storage・CLI・tests・serviceは同じHerdrのMCS/Codexが `~/.mcs-wt/v1.1.0` で引継ぎ受領済み。独立clone `hermes-mcs-sdc` は416件候補として凍結し、CSDC側から並行編集しない。

[ADR-0006](../decisions/0006-support-contract-preparation.md)の部品[374件](r4c-contract-results.json)と、[R4b中央統合523件](r4b-central-results.json)は当時の固定候補の履歴として保持する。その後、R4c-1の本文・認証API・D1/R2照合・GC・Consoleを中央ローカルで接続し、763件を固定した。R3の[中央234件](r3-results.json)・[Connector416件](r3-mcs-marker-binding-results.json)も履歴である。R4a製品runner/watchの1333件（MCS所有者報告43f624b1）は別の合成単位で、中央と合算しない。実HTTP相互接続・製品R4b owner・実機は未受入。

## 実装順と残件

| 段階 | 前提 | 現在 | 次の実装・受入 |
| --- | --- | --- | --- |
| R0 | — | implemented_local | 合格済localとreview維持/enforceOFF |
| R1 | R0 | implemented_local | 既存結果受入で開発継続/self観測と性能未測定を別記録 |
| R2 | R1 | ローカル実装・合成成功 | 固定R2結果とR3の公開版/共有quota修正を保持。R4aローカル開発へ進む。実feed・追加配備・顧客有効化は未実施。 |
| R3 | R2 | ローカル実装・合成成功 | R4aローカル実装へ進む。実D1/Keychain/通知delivery/顧客契約・有効化/独立復旧と費用・log・MFAの実受入は別gate。 |
| R4a | R3 | 中央＋製品runner/watchの合成受入 | MCS所有者1333成功を別記録。実HTTP相互接続・実機pin/配備/顧客有効化false。 |
| R4b | R4a | 中央API/DB/Console接続・全体793回帰 | 旧523票は履歴。製品Runtime/因果receipt・真正provision・実機を別に受入。 |
| R4c-1 | R4b | 中央ローカル実装・763合成（ADR-0013） | MCS provider/保存先、実R2/D1、専用鍵とpin配布、登録owner、実機 |
| R4c-2 | R4c-1 | 中央API/0017/Console・共通未解決枠を合成受入（全体904、[結果](r4c-configuration-central-results.json)） | 製品owner/適用/復帰へ接続。profile登録・pin・実D1・実機は別受入。 |
| R5a | R4c-2 | 純契約/検証部品（全体1014、[結果](r5a-contract-results.json)）と中央の耐久state・読取り配布（全体1028で受入・最新1030、[結果](r5a-central-results.json)、既定OFF）を合成で受入 | 製品の取得/検証・bundle検査と既存Git owner、真正root配布、実D1適用、実機OpenSSL、DB復元後の回復経路 |
| R5b | R5a | 未実装 | 既存updateowner承認適用/実行版canary復旧 |
| R6 | R3 | 中央＋Console60合成／製品・実環境未接続 | 現配置1認証境界/製品outbox/登録資格/実受入 |
| R7 | R0, R6 | 中央asset scope・pilot gate・解除連携を合成実装 | 実asset登録・route分類・Cloudflare/edge・独立scheduler・運用reviewは未受入 |
| R8a | R4a, R4b | 中央session境界の合成実装 | 端末agent・30分watchdog実機・SSH実接続は未受入 |
| R8b | R8a | 中央別契約の合成実装 | Mac権限・VNC互換・情報取扱い実機は未受入 |

R3の `implementation_complete` は既存ソフトウェア機能の完了を示す。`operational_criteria_complete`・`real_environment_accepted`・`customer_enabled` はfalse。実D1 migration 0004〜0007、実Keychain、通知delivery、顧客同意・有効化、独立backupのRPO/RTO、費用・platform log・MFAは未受入。診断7日保持はR4a中央で実装・合成確認済。artifact/R2の中央transfer経路はR4c-1で763合成に固定した。製品経路・実R2保持/削除/復元は別に受け入れる。

## 必須要件

各行のcode/tests/evidence/remaining/actionと仕様章・行はJSONに記録する。「一部実装」には未受入の運用条件も含む。

| ID | 段階 | 要件 | 現在 |
| --- | --- | --- | --- |
| INV-01 | ALL | 患者データを収集元で読まない | 一部実装／未受入あり |
| INV-02 | ALL | 資格情報と所属の束縛 | 一部実装／未受入あり |
| INV-03 | ALL | 通常業務から障害隔離 | 一部実装／未受入あり |
| INV-04 | ALL | 現在許可なしの新規副作用拒否 | 一部実装／未受入あり |
| INV-05 | ALL | IDと内容の収束 | 一部実装／未受入あり |
| INV-06 | ALL | 受付・反映・解除・unknown別 | 一部実装／未受入あり |
| INV-07 | ALL | AI/フィードに実行権限なし | 一部実装／未受入あり |
| INV-08 | ALL | 実装・試験・受入・enable別 | 一部実装／未受入あり |
| GOV-01 | ALL | 段階順序とADR | 一部実装／未受入あり |
| GOV-02 | ALL | 外部操作の明示範囲 | 一部実装／未受入あり |
| GOV-03 | ALL | 出自・独立レビュー | 一部実装／未受入あり |
| GOV-04 | ALL | 完全合成・無通信試験 | 一部実装／未受入あり |
| R0-01 | R0 | 共通authorize-and-claim | 実装・既存証拠あり |
| R0-02 | R0 | 送信許可の線形化点 | 実装・既存証拠あり |
| R0-03 | R0 | 永続intentとunknown | 実装・既存証拠あり |
| R0-04 | R0 | 送信確定一回と非同期反映 | 実装・既存証拠あり |
| R0-05 | R0 | 解除を先行・独立 | 実装・既存証拠あり |
| R0-06 | R0 | ADD/DELETE別receipt | 実装・既存証拠あり |
| R0-07 | R0 | 所有権・完全取得・正規化 | 実装・既存証拠あり |
| R0-08 | R0 | rawhash衝突と保守的移行 | 実装・既存証拠あり |
| R0-STATE | R0 | 終端・停止・旧lease保全 | 実装・既存証拠あり |
| ARCH-01 | R1 | 2Worker＋専用D1 | 実装・既存証拠あり |
| ARCH-02 | R1 | 公開経路と環境分離 | 一部実装／未受入あり |
| REG-01 | R1 | token発行 | 実装・既存証拠あり |
| REG-02 | R1 | claimとACK喪失 | 実装・既存証拠あり |
| REG-03 | R1 | 管理者とMac二重承認 | 実装・既存証拠あり |
| REG-04 | R1 | 生命周期とself1台 | 実装・既存証拠あり |
| AUTH-01 | R1 | 固定HTTPS | 実装・既存証拠あり |
| AUTH-HMAC | R1 | 署名canonical | 実装・既存証拠あり |
| AUTH-02 | R1 | self資格情報file条件 | 一部実装／未受入あり |
| AUTH-03 | R3 | Keychain顧客公開 | 一部実装／未受入あり |
| AUTH-04 | R1 | AES256GCMとAAD | 実装・既存証拠あり |
| AUTH-PRIMARY | R1 | 主DB現在許可 | 実装・既存証拠あり |
| API-01 | R1 | 固定APIとhealth | 実装・既存証拠あり |
| API-02 | R1 | 厳格JSONと上限 | 実装・既存証拠あり |
| API-03 | R1 | 固定エラーと保存ACK | 実装・既存証拠あり |
| IDEMP-01 | R1 | eventhashとnonce | 実装・既存証拠あり |
| IDEMP-02 | R1 | 永続単調sequence | 実装・既存証拠あり |
| AUTH-05 | R1 | 失効commit順 | 実装・既存証拠あり |
| KEY-ROTATION | R1 | prepare/commit/status | 実装・既存証拠あり |
| DISCONNECT | R1 | local停止と中央未確認 | 実装・既存証拠あり |
| HEARTBEAT-DTO | R1 | 固定DTO | 実装・既存証拠あり |
| STATE-AXES | R1 | 状態別軸 | 実装・既存証拠あり |
| OBSERVATION-TIME | R1 | 遅配・clock・重複 | 実装・既存証拠あり |
| DB-KEYS | R1 | 複合FKとtenant必須 | 実装・既存証拠あり |
| DB-COMMIT | R1 | 原子的受付 | 実装・既存証拠あり |
| CONSOLE-AUTH | R1 | JWTとcurrentmembership | 実装・既存証拠あり |
| CONSOLE-WEB | R1 | 管理画面保護 | 実装・既存証拠あり |
| CONNECTOR-OWNERS | R1 | 既存CLI/service/runtime統合 | 実装・既存証拠あり |
| CONNECTOR-TICK | R1 | 同期tickとlock | 実装・既存証拠あり |
| CONNECTOR-STORAGE | R1 | 私有stateとspool | 実装・既存証拠あり |
| SCHEDULE-BUDGET | R1 | 5分・1HTTP・絶対deadline | 実装・既存証拠あり |
| RETRY-BUDGET | R1 | boundedretryとlatest集約 | 実装・既存証拠あり |
| LOCAL-HISTORY | R1 | local遷移保持 | 実装・既存証拠あり |
| CLOCK-DIAG | R1 | clock診断のみ | 実装・既存証拠あり |
| PERF-01 | R1 | 資源と業務性能実測 | 一部実装／未受入あり |
| SESSION-01 | R1 | loginと現地復旧 | 手順記述／実測未了 |
| INVNT-01 | R2 | 実runtime公開metadata | ローカル実装・合成成功 |
| INVNT-02 | R2 | inventory完全性と差異 | ローカル実装・合成成功 |
| OSV-01 | R2 | 全query全pageと詳細 | ローカル実装・合成成功 |
| KEV-01 | R2 | KEV全体検証 | ローカル実装・合成成功 |
| INTEL-01 | R2 | 取得上限 | ローカル実装・合成成功 |
| INTEL-02 | R2 | 周期・鮮度・失敗保持 | ローカル実装・合成成功 |
| FINDING-01 | R2 | 影響・到達・品質・解決各軸 | ローカル実装・合成成功 |
| FINDING-02 | R2 | ecosystemとalias保存 | ローカル実装・合成成功 |
| FINDING-03 | R2 | 修正確認と優先順位 | ローカル実装・合成成功 |
| FINDING-04 | R2 | sensorなしはunknown | ローカル実装・合成成功 |
| INTEL-OPTIONAL | R2 | 後続vendor/EPSS/IOC | 後続任意 |
| TENANT-01 | R3 | 全経路tenant分離 | ローカル実装・合成成功 |
| TENANT-02 | R3 | roleと1社1台同意 | 一部実装／未受入あり |
| TENANT-03 | R3 | 入力とplatformlog | 一部実装／未受入あり |
| RETENTION-01 | R3 | 型別保持と墓標 | 一部実装／未受入あり |
| RETENTION-02 | R3 | backupと再公開拒否 | 一部実装／未受入あり |
| OFFBOARD-01 | R3 | 撤回順序 | ローカル実装・合成成功 |
| RESTORE-01 | R3 | quarantineとrealm_epoch | ローカル実装・合成成功 |
| QUOTA-01 | R3 | 端末顧客global上限 | ローカル実装・合成成功 |
| DIAG-01 | R4a | 固定診断16KiB | 中央実装・製品合成／実接続・実機未受入 |
| OP-01 | R4a | 型付きoperationと二重許可 | 中央実装・製品合成／実接続・実機未受入 |
| OP-02 | R4a | 永続receiptと一回grant | 中央実装・製品合成／実接続・実機未受入 |
| OP-03 | R4a | 状態とACK喪失 | 中央実装・製品合成／実接続・実機未受入 |
| OP-04 | R4a | 終了所有者 | 中央実装・製品合成／実接続・実機未受入 |
| RESTART-01 | R4b | 列挙restart | 中央API/DB接続・793全体回帰／製品owner未受入 |
| SIGN-01 | R4a | 用途別RSA-PSS | 中央実装・製品合成／実接続・実機未受入 |
| SIGN-02 | R4a | envelopeとASCII署名 | 中央実装・製品合成／実接続・実機未受入 |
| SIGN-03 | R4a | OpenSSL固定と実機vector | 中央実装・製品合成／実接続・実機未受入 |
| SIGN-04 | R4a | 現在許可を確認するsigner | 中央実装・製品合成／実接続・実機未受入 |
| ROOT-KEYRING | R5a | 独立root2of3 | 純契約/検証部品受入（1014）・中央の耐久state/配布を合成受入（1028・最新1030）／製品接続・実D1・実機未 |
| RELEASE-MANIFEST | R5a | 不変release manifest | 純契約/検証部品受入（1014）・中央の耐久state/配布を合成受入（1028・最新1030）／製品接続・実D1・実機未 |
| DOWNLOAD-01 | R5a | 安全取得とarchive | 純契約/検証部品受入（1014）・中央の耐久state/配布を合成受入（1028・最新1030）／製品接続・実D1・実機未 |
| UPDATE-PLAN | R5a | read-only計画と承認 | 純契約/検証部品受入（1014）・中央の耐久state/配布を合成受入（1028・最新1030）／製品接続・実D1・実機未 |
| UPDATE-OWNER | R5b | 既存更新owner | 未実装 |
| UPDATE-VERIFY | R5b | 実行版の確認 | 未実装 |
| UPDATE-RECOVERY | R5b | codeとDB復旧別 | 未実装 |
| UPDATE-CANARY | R5b | 小batchcanary | 未実装 |
| WEB-OBSERVE | R6 | 1appとoutbox | 中央部分実装／製品・実受入待ち |
| WAF-SCOPE | R7 | asset付き独立Executor | 中央合成実装／実asset台帳・実環境未受入 |
| WAF-QUEUE | R7 | account調停と解除優先 | 中央合成実装／実Cloudflare運用未受入 |
| WAF-ROUTES | R7 | browserだけの制限 | 中央合成実装／実route分類未受入 |
| WAF-PILOT | R7 | pilotと実観測 | 中央合成実装／実7日観測・review未受入 |
| WAF-RELEASE | R7 | 実解除と反映別表示 | 中央合成実装／実解除・edge検証未受入 |
| SSH-AUTH | R8a | MFA承認と非管理者 | 中央合成実装／実MFA・実機未受入 |
| SSH-CONNECT | R8a | 接続方式の別条件 | 中央合成実装／Tunnel/Access実接続未受入 |
| SSH-EXPIRY | R8a | 30分と端末watchdog | 中央合成実装／端末watchdog未接続 |
| SSH-TEARDOWN | R8a | 終了後残留確認 | 中央合成実装／実機残留確認未受入 |
| SCREEN-ACCEPT | R8b | 画面共有別契約 | 中央合成実装／Mac権限・実機未受入 |
| PRODUCT-REGISTRY | ALL | 製品別接続台帳 | 一部実装／未受入あり |
| PRODUCT-PRIVACY | ALL | 製品data境界 | 一部実装／未受入あり |
| OPS-FAILURE | ALL | 障害時安全優先 | 一部実装／未受入あり |
| OPS-KEY-COMPROMISE | ALL | 鍵侵害復旧 | 一部実装／未受入あり |
| OPS-AUDIT-FAILURE | ALL | audit不能 | 一部実装／未受入あり |
| OPS-NOTIFICATION | R3 | 未達と重複通知 | ローカル実装・合成成功 |
| OPS-FALSE-POSITIVE | R7 | 誤検知の停止解除 | 中央合成実装／業務確認・再enable未受入 |
| OPS-RECOVERY | R3 | 独立復旧演習 | 手順記述／実測未了 |
| SUP-BOUNDARY | R4a | 独立support権限 | 中央実装・製品合成／実接続・実機未受入 |
| SUP-CASE | R4a | case同意とgrant | 中央実装・製品合成／実接続・実機未受入 |
| SUP-CASE-END | R4a | 終了とunknown別 | 中央実装・製品合成／実接続・実機未受入 |
| SUP-CONSOLE | R4a | 案件の最小画面 | 中央実装・製品合成／実接続・実機未受入 |
| SUP-CONNECT | R4a | 外向きpollとBroker | 中央実装・製品合成／実接続・実機未受入 |
| SUP-OP-CONTRACT | R4a | supportPOSTと署名 | 中央実装・製品合成／実接続・実機未受入 |
| SUP-DTO | R4c-1 | 型付き直接生成DTO | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-FORMAT | R4c-1 | UTF8JSON非圧縮 | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-TRANSFER-ARCH | R4c-1 | privateR2とWorker | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-READ-AUTH | R4c-1 | 認証Worker取得 | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-MANIFEST | R4c-1 | manifestとtransfer固定 | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-CONTENT | R4c-1 | boundedrawcontent | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-IDEMP | R4c-1 | sameIDbytes収束 | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-TRANSFER-STATE | R4c-1 | 転送と適用の状態別 | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-STORAGE-CAS | R4c-1 | 予約保存公開CAS | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-RECONCILE | R4c-1 | 障害照合と孤立回収 | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-QUOTA | R4c-1 | 予約込みquotaとretry | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-RETENTION | R4c-1 | 期限拒否と削除追跡 | 中央ローカル合成（763）・製品/実環境未受入 |
| SUP-CONFIG-PROPOSAL | R4c-2 | typed差分と承認 | 中央API/0017/Console合成受入（904）／製品適用未接続 |
| SUP-CONFIG-BOUNDARY | R4c-2 | 全置換と保護無効化禁止 | 中央API/0017/Console合成受入（904）／製品適用未接続 |
| SUP-CONFIG-APPLY | R4c-2 | ownerlock原子世代CAS | 中央API/0017/Console合成受入（904）／製品適用未接続 |
| SUP-CONFIG-RECOVERY | R4c-2 | 期間限定と所有世代回復 | 中央API/0017/Console合成受入（904）／製品適用未接続 |
| SUP-RELEASE-BOUNDARY | R4c-2 | 実行資材はR5 | 中央API/0017/Console合成受入（904）／製品適用未接続 |
| SUP-ADAPTER | R4c-1 | 既存MCSownerへ委譲 | 未実装 |
| SUP-PRODUCT-BOUNDARY | R4c-1 | 他製品のdata境界 | 未実装 |
| SUP-DELIVERY | R4c-1 | 分割受入と契約更新 | 中央ローカル合成（763）・製品/実環境未受入 |

## 受入シナリオ

51＋18シナリオを個別追跡する。T31〜35の合成成功は既存R1〜R3とfake Keychainの範囲。SUP行の763票は中央transfer部分の対応であり、記載された全経路・製品・実R2/D1・実機のシナリオ全件合格ではない。SUP-T11〜14は純契約30件と中央合成（base不一致409・期限固定・枠保持・取消後cleanup等、904票）が補助証拠で、製品・実機の効果シナリオ本体は未実行。

| ID | 段階 | シナリオ | 現在 |
| --- | --- | --- | --- |
| T00 | R0 | 新規互換契約基線 | 実装・既存証拠あり |
| T01 | R0 | 停止と送信確定 | 実装・既存証拠あり |
| T02 | R0 | source・資産許可 | 実装・既存証拠あり |
| T03 | R0 | await中の期限 | 実装・既存証拠あり |
| T04 | R0 | 結果不明とat-most-once | 実装・既存証拠あり |
| T05 | R0 | 解除独立と監査 | 実装・既存証拠あり |
| T06 | R0 | ID内容衝突と移行 | 実装・既存証拠あり |
| T07 | R0 | 取消競合・重複dispatch・上限 | 実装・既存証拠あり |
| T08 | R0 | 解除と不存在証拠 | 実装・既存証拠あり |
| T09 | R1 | 登録token期限と再使用 | 実装・既存証拠あり |
| T10 | R1 | claimの束縛 | 実装・既存証拠あり |
| T11 | R1 | 二重確認 | 実装・既存証拠あり |
| T12 | R1 | 署名scopeと時刻 | 実装・既存証拠あり |
| T13 | R1 | nonceとevent hash | 実装・既存証拠あり |
| T14 | R1 | 失効と受付競合 | 実装・既存証拠あり |
| T15 | R1 | 鍵交換中断とACK喪失 | 実装・既存証拠あり |
| T16 | R1 | 資格情報暗号化 | 実装・既存証拠あり |
| T17 | R1 | 厳格なbodyとエラー | 実装・既存証拠あり |
| T18 | R1 | sequence巻戻し | 実装・既存証拠あり |
| T19 | R1 | 4軸の状態鮮度 | 実装・既存証拠あり |
| T20 | R1 | 患者情報の非読取 | 実装・既存証拠あり |
| T21 | R1 | ログ・DTOの漏えい | 実装・既存証拠あり |
| T22 | R1 | 秘密・symlink・所有者 | 実装・既存証拠あり |
| T23 | R1 | 負荷と業務隔離 | 一部実装／未受入あり |
| T24 | R1 | offlineとbackoff | 実装・既存証拠あり |
| T25 | R1 | 停止と撤去 | 実装・既存証拠あり |
| T26 | R2 | OSV全queryのpagination | ローカル実装・合成成功 |
| T27 | R2 | alias・撤回・KEV | ローカル実装・合成成功 |
| T28 | R2 | partial/stale | ローカル実装・合成成功 |
| T29 | R2 | ecosystem影響判定 | ローカル実装・合成成功 |
| T30 | R2 | 実runtimeと非公開依存 | ローカル実装・合成成功 |
| T31 | R3 | 越境拒否 | 一部実装／未受入あり |
| T32 | R3 | Keychain実機 | 一部実装／未受入あり |
| T33 | R3 | 復元隔離 | ローカル実装・合成成功 |
| T34 | R3 | 契約と撤去 | 一部実装／未受入あり |
| T35 | R3 | noisy neighbor | ローカル実装・合成成功 |
| T36 | R4 | 署名用途とvector | 中央の該当境界は合成済み／製品・全段階は未完 |
| T37 | R4 | 承認と現在許可 | 中央の該当境界は合成済み／製品・全段階は未完 |
| T38 | R4 | lock後の失効 | 中央の該当境界は合成済み／製品・全段階は未完 |
| T39 | R4 | 重複とACK消失 | 中央の該当境界は合成済み／製品・全段階は未完 |
| T40 | R4 | thread/subprocess終了 | 未実装 |
| T41 | R4 | 出力漏えいと禁止操作 | 中央の該当境界は合成済み／製品・全段階は未完 |
| T42 | R5 | manifest/hash/signature | 純契約の正負vectorは補助証拠／効果シナリオ未実行 |
| T43 | R5 | tag移動とarchive逸脱 | 純契約の正負vectorは補助証拠／効果シナリオ未実行 |
| T44 | R5 | plan変化 | 純契約の正負vectorは補助証拠／効果シナリオ未実行 |
| T45 | R5 | 更新中断とDB互換性 | 純契約の正負vectorは補助証拠／効果シナリオ未実行 |
| T46 | R5 | runtime/canary | 純契約の正負vectorは補助証拠／効果シナリオ未実行 |
| T47 | R6 | trusted IPと遅配 | 中央の該当境界は合成済み／製品・実受入未完 |
| T48 | R7 | API/共有NATと誤検知 | 中央合成一部／実NAT・実誤検知受入未了 |
| T49 | R7 | 解除独立とdrift | 中央合成一部／実drift・残留通知未受入 |
| T50 | R8 | SSH期限と画面権限 | 未実装 |
| SUP-T01 | R4c-1 | 顧客AがBのcase／artifactを指定 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T02 | R4c-1 | 同じ顧客内の別端末・別環境 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T03 | R4a | heartbeat鍵だけで支援操作 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T04 | R4c-1 | 未知field・PHI・secret・生ログ | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T05 | R4c-1 | JSONを装った実行物・圧縮データ | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T06 | R4c-1 | 同じIDで内容を変更 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T07 | R4c-1 | 受信完了前のcase取消 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T08 | R4c-1 | ダウンロード開始後の取消 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T09 | R4c-1 | R2保存後にD1障害／ACK喪失 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T10 | R4c-1 | 期限後のcache／URL再利用 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T11 | R4c-2 | 設定提案後に現地で編集 | 純契約・中央合成は補助証拠／製品効果シナリオ未実行 |
| SUP-T12 | R4c-2 | 伏字設定を完全設定として適用 | 純契約・中央合成は補助証拠／製品効果シナリオ未実行 |
| SUP-T13 | R4c-2 | lock待ち中の失効・期限切れ | 純契約・中央合成は補助証拠／製品効果シナリオ未実行 |
| SUP-T14 | R4c-2 | 適用済みだが結果応答喪失 | 純契約・中央合成は補助証拠／製品効果シナリオ未実行 |
| SUP-T15 | R4c-1 | 大量転送・quota枯渇 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T16 | R4c-1 | 削除失敗・バックアップ復元 | 中央transfer部分は763票／製品・全条件未受入 |
| SUP-T17 | R4c-1 | Connector停止・gateway障害 | 未実装 |
| SUP-T18 | R4c-1 | 盗難操作鍵でコード資材を送信 | 中央transfer部分は763票／製品・全条件未受入 |

## 証拠と更新規則

- R3時点の中央53path・Connector25pathは当時の固定証拠。最新中央は161pathの前後hash一致を結果票に固定。Node 22.16.0の固定offline Docker、Python 3.14.9／pytest 9.1.1の既存隔離runner。構文・ruff・10 gates・生成文書・差分検査は各結果票の範囲だけを報告する。
- [R2結果](r2-results.json)、旧383件候補・旧patch・途中230件結果は履歴保存。最終版と同じbytesの成功証拠へ読み替えない。
- CodeRabbitの初回minor1修正後0所見は後のnative修正より前。native独立レビューのmarker/private-version所見を修正し416件成功。後続deltaはMCS所有者が24path/hash一致・独立5greenを開発受入したと報告済み。こちらでの再実行や第三者securityauditとは呼ばない。
- F01〜F24、T00〜T50、SUP-T01〜18のIDを維持する。機能追加時にcode/test/evidenceを更新し、実装・合成・実環境受入・顧客有効化を分ける。
- v2.1 B01参照SHAと保存v2.0 SHAの出自差を保持する。OPS-RECOVERYは[runbook](../runbooks/r3-customer-lifecycle.md)記述までで、RPO24h/RTO1営業日の実測は残る。

R4c-1中央受入時の履歴は763/763（失敗・skip 0）、161path前後hash一致（tree `ffd79da4…`）。R4c-1の中央ローカル実装を[中央結果](r4c-central-results.json)・[部品結果](r4c-storage-results.json)に固定した（[ADR-0013](../decisions/0013-r4c-local-integration.md)）。旧660/660（provision・ERR）は当時の固定証拠として保持する。R4c-1のSUP要件は中央側の合成実装まで。MCS provider・実R2・実鍵/pin・実機は未受入で、要件全体の完了とは扱わない。実機・追加配備・顧客変更は未実施。

中央R4aの初回同意・端末receipt・個別approval・device_epoch・本文なしstatusを344合成/88pathで固定。製品runner/watchは所有者報告の合成受入、実HTTP相互接続・真正pin・実機は未受入。詳細 [追加結果](r4a-bootstrap-results.json) / [ADR-0005](../decisions/0005-support-local-consent.md)。

## 2026-10-23 中央の追加区切り

[R4a pregrant結果](r4a-pregrant-status-results.json)ではstatus全15件（追加7件）を検証。保存済admit・正確なACKを持つ既知pregrantだけを現在資格で照会し、`report:null`だけでは未開始と判定しない。field/型/署名vectorは不変、control schema/OpenAPIの説明digestを更新した。

[R6中央結果](r6-central-results.json)は専用HMAC/登録asset・生成元/明示`web.read`/DBの現在許可/受領とIDhash/別枠quota/保持の46件。R3依存の独立ローカル開発を[ADR-0007](../decisions/0007-independent-web-observer.md)へ記録した。当時はR0/R1/WAFへ流さず、製品outbox・Console UI・実asset/Access/費用/負荷は未受入。現在のConsoleローカル受入は後段の537票を参照し、製品outboxと実環境は未受入のまま。coverageの認証は完全取得の立証ではない。

上記と既存を一括427合成、tree `d3d6cee60390839155c18712facc5bcd72ad862c874e8a9fcfe07ac9e4e5abd5`。旧344/374結果は各固定候補の履歴として維持する。MCS Wave9の1033件・19path/CR1所見0は所有者報告で、durable runnerと実機受入の完了ではない。全139要件・69シナリオ・24所見・41章を維持する。

R4bの追加[wire候補](../design/r4b-restart-wire.md)は型・個別receipt/hash・新署名3用途・因果結果束縛の部品を実装し、新38件を含む一括465/465が成功した。[結果票](r4b-wire-results.json)に初回のassert/fixture誤り13件と修正後の成功を保存し、安全なnull-prototype解析や境界条件は維持した。MCSのhotfix試験終了/slot返却後に通常slotで実行し、109pathの前後hash一致、終了後slot返却済み。treeは `746ca9a325b3ba5ef527c4c62dcdc61084a2ba5db6fecfb8eabc181b717424a8`。API・DB・native owner・実機は未接続。MCSは固定9d候補のR4a一回処理を1292合成でsource接続済みと報告し、CLI可用性minor修正候補の最終票を別に確認中。watchは追加gateにしない。

## 2026-10-24 R6 Console

既存の取得CASを共用するself/customerの閲覧画面を接続。専用web.read、scope、期限・取消・保持・quota・監査、HTML escaping、既存POST形状の14回帰を追加し、一括537/537成功。CodeRabbitは初回・表示修正後とも3/3完走・指摘0、合成画面をChrome通常幅/390px・キー操作で確認した。116path tree `79097018198502544758dd61123e90e2dfe8d28b7a0fae07cb49c39559e5aff2`、旧共有JSON/AGENTS不変。製品outbox・実配置/鍵配布・本番受入は別に未完。詳細 [結果票](r6-console-results.json)。

## 2026-10-24 最新区切りと未接続部分

[全体レビュー559件](full-review-20261024.json)の後、[初回provision](provision-results.json)63件と[固定診断イベント](diagnostics-results.json)38件を追加し、中央一括660/660を152path/hash一致で固定した。ERR-01〜07はユーザーが追加承認した範囲で、元139要件・51＋18シナリオへ混ぜて件数を変えない。初回provisionの運用actor/channel/pin・独立復元基線、ERRの製品projection/spoolと実observer sinkは未受入で、新機能はOFF。

R4c-1のCodeRabbitは2巡（26/26、28/28）を完走し、最終minor1の修正は2fileのnative独立差分確認を受けた。中央763票から、MCS provider/保存先、実R2/D1、専用鍵・真正pin、登録owner/policy CAS、Mac・費用・本番の受入へは昇格しない。

R4c-2は[ADR-0014](../decisions/0014-r4c-configuration-local-integration.md)に従う新7fileのpure契約/専用署名部品と独立review・CONTRACT-VERIFYに加え、中央API・migration0017・Console・共通未解決枠を独立review（REVIEW2・修正差分・補足・D1上限差分）とVERIFY4で合成受入した（公開policy分離・転送Broker署名の独立reviewを含む。[中央結果](r4c-configuration-central-results.json)、904/904、184path、tree `013ff2f9…`、[運用手順](../runbooks/r4c-configuration.md)）。[契約結果](r4c-configuration-contract-results.json)は旧763＋追加30の793/793、169path前後hash一致（tree `709f46ce…`）。profile登録・真正pin、製品側の世代/lock/原子apply/条件付き復旧、実D1（0004〜0017）は未実装・未受入。R5・R7・R8は未実装、R6の製品outboxも未接続。[本番阻害台帳](production-gates.md)のFileVault・専用user・性能/障害/復旧・Access/MFA/費用等を、合成成功で解除しない。

R5aは[設計](../design/r5-release-updates.md)と[契約構成](../design/r5a-contract-layout.md)に従い、Trust・Core/Attestation（artifactは登録済み `git-bundle-v2`/SHA-1 object）・State・Plan・観測reducer・例外mode・開始阻害の純契約と、検証専用のroot2of3鎖・bootstrap期待digest・attestation署名検証を、独立review（WIRE/FIX/SIGNATURE/外部修正）、CodeRabbit 2巡、正式一括[1014/1014](r5a-contract-results.json)（191path、tree `23050f95…`）で受け入れた。中央の配布API・耐久anti-rollback/current CAS、製品のbundle制限検査と既存Git owner接続、署名秘密隔離の実環境、真正root配布、R5b（承認・適用・runtime・canary・復元）、実機は未実装・未受入。

R5a中央は[中央構成](../design/r5a-central-layout.md)に従い、署名済みTrust（最大32段の鎖。期限切れの中間版を含む）とAttestationを、既存の検証器で確かめてから保存する。あわせて、同じ版・同じsequenceの不変性（409）、逐次の current CAS、commit時の鮮度と現在権限のCAS、端末への読取り専用の配布（`RELEASE_ENABLED` 既定false、self `operator_owner` だけが投入）を実装した。設計・実装・固定認証sourceの独立review、CodeRabbit 2巡（指摘0）、正式一括[1028/1028](r5a-central-results.json)（196path、tree `f8c6272e…`、3 Worker dry-run成功）で受け入れた。その後、未試験だった release経路の415/EMPTY_BODY と同一epochのv3（試験内の使い捨て鍵で署名）に専用試験を加え、最新一括1030/1030（tree `91472469…`）。`maximum_now` のHTTP入口は凍結CSRFの制約で対象外のまま。実D1への0018適用、配備、製品側の取得と検証、真正root配布、DB復元後の回復経路、R5b、実機は未受入。
