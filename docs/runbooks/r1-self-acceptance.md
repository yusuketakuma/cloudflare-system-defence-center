# R1 自社Mac 1台の実環境受入

ローカル実装・合成成功と、実環境の受入・有効化を分ける。本書は実行許可ではない。R0 enforceはOFFを維持する。R2以降へ進む前にPR06の結果と承認者を記録する。

## 承認対象を固定する

担当者は次の値を非機密の受入票へ記入し、実行前にユーザー承認を得る。secret/token/Kは受入票・チャット・argvへ記入しない。

- Cloudflare: 検証account、同一account内のFleet専用D1 1個、`sdc-fleet-ingest`/`sdc-console`の2 Workers、専用host各1個、Access applicationのissuer/audience、self operatorのiss/sub、費用上限と停止担当。
- Mac: 自社dummy device 1台、OS/Python/runtime、専用OSユーザー、FileVault、承認済みendpoint、私有root、業務代表処理と実施窓。稼働中MCSの変更・サービス導入/停止・dummy資格情報の撤去を範囲に明記する。
- 有効化する能力: 版/プロセス状態の外向きHTTPSと管理画面だけ。WAF書込・顧客接続・AI・更新・restart・SSH・本番/患者データ変更を追加しない。

## 準備する資源と設定

1. 元のMCSは適用せず保持し、`integrations/hermes-mcs/`のbase commit/patchと現HEAD/dirty差分を再照合する。変更と既存設定の回復手順を保存する。patchを別の変更で上書きしない。
2. 承認済みの検証accountだけに専用D1と2 Workersを用意する。`fleet/migrations/*.sql`を順番どおり適用する。同じ物理D1 IDを両Workersの`FLEET_DB`にbindし、read replica/sessionは安全判定へ導入しない。
3. `tenants(self)`、`installations(self,self,environment,display_name)`、`admin_memberships(issuer,sub,self,operator_owner,active=1)`、`request_limits`を承認値で初期化する。所属はclient bodyから決めない。global/tenantはR1のself一つで同じcounter、deviceは別counter。月額費用の上限をrequest counterだけで保証しない。
4. 正確なhost/環境/audienceをexample設定へ反映する。workers.dev/previewを閉じ、consoleの全hostをAccessで保護する。未知host/queryを拒否する。ingestのclaim/HMAC失敗はadmission counterの外なので、edge rate limitと請求警告/費用上限を別途設定する。単価・plan・追加費用は実行時の公式資料で確認する。
5. ingestだけに32-byte `FLEET_KEK`と`KEK_ID`をWorker Secretとして配置する。consoleには`CSRF_SECRET`だけを配置し、KEK/WAF token/医療DB/後続機能のbindingを渡さない。値は安全なSecret入力経路を使い、引数・ログへ出さない。リクエストbodyログとtraceを有効にしない。
6. Macのrepo外0700 rootへ、`origin`（HTTPS・443・path/queryなし）、`audience`、`environment`だけの0600 `endpoint.json`を導入担当が配置する。実Kは`mcs connect`が独立した0600 `credential`へ作る。資格情報/sequence/spoolを患者バックアップへ含めない。

実配備用の資源IDやsecretを未確認のままexampleへ埋めない。本番・共有DBへmigrationを試さない。必要な作成/配備コマンドは対象account/domainが確定してから、その値へ束縛して実行する。

## 機能と拒否の受入

- 公開healthがprocess応答以外を返さず、consoleのJWTなし/他audience/他issuer/失効membership、CSRF/Origin違い、preview/未知hostが拒否される。実Access JWTのnbf/audとJWKS rotationも確認する。
- 管理画面の登録コードが32 bytes・15分・単回、DBはhashのみ。Mac getpass入力→同じ所属/環境/別名/範囲/fingerprintを双方比較→管理者承認→端末同意で初めてactiveになる。別鍵再claim・期限切れ・未承認heartbeat・active 2台目を拒否する。
- 初回clock unknown、認証済みserver_timeの診断後の新規heartbeatから版/プロセスが表示される。登録/通信/観測/プロセスを分け、loaded_commit未知を配備版で代用しない。4画面の実表示、キーボード、狭幅、エラー/unknown/never_seen/stale/offline、XSSを確認する。
- 同一event/seq/bodyの再送がduplicate、接続/観測/receipt期限不変。別body/古いseqを拒否し、復元したConnectorはserver seqへ自動追従しない。D1障害・監査障害・nonce衝突はACK/部分保存を残さない。
- ingressとrevokeを競合させ、実primary D1のcommit順が境界になることを確認する。`unixepoch()`と同batchのrequest timestamp参照、FK制約を実D1で確認する。
- 通常30日を初期目安に`mcs rotate-key`を実施する。prepare/commit応答喪失・ローカル保存中断・candidate失効・送信停止中のrotation復帰を確認する。猶予は最大24時間で再commitによって延長されない。旧鍵は結果照会と保存済み同一heartbeatの再確認だけ、新規状態は新active鍵で送る。
- 401後は自動retryを止め、原因調整後の明示resumeで同じ端末IDを保つ。403/sequence巻戻しは管理者確認へ。429/503はbackoffし、再登録を繰り返さない。

## 24時間の負荷・障害隔離・撤去

接続前後で同じ業務代表処理を比較する。tick CPU p95≤2秒、RSS≤64MiB、24時間RSS/FDの単調増加なし、payload≤5MiB/日、MCS処理/通知p95悪化≤10%を実測する。失敗は予算を緩めず受入保留とする。実fixtureに患者情報を使わない。

ネットワーク断・中央停止・sleep/logoutを含め、heartbeat sendingは同じID/bodyで保持、未送信は最新1件、遷移は1000/8MiB/7日以内。外部送信失敗が業務・通知・収集を止めないことを確認する。

`mcs disconnect`がSDCジョブだけをretireし、オンラインで自端末suspend、オフラインでは中央未確認と表示する。busy lockなら再実行を明示する。資格情報削除は対象/回復条件を説明して明示同意後だけ行い、業務データ・他サービス・監査/受信履歴を削除しない。撤去後の再送なしと旧資格情報の拒否を照合する。

## 記録と停止境界

候補hash、MCS base/差分、lock/runtime/OS、コマンド、成功/失敗、全artifact、既知制約、実施者/承認者を受入票へ保存する。secret/PHI/PII/生ログを含めない。unknownを成功にしない。実機受入と有効化の欄を別々に署名する。

作成時点では実配備・画面操作は未実施だった。その後の自社検証用D1/Workers/Access/Mac配備と画面確認は [PR06結果](../release/r1-pr06-results.md)、約24時間の状態観測は [最終観測](../release/r1-pr06-final-observation.md) を正本とする。FileVault/専用ユーザー、性能・障害・撤去・復旧等の未受入条件は残り、検証用の逸脱を本番条件へ引き継がない。
