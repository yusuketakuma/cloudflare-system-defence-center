# R4a 固定診断サポートの運用手順

2026-10-23。中央コード・機械契約はローカル実装済みで、[最終結果](../release/r4a-results.json)は344成功・失敗/skip各0、88対象pathのhash一致。製品側runner・interop、Mac実機受入、Cloudflare配備、顧客有効化は未完了。`SUPPORT_ENABLED` は既定OFFで、この手順を保存しただけでは有効化しない。

設計は [R4契約](../design/r4-support-contract.md)、wireの正本は [OpenAPI](../api/support-openapi.yaml) と [制御schema](../../contracts/support/control.schema.json)。[operation/approval/grant](../../contracts/support/operation.schema.json)、[診断DTO](../../contracts/support/diagnostic-result.schema.json)、[制御vector](../../contracts/support/control-vectors.json)、[署名vector](../../contracts/support/signature-vectors.json)も同じ版で確認する。vector件数を全受入試験の完了と読み替えない。

## 有効化前の条件

- [R3導入・停止・復旧](r3-customer-lifecycle.md)の実D1・Keychain・同意・費用・platform log・MFA・backupの未受入条件を確認する。
- MCS所有者が既存owner内の予約/receipt/永続SPENT・同期close・終了追跡、時刻誤差、固定OpenSSL署名検証、中央とのinteropを受け入れる。実行中ownerのlifetime lockをadapterから取得しない。
- `REALM_EPOCH` をDB外の正本へ固定し、初期化済みで現在epoch一致・非quarantineのrealmを確認する。旧self互換へのfallbackは使わない。
- 承認された初回公開鍵pin、用途・kid・有効期間、固定HTTPS `SUPPORT_HOST` を端末へ導入する。未知kidからURLを辿らず、合成vectorの公開鍵を本番鍵として使わない。
- Brokerだけに `SUPPORT_PRIVATE_KEY / SUPPORT_SIGNING_KID / SUPPORT_PINNED_KEYS` と必要なD1/復号bindingを設定する。Consoleへ `FLEET_KEK` や操作署名秘密鍵を渡さない。秘密値をログ・引数例・fixtureへ保存しない。

[Broker構成例](../../fleet/support.wrangler.example.jsonc)はOFF・固定hostの雛形で、実binding/鍵を含まない。Wrangler 4.151.3のBroker/Console `deploy --dry-run --autoconfig=false` がローカルで成功した。[Broker buildログ](../../test-results/r4a-broker-build.txt)・[Console buildログ](../../test-results/r4a-console-build.txt)を保持する。実upload・D1 migration・配備・実Keychain・顧客有効化の証拠ではない。

## 案件から診断まで

1. Consoleの「サポート案件」で顧客・端末・本番/検証環境と固定目的を確認して開く。1 caseは1 device。患者名、本文、秘密値、自由な理由文を入力しない。作成者のcase閲覧/診断要求の担当行は保存されるが、まだ収集は許可されない。
2. 顧客管理者が担当者参照と権限を付与する。現在のR3 `support.read / support.operate` とcase担当grantは別々に必要。未担当案件は一覧・詳細へ出さない。承認者も閲覧するならcase.readを明示的に付与する。
3. 顧客管理者が通常監視とは別の `sdc-support-consent-v1` に同意し、Macで確認する予定のlocal consent世代・診断項目・最大30分の期限を確認する。再承認はcase/local consent世代を進め、担当許可も更新する。旧operation/grantの期限は延長されない。
4. 案件IDをMacへ渡し、事前導入済みorigin/pinで署名previewの対象・担当・診断・期限を確認する。同意receiptを保存し、`cases/accept`のACKを照合してから進む。中央の予定epochを端末の実同意とみなさない。
5. 担当者が許可範囲の固定診断を提案し、顧客管理者が対象・intent hash・期限を個別承認する。自動事前承認、restart、設定変更、更新資材、任意添付は使わない。
6. Consoleの`approved`はDB承認記録。端末が専用Brokerへpollすると、Brokerが両actorの現在権限を再照合して署名し、同一hashの個別approval recordと`queued`・再送応答・監査を保存してから返す。受信は実行許可ではない。
7. 製品ownerが不変operation/hash/receipt・予約ID・owner世代で受付し、中央の一回消費CAS後に最大30秒の署名grantを受ける。owner側の永続SPENTの勝者の同じ継続だけが開始する。中央受領・owner開始・診断完了・対象の正常性を別々に記録する。

| 固定診断 | 読み取る内容 | 証拠がない場合 |
| --- | --- | --- |
| `runtime.status.v1` | 固定mode/process・検証済みcommit/public version | loaded値・製品version等はnull、processはunknown |
| `notification.health.v1` | 検証済みservice witness・設定receipt・認証/限定retry状態 | unknown。秘密値、通知本文、Keychain読取り、通知再送を追加しない |
| `connectivity.status.v1` | 固定先`sdc-central`の受動的接続証拠 | connectionはunknown、durationはnull。任意URLや新しいprobeを実行しない |

製品versionは中央の`publicPackageVersion`文法に合う公開値だけを扱い、private/local suffixは除去せず拒否する。観測元で根拠がなければ送信値を補完しない。

## 結果・応答喪失・終了

診断DTOの`generated_at`は生成時刻で必須、`observed_at`は元witnessの観測時刻またはnull、`duration_ms`も不明ならnull。内容付きreportでは外側`observed_at == result.generated_at`とし、元の観測時刻と混同しない。処理が完了しても証拠不明の診断内容はunknownであり、正常・配送成功・顧客確認へ変えない。

応答が不明で現在も本文送信が許可される場合は、同じID・同じraw bytesとreceiptで保存結果を照合する。案件取消・期限後の診断結果ACKは`operations/status`で既知operation/payload/receipt/report IDだけを照会し、report body hash・状態・revisionへ結び付ける。本文を再送せず、report:nullを失敗確定にしない。transport時刻/nonce/HMACだけ更新し、bodyやCSRFを書き換えない。CSRF期限切れ後は現在のread経路で確認する。同時再送でもgrant期限を再発行しない。異なるbytesは409。unknownが残るdeviceへ新operation IDを作って自動再実行しない。

`admit`のACK不明・grant要求前の停止も、同じ`operations/status`で照合する。中央の保存済みadmit要求がtenant/device/case/operation/admission IDと一致し、canonical ACKの4項目（schema/operation/receipt/`locally_admitted`）が完全一致し、保存body hashがSHA-256形式である場合だけ対象になる。`grant_id:null`・`admission_id`非null・revision 0・`locally_admitted/canceled/expired`を要求し、予定receiptだけ、保存admit欠落、ACK不一致、pregrantのreport混入は拒否する。事前保存した未送信report IDへの`report:null`は正常にあり得るが、未実行・未受領・再実行許可の証明ではない。ローカルのprovider未開始証拠と、同じoperation/hash/receiptの中央`canceled/expired`が揃った場合だけ「未開始で終了」と扱う。`locally_admitted`やnullだけで保留中の記録を破棄しない。

状態照会はcommit前後の現在device/key、完全scope、ciphertext、device epoch、transport時刻・nonce、realm、tenant有効期限を再確認する。案件終了や期限後もこの条件を緩めず、本文・署名・新grant・一覧を返さない。

案件終了・同意取消・期限切れは新規収集/受付/grantを拒否する。開始済み処理を直ちに止める保証はなく、中央消費後には最大30秒の開始窓がある。未知結果は保持し、消費済みreceiptへの`operations/report`は`result:null`の固定状態報告に限定する。既知pregrantを含む本文なしの照会は`operations/status`を使い、どちらも現device/key/realmの有効性を要求する。tenant停止やquarantineの資格失効を迂回しない。顧客の確認は技術結果と分離し、顧客管理者だけが確認済みを記録する。

## 保持・上限・停止

case閲覧は現在のR3 support.read・case.read・最大7日の期限を毎回照合する。診断本文も作成から7日後に読取拒否し、中央retentionがresultをNULL化する。hash/receipt・要求応答・失効墓標は保持し、本文削除から再実行しない。端末やbackupの保持・物理削除は別の運用受入とする。

previewはdevice/caseごと60件、担当者は16人まで（超過時は切り捨てず拒否）。`consent-preview` pin用途は明示導入し、初回previewは5分以内。保存済みaccept ACKの再取得は同意の元期限までで延長しない。operation/approval/grantのdevice_epochをlocal receiptと直接照合する。

現在の中央上限はdeviceごと未解決1操作、caseごと20操作、device/caseごと240制御request。実有効化前に支援の全体/顧客枠・通信頻度・料金を確認する。R1 heartbeat、失効・WAF解除の先行処理を維持する。R1 heartbeatへの命令混載、新しいR2 bucket、サービス再起動、SSH、PHI、任意path、実行資材はR4aでは許可しない。

停止・復元時はcase/同意/担当を無効化し、未消費operationを取消、消費済みreceiptは照合対象として保持する。旧realmの署名を再利用しない。R4bのrestartにはownerの子終了・世代間因果証拠と別の受入が必要で、R4aの中央合成成功を流用しない。

[初回同意の決定](../decisions/0005-support-local-consent.md)と[追加結果](../release/r4a-bootstrap-results.json)を同じ契約digestで確認する。中央migration 0008〜0011の実適用は未実施。
