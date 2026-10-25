# R4b 初回登録基線の取得

中央の初回 `service_revision` 供給を補う追加契約。R4aの送信・診断契約、R4bの8 control、expected15、署名3用途は維持する。中央ローカル検証と製品接続・実機・有効化は別状態で扱う。

## 入出力

`POST /v2/support/restarts/services/read` は既存の固定Support host、HMAC、no-query、厳格JSON、raw 16KiB・深さ8上限を使う。製品はTLS検証、no-redirect/no-proxyを保持する。

```json
{
  "schema_version": "sdc.support.restart-registration-read.v1",
  "case_id": "00000000-0000-4000-8000-000000000002",
  "local_receipt_id": "00000000-0000-4000-8000-000000000032"
}
```

上記IDは合成例。要求の端末・tenant・revision・URL・path等の追加指定は拒否する。成功応答は `schema_version: sdc.support.restart-registration-response.v1`、要求の2 ID、`registration`、標準の `request_id`。registrationは既存wireのactive DTOそのもので、登録revision・固定service/effects・scope/世代・期間・因果証拠対応の宣言を含む。秘密値、操作、grant、inspection、pinは含まない。

正本は[追加schema](../../contracts/support/restart-registration.schema.json)、[合成vectors](../../contracts/support/restart-registration-vectors.json)、[追加OpenAPI](../api/restart-registration-openapi.yaml)。既存OpenAPIの18 POSTは変更せず、この1 device POSTを併用する。

## 現在許可と原子確定

1. 既存資格情報・台帳から対象を解決し、現在有効なcase、中央承認者、担当者を検査する。
2. 対象device/installation/environmentのactive registrationを一意に取得する。登録のrealm/policy/device世代を案件と照合する。
3. 保存済みlocal case receiptのID、case/local consent/device世代、key、claim、期限を照合する。
4. 同じ条件と登録snapshot（revision、期間、因果対応）をcommit内で再検査し、独立quota、nonce、監査を同じbatchで確定する。失敗時に応答DTOを公開しない。

存在しない案件・receipt、別案件のreceipt、失効済み登録等は初期検査で `403 SCOPE_DENIED`。commit競合・60回枠超過は `409 STATE_CONFLICT`。資格情報の失効等は既存401/403、DB等の障害は503を使う。全応答は `Cache-Control: no-store`。DB秒精度と中央・端末時計差の既存制約を引き継ぎ、時刻同期済みとは扱わない。

## 製品側の採用手順

真正な固定originを設定済みで、現在のmonitor bindingと署名確認・保存済みcase receiptを持つ端末だけが利用する。応答の2 ID、登録scope/世代・固定service/effects・有効期間を、それら既知値とローカル対象へ照合してから登録基線を私有保存する。`service_revision` はこの認証済み登録から明示的に採用できる。旧receiptのscope/epoch/keyを応答で自動移行せず、previewで不足expectedを補充しない。

この読取りは端末診断や状態変更を起動せず、R4a同意を変更許可にしない。別途ローカルplanning同意を保存してinspectionへ進み、変更内容を署名previewで提示して個別変更receiptを保存する。後続の独立照合、取消/CAS、同じ生存Runtimeでの最終grant、SPENT、一回開始、因果receiptは従来どおり必要。取得済み登録だけでそれらを省略できない。

## 負荷・再試行・失効

明示的な初回準備で取得し、定期pollしない。成功取得は端末ごとUTC日60回、`admission_usage.resource = 'restart-registration:' + device_id` に記録する。heartbeatのdevice/fleet/global予算は変更しない。1成功ごとの監査・nonceも既存保存方式で追跡する。これは成功回数の制限であり、不正要求の総負荷や費用の上限保証ではない。実負荷・費用とedge保護は配備前の既存gateで受け入れる。

同じbodyでも最新状態を検査する新規readで、業務receiptの冪等再生ではない。ACK不明なら同じbody・新しいHMAC nonce/timeで初回に加え最大3回。成功済み応答を失った場合も枠を消費する。期限・取消・409で停止し、追加の自動再取得やrevision推測へ迂回しない。取得後の取消で送信済みbytesは回収しないが、後続操作は現在許可で拒否する。

## 受入境界

[中央検証票](../release/r4b-registration-results.json)は既存537件と追加18件をまとめて555/555成功、失敗・skip 0。120pathの前後hash一致、CodeRabbit最終9/9・指摘0、静的検査・Brokerローカルdry-run成功を記録する。初回のfixture誤りと修正確認も履歴に保持した。

この固定結果をMCS所有者へ共有し、MCS repoは中央から編集しない。真正origin/pinの配布・失効root、製品caller、実Cloudflare/D1/Mac受入、本番配備・有効化はこのAPIの合成成功だけで完了にしない。ERR追加範囲も含まない。
