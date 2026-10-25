# ADR 0011: 再起動の初回登録基線を認証済み経路で取得する

日付: 2026-10-24。状態: 中央ローカル実装・合成受入済み（555件、失敗・skip 0）。実機・配備・製品callerの受入とは別。

## 問題

R4b inspectionは真正な `service_revision` を必要とし、署名previewはinspection後に生成される。初回にrevisionを1と推測したり、previewから独立照合用expected15を埋めたりすると、この前提を満たせない。

## 判断

既存の管理者登録を、端末がinspection前に取得する `POST /v2/support/restarts/services/read` を追加する。要求は新しい版名、既知の `case_id`、保存済みR4a案件同意の `local_receipt_id` だけ。所属・鍵・端末は既存認証から解決する。応答は案件・receipt IDと既存のactive registration DTO、通常のHTTP `request_id` だけを返す。

現在の案件・中央承認者・担当者・端末鍵・claim・scope・全世代・正確な保存済み案件receipt・有効な登録を、読取り時と監査commit時に検査する。応答は事前に真正配布された固定originへのTLS接続を信頼する。新署名用途、返却されたorigin/pinの自己採用、実行権限は追加しない。

独立した成功取得枠を端末ごとUTC日60回とし、既存 `admission_usage` の専用resourceを使う。通常heartbeatの予算へ算入しない。同じbodyの再送も新しい現在状態の取得として扱い、成功なら枠を消費する。新しいDB migration・schedulerは不要。

## 影響と限界

旧R4aの9 JSON、旧R4b wire・API・vectors・OpenAPIとexpected15は変更しない。追加APIは独立schema/vector/OpenAPIに固定する。R4a案件同意は対象同定の根拠であり、planningや個別変更の許可へ昇格しない。取得後も製品側の独立照合・耐久保存・planning同意・個別変更同意・同一生存ownerの最終grantが必要。

取得確定後の取消は送信済みmetadataの回収を保証しない。後続操作は毎回現在許可を再検査する。真正origin/pinの運用配布、MCS caller、実HTTP/D1/Macの受入は未完。詳細は[取得契約](../design/r4b-registration-read.md)、検証は[結果票](../release/r4b-registration-results.json)に記録する。
