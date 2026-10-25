# R4c-1 型付き資料の転送：有効化の前提と手動対応

対象は自社 Cloudflare と自社 Mac 1台。現在は中央のローカル実装と合成試験までで、実 R2 bucket、実鍵、配備、MCS 製品側の登録、実機での受入は行っていない。判断の根拠は [ADR-0013](../decisions/0013-r4c-local-integration.md) と [設計](../design/r4c-transfer.md)。

## 有効化の前提（すべて満たすまで OFF）

1. 既定値は `SUPPORT_TRANSFER_ENABLED=false`。R4a/R4b の `SUPPORT_ENABLED` とは別に、明示的に有効化する。
2. 専用の非公開 R2 bucket を binding `SUPPORT_ARTIFACTS` として Support Broker と Console にだけ渡す。ingest と R1 には渡さない。公開 bucket、custom domain、presigned URL、CDN cache は使わない。bucket の作成と課金は、別の明示承認がなければ行わない。
3. 署名鍵は専用の `SUPPORT_TRANSFER_PINNED_KEYS` / `SUPPORT_TRANSFER_PRIVATE_KEY` / `SUPPORT_TRANSFER_SIGNING_KID` とする。Console には公開の pins・kid・policy だけを渡し、`SUPPORT_TRANSFER_PRIVATE_KEY` と `FLEET_KEK` は Support Broker だけに渡す。管理者の承認は、型付きの要求の中身・request_hash・最長5分の期限を固定して保存するだけで署名しない。端末の poll のとき、Broker が現在の権限を再確認したうえで署名し、署名済み envelope を一度だけ保存する。期限は延長しない。purpose は `transfer-request` と `transfer-delivery` だけ。R4a/R4b の鍵は流用せず、fallback もない。既存の provision v1 の3 profile には R4c 用の pin が含まれていないので、端末側への真正な pin の配布は、未受入の外部 gate として残す。
4. 登録の正本は `SUPPORT_TRANSFER_POLICY`（`schema_version`、正の整数の `policy_revision`、`registrations`）。行は `transfer-payloads.js` の候補の組に完全に一致しなければならない。信頼済みの運用者が、HTTP に公開しない helper `configureTransferAuthority` を、期待する旧 revision/hash（初回は 0/null）と承認 UUID を付けて呼び、現在の realm と同じ batch で CAS する。製品 owner が generator/recipient を登録するまでは、policy を作らない（prepare は拒否される）。
5. migration `0016_support_transfers.sql` を、バックアップ・復元の手順とあわせて受け入れる。本書の作成は、実 D1 への適用ではない。
6. Support Broker の scheduled（cron）で GC と照合を動かす。要求署名の有効期間は最長5分なので、初期の cron は1分周期を候補とし、遅延・費用を実環境で受け入れてから有効化する。heartbeat・失効・解除の予算とは分ける。

## 手動対応が必要な状態（自動では解除しない）

| 状態・固定code | 意味 | 運用者の対応 |
| --- | --- | --- |
| PUT が `unknown`（`GC_PUT_UNRESOLVED`） | 応答を失った書込みが、後から commit し得る | その端末の転送 slot は保持され、端末からの送信も中央からの配布も止まる。時間の経過や、GET での不存在を終端の証拠にしない。同じ key で、固定 metadata と全bytes が一致する object を確認できた場合（その PUT 自身の commit の証明）だけ、自動で終端になる。それ以外は、provider 側でその PUT の終端を証明できるまで保持する。現時点で、強制的に解除する helper は無い |
| `not_sent` の後に object がある（`GC_NOT_SENT_OBJECT`） | 送信していないと記録したのに object がある | 自動削除しない。監査記録を確認し、手動で調査する |
| 列挙が不明・foreign な page・cursor の循環（`GC_LIST_UNKNOWN` / `GC_CURSOR_CYCLE` / `GC_CURSOR_MANUAL`） | prefix 内に想定外の object がある、または列挙が完了できない | その realm の cursor は進まない。bucket の内容を独立に確認し、想定外の object の扱いを手動で決める |
| 孤立 object の記録（`support_transfer_orphans`） | D1 の行と対応しない key を検出した | 自動では削除しない。「24時間以内の回収開始」は、実際の LIST による検査と記録までを指し、完全消去を保証しない |
| 削除の結果不明（`GC_DELETE_UNCONFIRMED`） | delete の後に不存在を確認できない | 墓標と削除待ちを保持する。`deleted` は、全 writer の終端と削除後の不存在がそろった場合だけ確定する |
| tenant の最終削除（`transfers:'deletion_pending'`） | R2 の全 transfer が `deleted` になっていない | tenant データの破棄は保留のまま。上の各状態を先に解消する |

## 運用上の制限

- broker の scheduled は、installation が100件を超えると `SCHEDULER_SCOPE_LIMIT` で止まる。複数顧客に広げる前に、分割実行を別の gate で設計する。
- quarantine 中は、GC も照合も止まる。復元のときは、外部の `REALM_EPOCH` と復元 receipt を基線にする。旧 realm の available・同意・receipt・quota を再開しない。旧 realm の prefix は列挙して照合するが、列挙が完了するまでは網羅を宣言しない。
- 取消・期限切れの後も、送信済みの bytes や担当者が保存したコピーを回収したとは表示しない。
- 中央→端末の確認用データは表示専用。受領 receipt は保存の申告であり、適用や検証の成功ではない。

- cron queue のある PUT が unknown になると、その scope の後続処理は次の巡回まで延期される（D1）。ほかの scope は別に処理する。未送信が確定した処理や provider の終端を確認できない場合を、時間経過で解放しない。
- 管理者の承認 receipt は承認の記録だけを表す。配布の結果不明を承認未記録と決めつけず、同じ承認IDと一覧で照合する。`available` と端末の保存 receipt は別の証拠として確認する。

## 未受入

実 R2 の整合性と削除の挙動、実 D1、実鍵と pin の配布、登録 owner、MCS の provider と保存先、Mac 実機、費用、顧客での有効化。合成試験の成功を、これらの受入に読み替えない。
