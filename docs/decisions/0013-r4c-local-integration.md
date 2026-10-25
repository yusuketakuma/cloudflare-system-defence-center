# ADR 0013: R4c-1 型付き転送の中央ローカル実装

日付: 2026-10-24。状態: 中央ローカル実装の判断。実R2 bucket・配備・顧客での有効化・製品側の登録は対象外。

[ADR-0003](0003-user-test-acceptance.md)（全仕様の実装継続）の範囲で、[ADR-0006](0006-support-contract-preparation.md) で準備した metadata 部品を、本文DTO・認証API・D1台帳・R2 store・照合・回収まで、中央のローカル実装と合成試験として接続する。[ADR-0009](0009-restart-central-integration.md) と同じく、合成での受入と実環境での有効化は分けて扱う。R1 heartbeat、R4a/R4b の wire・署名用途・vector は変更しない。

## 判断

1. **本文は登録表に載った閉じたDTOだけ。** `fleet/support/transfer-payloads.js` の静的な登録表（`data_type`、`payload_schema`、方向、上限）にない組は拒否する。初期の候補は3つ。
   - `diagnostic_report` / `sdc.support.diagnostic-report.v1`：端末→中央、1MiB以下。ERR の固定語彙で表した保守イベント。
   - `config_excerpt` / `sdc.support.config-excerpt.v1`：端末→中央、16KiB以下。`support-poll` profile の 30/60 秒または不明。`base_revision` が不明なら、将来の変更の基準にしない。
   - `diagnostic_report` / `sdc.support.review-summary.v1`：中央→端末、16KiB以下（管理画面の制御bodyに収まる）。表示専用で、実行も適用もしない。

   generator と recipient は合成の候補値（`registered:false`）とし、製品 owner が登録するまで prepare を拒否する。登録の正本は、`PROVISION_POLICY`/`provision_authority` と同じ方式とする。つまり、DB外の strict JSON policy を、hash と singleton authority の CAS で有効化する。その具体的な形は CENTRAL で固定し、それまでは全行が未登録として拒否される。登録表の列は、凍結済みの artifact-manifest の `REGISTRATION`（`data_type, payload_schema, generator_id, recipient_id, max_bytes`）へ `manifestRegistration()` で射影する。受信した raw bytes をそのまま hash・検証・保存し、再 serialize したものを同一とみなさない。指数表記・小数の数値は拒否する。

2. **同意の流用はしない。** R4a の診断同意、ERR の16KiB個別承認、通常監視の同意を、R4c の転送許可に読み替えない。転送ごとに次の手順を踏む。
   1. 要求者（case.operate）が提案し、承認者（case.approve）が個別に承認する。承認は、種別・schema・producer・方向・受取先・最大size・case/consent/policy/device/realm の世代・期限に束縛する。
   2. 端末側でローカル同意のreceiptを作る。
   3. 端末→中央では、prepare で sha256/size を固定する。中央→端末では、承認の時点で digest/size を固定する。

3. **署名は新しい typed family を別moduleに置く。** `fleet/support/transfer-signatures.js` に R4c 専用の閉じた payload 型（転送要求、配布manifest）と専用 purpose を定義する。鍵の設定は R4b と同じく専用の値（`SUPPORT_TRANSFER_PINNED_KEYS` / `SUPPORT_TRANSFER_PRIVATE_KEY` / `SUPPORT_TRANSFER_SIGNING_KID`）にし、旧鍵への fallback は置かない。任意の bytes には署名しない。旧3 purpose と R4b の family は閉じたまま残す。

4. **本文受信の前に認証する。** content の要求では、宣言した `X-SDC-Content-SHA256` を、既存の SDC-HMAC-v1 の canonical の body hash 欄にそのまま入れて署名する（HMAC の文面は変えない）。中央は次の順で処理する。
   1. bodyを読む前に、署名・nonce・時刻を検証する。
   2. 宣言値を予約済みmanifestの sha256/size・現在のscope と照合する。
   3. 試行枠を CAS で確保する。
   4. 上限付きで読み、実際の sha256 を再計算する。

   署名を検証していない header だけで、試行枠を消費させない。宣言と実際が一致しない場合は、その試行を消費して拒否する。

5. **R2 key は再利用しない。fence は置かない。**
   - key は prepare の時点でサーバーが一度だけ生成し、D1 に保存する。形は `support-transfer/v1/<sha256(realm_epoch)の先頭16hex>/<128bit乱数hex>` とする。client が選んだ ID・tenant・ファイル名は key に入れない（他人の transfer_id を使った先取り予約で、create-once が妨害されるのを防ぐ）。
   - PUT は `If-None-Match:*` 相当の create-once と sha256 checksum を付けて行う。後から着いた PUT は、再利用しない key に孤立 object を作るだけで、他の artifact を上書きしない。
   - 公開と取得の可否は、D1 の単調な状態だけで決める。R2 に object があっても、終端の状態が公開に戻ることはない。

6. **状態は「進行」と「拒否」の2つに分けて持つ。**
   - 進行：prepared → receiving → staged → validated → available、または reconciling、deleted。
   - 拒否：none / revoked / expired。

   cleanup のために reconciling へ移しても、拒否は解除しない。PUT・DELETE の外部呼出しは、発行の前に operation 行（intent）を D1 に記録し、結果を `stored / exists / absent_now / unknown` のいずれかで保存する。最後の結果だけで、前の不明な writer の記録を上書きしない。PUT の結果が不明な間は、同じ transfer の新しい PUT も、端末の同時転送枠の時間切れによる解放も行わない。同じ key の検証（全bytes の size と sha256）で照合するだけにする。照合が一致しても、それまでに不明だった operation を終端扱いにはしない。例外として、object の固定 customMetadata（transfer_id / attempt_id / manifest_hash）と全bodyの一致によって、ある PUT 要求自身の commit を証明できた場合は、その要求だけを終端とする。他の不明な要求へは広げない。

7. **`deleted` を確定する条件。** 新しい送信が発生し得ず、かつ全 writer の PUT が終端と確定し（stored / exists / 送信前 / 確定未保存）、かつ delete の戻り値を得た後に同じ key で不存在を確認した場合だけ、`deleted` とする。この判断は D1 が、R2 と writer の証拠を記録したうえで行う。R2 の証拠を無視するという意味ではない。negative の GET や、delete の成功だけでは確定しない。不明が残る間は、墓標と削除待ちを保持する。prefix の列挙（`truncated` と cursor に従う）によって後着 object を再検出し、再削除する。24時間という期限は回収の**開始**期限であり、完全消去の保証ではない。

8. **復元時は閉じたまま。** DB 外の `REALM_EPOCH` と既存の quarantine を基線にする。旧 realm の available・同意・receipt・quota・試行数を再開しない。旧 realm の key は prefix ごとに列挙して回収対象にする。列挙が完了するまでは、網羅を宣言しない。

9. **数値（設計初期値）。** 1件あたり 1MiB（設定抜粋は16KiB）。1 caseあたり10件・10MiB（失敗・受信中・不明も算入し、返却しない）。試行は1 transferあたり計4回。端末の同時転送は1件。7日でアクセスを拒否する。孤立 object の回収は24時間以内に開始する。監査は180日。支援用の受付枠は heartbeat・失効・解除と分け、共通 global の受付枠は通す。

## 実装の分割

- PAYLOAD：本文の登録表と検査。
- OBJECT：R2 の純粋な wrapper。
- WIRE：API の Schema、OpenAPI、R4c の署名。
- CENTRAL：migration 0016、broker/Console の接続、取得、照合、GC、retention。

それぞれの独立 review と VERIFY は必須とする。実R2 binding・bucket の作成・配備・鍵の発行・課金は、別の明示承認がなければ行わない。合成での成功は、実R2 の整合性、MCS の provider/保存先、実機での受入を証明しない。

外部への助言：匿名の設計だけを Oracle（browser / GPT-6-pro / Pro、`review-an-anonymous-distribute-object`、添付file 0）に相談した。結論（key を再利用しないこと、不明な writer を保持すること、2軸の状態、復元時に閉じたままにすること、24時間は開始期限であること）は、本ADRの判断と一致する。
