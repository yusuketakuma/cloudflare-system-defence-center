# Fleet v2 / SDC-HMAC-v1

新規作成契約。仕様v2.0のR1〜R3を対象に、送信専用監視、公開inventory、顧客分離を記録する。CFAD-v1とは別Worker。JSON Schemaは文書契約であり、現在のruntime検証・主DBの認可・receiptを置き換えない。

| 契約 | 用途 |
| --- | --- |
| [enrollment.schema.json](enrollment.schema.json) | self/customerのclaim・status・confirmのbody |
| [inventory.schema.json](inventory.schema.json) / [inventory-vector.json](inventory-vector.json) | R2の型付き公開inventory pageとPython/JavaScript共通hash vector |
| [tenancy.schema.json](tenancy.schema.json) | R3の登録scope、membership/grant、停止body、realm/global quotaの記録 |
| [hmac-vectors.json](hmac-vectors.json) | SDC-HMAC-v1の共通暗号vector |

Schema 2020-12の各`$defs`を、正確な経路とサーバーが解決したscopeに対応させる。rootのunionに合うだけでは、その経路の利用を許可しない。下のbodyはUTF-8/非圧縮・16KiB以内。重複JSON key、深さ、raw bytes上限、HMAC、現在の資格情報・同意・期限はruntimeで別に検証する。

## 登録と送信

- claim JSON: `claim_id` (UUIDv4), `token` (32 bytes base64url), `key` (32 bytes lowercase hex), `connector_version`。登録tokenは15分、pendingは24時間。
- customer claimには固定の`credential_storage: "keychain"`だけを追加する。self claimは従来の4fieldを維持する。所属はtoken/資格情報と台帳から解決し、bodyのtenantを受け付けない。中央はKeychain申告を実機証明とは扱わない。
- status JSONは両scopeとも`claim_id`のみ。confirmは`claim_id,consent_revision`。selfは`sdc-self-monitoring-v1`、customerは`sdc-customer-monitoring-v1`。customer Connectorはstatus/confirm応答の同意版と`data_scope: "version-process-status-only"`も照合する。
- prepare JSON: `rotation_id` (UUIDv4), `key`。commit/status JSON: `rotation_id`。応答の`key_id`で新しい署名鍵を指定する。
- suspend JSON: `{}`。業務データを変更しない。
- heartbeatは正本§13の固定DTO。`clock_status`は`ok|skewed|unknown`、runtime modeは`standalone|hermes|unknown`。未取得のcommit/installed versionはnull。未知fieldは拒否。
- HMAC prefix/canonicalとheadersは正本§10。JSONの再シリアライズ前のraw bytesを署名。query/redirect/proxyを使用しない。
- admin POSTは`csrf`に加え、発行`alias`、承認`enrollment_id,fingerprint`、拒否`enrollment_id`、停止/失効`device_id,confirm_device_id`。selfの概要・登録・一覧・詳細・監査を保ち、customerは`/tenants/{tenant}/{installation}/`の現在membership/担当grantで同じ取得・更新を制限する。

成功応答は契約の固定データと`request_id`。失敗応答は`code,request_id`のみ。K/token/body/例外のログ出力はしない。合成fixturesはtest/support.js、暗号既知値はhmac-vectors.json。

時計状態は、直近15分以内の認証成功heartbeat応答の`server_time`とローカル受信時刻との差が±300秒以内なら`ok`、超過なら`skewed`、初回・期限超過は`unknown`とする。OS時刻を変更しない。初回unknownではsnapshotを正常表示へ昇格せず、次の新規heartbeatから版・状態を表示する。

旧retiring鍵は照会と、現在保存済みの同一event/sequence/hashの再送確認だけを許可する。新しい状態の受理には新active鍵を使う。これにより旧鍵が大きいsequenceで新鍵を恒久的に妨害できない。全過去世代を含め、同じ鍵素材を新世代へ再使用しない。

claimの`202 pending`は登録分類で、wireの`state`は`claimed`（後に`admin_approved`）。enrollment status/confirmは登録時のkey_idに束縛し、activeへの応答喪失確認もできる。鍵交換後の照会はkeys/statusを使う。

## 公開inventoryと顧客境界

R2は`POST /v2/inventory/pages`を別契約とし、heartbeatにinventoryや命令を混ぜない。公開名の明示allowlist、snapshot全体hash、全pageの完全性、runtime/source revision、現在の許可を保存条件とする。partial/staleを修正済みにしない。

R3のmembershipだけでは顧客権限を得ない。`tenant_admin / support_operator / auditor`に対応する現在grantが、permission・installation/device・environment・policy/realm epoch・期限へ一致する必要がある。`operator_owner`はself限定。列挙済みpermissionの存在だけで未実装APIを提供しない。

顧客停止の`POST /tenants/{tenant}/{installation}/admin/v1/tenant/stop`は、CSRFを検証・除去した後、`stop_id,confirm_tenant,reason_code,return_delete_ref,delete_after`の5fieldを受け取る。返却削除refと期限は両方null、又は両方指定する。現在のtenant_admin権限、対象確認、契約ref一致、DB時刻以降の期限はruntime条件。停止receiptは解除完了や削除完了の証拠ではない。

`REALM_EPOCH`はDB外の基線と一致させ、quarantine中は通常受付を拒否する。復元入力は信頼した運用関数の契約であり公開HTTPではない。`global_request_limits`は空で作成され、正のday/month上限を明示設定するまで顧客のmetered受付を拒否する。schemaに暗黙のquota既定値はない。

## 検証範囲

[tenancy-contracts.test.js](../../test/tenancy-contracts.test.js)はschemaの必須field・未知field拒否・形式・permission列挙と、同じ合成bodyの実登録route結果を照合する。汎用JSON Schema validatorは追加しない。現在grant/越境/CAS、停止/復元/global quotaの実動作は既存の[tenancy](../../test/tenancy.test.js)、[tenancy-routes](../../test/tenancy-routes.test.js)、[customer-console](../../test/customer-console.test.js)、[retention](../../test/retention.test.js)で追跡する。

文書契約の保存や合成試験を、実D1 migration・実Keychain・顧客有効化の受入証拠へ置き換えない。
