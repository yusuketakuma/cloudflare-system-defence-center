# 管理 Console Worker 配備のソース評価（自社検証環境）

作成日 2026-10-24。コードと記録のみの静的評価で、クラウド・実D1には一切触れていない。判断は root が行う。
凡例: **[読]** = 該当行を直接読んだ / **[推]** = 読んだコードからの推論。行番号は特記なければ `fleet/` 配下。

**時点の注記（2026-12-02追記）**: 本書の行番号・hash・migrationの範囲（0001〜0017）は、評価時点（2026-10-24、`fleet/console.js` は `626cc97f…`）のものである。その後 `fleet/console.js` は再構成され、行番号は現在のファイルと一致しない。現在の位置は関数名（`createConsole`、`customerConsole`、`adminMutation`、`adminScopeGuard`）で探す。`fleet/migrations/` は0041まで増えている。本書の記載を現在のソースの根拠にしない。

## 1. 前提（時点情報）

| 項目 | 内容 |
|---|---|
| 実D1の適用状況 | チーム記録（`Plans.md:141`）では「実D1は0001〜0003のみ」（2026-10-24時点の記録）。**現在のクラウド状態を確認した値ではない** |
| 前回の配備記録 | `fleet/deploy/pr06-candidate-20261023.json`（recorded_on 2026-10-23）。`console_version` は `4c340f5f-bf07-45e8-a7ad-00f1d9677be9`、`files` に32件のSHA-256（src/*, fleet/{access,console,crypto,ingest,repository}.js, fleet/migrations/0001〜0003, 旧 migrations/0001〜0003, test, contracts, self-test/*.jsonc）、cloud_tests 89/failed 0、`r1_real_accepted:false`、`mvp_ready:false` を固定 |
| 現ツリーとの差 | 記録の `fleet/console.js` は `6d4170d0…`。評価中の版は `8ef82bb1…`、最新は `626cc97f…` で、いずれも**不一致**（`fleet/access.js` `fleet/repository.js` `fleet/crypto.js` `fleet/ingest.js` も記録と異なる。`fleet/migrations/0001〜0003` は一致）。記録は「前回配備物」であり現在のソースの根拠にならない |
| bundle の状況 | 評価開始時、`fleet/console.js` は存在しない `./support/configurations.js` を import していた。作業中に別担当が `./support/config-console.js`（`console.js:22`、ファイルは現在存在）へ置換した。現在の `console.js` は `626cc97f…`。置換後に bundle が通るかは未確認（本評価は実行しない） |
| 2系統の migration | `fleet/migrations/`（FLEET_DB 用、0001〜0017）と最上位 `migrations/`（0001_baseline〜0003、R0 observe Worker 用の別DB、`wrangler.example.jsonc` は binding `DB`）は**別のD1**。番号が衝突するため取り違え注意。FLEET_DB 側は `fleet/deploy/d1-self-test.jsonc` の `migrations_dir: "../migrations"` が `fleet/migrations` を指す **[読]** |

## 2. 経路 × フラグ × 必要 migration

### 2.1 全リクエスト共通の依存（これが最重要）

| 共通処理 | 触るテーブル（migration） | 根拠 |
|---|---|---|
| Access 検証後の membership | `admin_memberships`（0001、0005で再作成） | `access.js:39-43`, `repository.js:15` [読] |
| 権限 guard（`adminScopeGuard`） | **`realm_settings`（0005）**、`installations`（0001/0005）、`admin_memberships`、**`tenant_contracts`（0005）**、**`admin_scope_grants`（0005）** | `console.js:450`, `tenancy.js:24,38-62` [読] |
| guard の適用 | 全 `repo.rows/one` を `SELECT * FROM (...) WHERE (guard)` で包む。`commit()` も `admin.guard` を使う | `console.js:276-279,451-452`, `repository.js:38,72` [読] |
| 読取りの監査記録 | `request_commits`, `audit_events`（0001） | `console.js:476`, `repository.js:52-64` [読] |
| REALM_EPOCH 未設定時 | legacy self 分岐: `realm_settings` に `initialized=0 AND realm_epoch IS NULL` の行が必要。0005 が `(1,NULL,0,1,NULL)` を挿入する | `tenancy.js:23-25`, `0005_tenancy.sql:54-60` [読] |

[推] SQLite は prepare 時にテーブル名を解決するため、`OR` の分岐が評価されなくても `admin_scope_grants`/`tenant_contracts`/`realm_settings` が無いと prepare が失敗する。失敗は catch され 503 `STORAGE_UNAVAILABLE`（`console.js:561`）になる。

### 2.2 常時有効な経路（全 optional フラグ false）

| 経路 | 追加で読み書きするテーブル（migration） | 0003より後が必要か |
|---|---|---|
| `GET /health` | なし（DB未使用）`console.js:441` [読] | **不要** |
| `GET /` 概要 | `devices`（0001＋0003列）, `enrollments`, `request_limits`(0002), `admission_usage`(0002), `audit_events`。support/diag/provision の表は各フラグ false で**読まない**（下記） `console.js:481-507` [読] | **要（0005: 共通guard）** |
| `GET /devices` | `devices` `console.js:530` [読] | **要（0005）** |
| `GET /devices/:id` | `devices` `console.js:546` [読] | **要（0005）** |
| `GET /devices/:id/inventory` | `inventory_snapshots`, `intelligence_status`, `vulnerability_findings`, `inventory_policies`（すべて0004）`inventory.js:94-97`, `console.js:536` [読] | **要（0004＋0005）** |
| `GET /enrollments` | `enrollments`（`realm_epoch` 列は0005）`console.js:551` [読] | **要（0005）** |
| `GET /audit` | `audit_events` `console.js:555` [読] | **要（0005）** |
| `POST /admin/v1/enrollments` | `enrollments` へ `realm_epoch` 列を INSERT `console.js:247` [読] | **要（0005 列＋共通guard）** |
| `POST /admin/v1/enrollments/approve|reject` | `enrollments.realm_epoch IS ?`、`devices`, `device_credentials` `console.js:256-261` [読] | **要（0005）** |
| `POST /admin/v1/devices/suspend|revoke` | `devices`, `device_credentials` `console.js:266-270` [読] | **要（0005: 共通guard）** |
| `POST /admin/v1/inventory/policy` | `inventory_policies`, `inventory_snapshots`（0004）。`INVENTORY_ENABLED` では gate されない（`setInventoryPolicy` に flag 判定なし）`inventory.js:40-49` [読] | **要（0004＋0005）** |
| `POST /admin/v1/notifications/policy` | self では常に 403（`s.tenant!=='self'` 要求）`notifications.js:45` [読] | DB前に拒否 |

**結論**: 現在のソースでは `/health` 以外の常時有効経路はすべて 0005（`realm_settings`/`tenant_contracts`/`admin_scope_grants`）を要する。**0001〜0003 のままの実D1に現 `console.js` を配備すると、`/health` 以外は 503 になる見込み [推]**（上記の prepare 失敗）。`/inventory` は加えて 0004 が必要。

### 2.3 フラグで増える経路

| 経路/処理 | フラグ（根拠） | 追加テーブル（migration） |
|---|---|---|
| `/` の支援件数 | `SUPPORT_ENABLED`（`console.js:497-500` [読]）。count は `support_cases`, `support_operations`, `support_restart_operations`, `support_config_operations` | 0008, 0009, 0013, **0017** |
| `/` の転送件数 | `SUPPORT_ENABLED` かつ `SUPPORT_TRANSFER_ENABLED`（`:497,500`） | `support_transfers` 0016 |
| `/` の診断バッチ | `DIAGNOSTICS_ENABLED`（`:506`） | `diagnostic_batches` 0015 |
| `/` の初回設定 | `PROVISION_ENABLED`（`:507`） | `provision_heads` 0014 |
| `GET /support`, `/support/:case/:dev` | `SUPPORT_ENABLED`＋`REALM_EPOCH` 文字列（`console.js:180`, `support/cases.js:14`, `support/broker.js:17` [読]） | 0008〜0011, 0013；案件詳細は**無条件**で `supportConfigContent`（`console.js:212`）を呼ぶため 0017 も（`SUPPORT_CONFIG_ENABLED` では gate されない。`support/config-console.js:52-61` が `support_config_operations`/`reports`/`integrity_holds` を直接 SELECT [読]。guard 内部の flag 判定は未精査） |
| 案件内の転送UI | `SUPPORT_TRANSFER_ENABLED`（`:211`；`transfer-state.js:17` で SUPPORT も要求） | 0016 |
| 案件内の診断資料 | `DIAGNOSTICS_ENABLED`（`:210`） | 0015 |
| 設定変更の POST | `SUPPORT_ENABLED`＋`SUPPORT_CONFIG_ENABLED`＋`REALM_EPOCH`（`support/config-state.js:29-32` [読]） | 0017 |
| `POST /admin/v1/support/*` | `SUPPORT_ENABLED`＋`REALM_EPOCH`（`support/broker.js:17`） | 0008〜0011, 0013, 0016, 0017（機能別） |
| `GET /devices/:id/diagnostics`, `POST /admin/v1/diagnostics/*` | `DIAGNOSTICS_ENABLED`＋`REALM_EPOCH`（`diagnostics/shared.js:12`） | 0015 |
| `GET /provisioning`, `POST /admin/v1/provisioning/*` | `PROVISION_ENABLED`（`provision.js:220`） | 0014（`provision_*`） |
| `GET /web/observations` | `WEB_ENABLED`（`console.js:445`, `web/observer.js:17`） | 0012、`tenant_contracts`(0005) |
| 端末詳細のリンク表示 | `DIAGNOSTICS_ENABLED`（`console.js:548`）はリンクのみ | なし |
| `NOTIFICATIONS_ENABLED`, `INTELLIGENCE_ENABLED` | self の Console 経路では参照なし（`notifications.js:178-227` は ingest 側 cron）。Console は表示ラベルのみ（`console.js:524`）。`INTELLIGENCE_ENABLED` は console.js に出現しない | — |
| `INVENTORY_ENABLED` | Console では参照なし（ingest 側 `ingest.js:211`, `inventory.js:53`） | — |

### 2.4 顧客scope `/tenants/:tenant/:installation/...`（`CUSTOMER_ENABLED=true` 必須、`console.js:298`）

| 経路 | 必要条件・テーブル |
|---|---|
| 共通 | `REALM_EPOCH` 必須（`tenancy.js:26`）、`realm_settings.initialized=1 AND quarantine=0 AND realm_epoch=?`、`tenant_contracts`(active, 同意期間内)、`admin_scope_grants`、`installations`（`console.js:303`）。すべて 0005。`globalLimits:true` だが console の commit は `metered` 未指定のため `global_request_limits`(0006) は[推]使用しない（`repository.js:44`） |
| `/`, `/devices`, `/audit`, `/enrollments`, `/devices/:id[/inventory|/export]` | 0005 ＋ inventory 系 0004。端末詳細は**通知表**（`notification_policies`/`notification_outbox`/`notification_targets`, 0007）を `NOTIFICATIONS_ENABLED` に関係なく読む（`console.js:422-424` [読]；gate されるのは通知フォームのみ `:427`） |
| `/support*`, `/provisioning`, `/web/observations`, `/devices/:id/diagnostics` と対応 POST | 2.3 と同じフラグ・表。POST は更に `canManage`（`lookupMembership`）を通る `console.js:349-370` |
| `/admin/v1/notifications/policy` | 顧客scopeのみ有効。0007 |

## 3. 非破壊な適用順・退避/復元案（root が確認・実行する）

### 3.1 migration の性質（SQL を走査）

| 番号 | 内容 | 性質 |
|---|---|---|
| 0004 | inventory 5表＋index | 追加のみ |
| **0005** | `tenants`/`installations`/`admin_memberships` を退避→**DROP→再作成→復元**、`device_credentials`/`enrollments`/`devices`/`vulnerability_findings` に **ALTER ADD COLUMN**、`vulnerability_findings` を **UPDATE**、`realm_settings` 等を新設 | **戻しにくい（最重要）**。冒頭で `foreign_keys=ON`、trigger/view が存在しないこと、FK 違反なしを assert（`0005_tenancy.sql:3-11`）。**0009 以降の trigger より先に適用**すること。行数・内容一致を末尾で assert |
| 0006〜0008, 0010, 0011 | 表・index 追加のみ | 追加のみ |
| 0009, 0012, 0013, 0014, 0015, 0016, 0017 | 表追加＋ **TRIGGER**。0013/0017 は既存の `support_operations` 等に cross/limit trigger を追加し既存表への書込み条件を変える。0014/0016/0017 は immutable/no_delete/retained trigger で**後から行を削除できない** | データ破壊はないが、trigger は DROP しない限り戻らず、保持系は掃除不能。0017 の trigger は 0009/0013 の表を前提 |

ALTER/DROP/UPDATE を含むのは 0005 のみ（他は CREATE のみ。UPDATE は trigger 本文内）。

### 3.2 手順案

1. **配備前**: 現 `console.js` の bundle を成立させる（`config-console.js` への置換完了）。ローカルのテストは本評価の対象外。
2. **退避**: 実D1のエクスポート（スキーマ＋データ）と Time Travel の復元可能時点の記録を取る。取得の可否・保管先・秘密を含まない扱いは root が確認（本評価は実行しない）。
3. **現状確認（読取りのみ）**: 実D1の適用済み migration 一覧、`realm_settings` 不在、`admin_memberships` の件数と `request_limits` の行を確認。記録（0001〜0003）と一致しなければ停止。
4. **適用**: `fleet/deploy/d1-self-test.jsonc`（`migrations_dir=../migrations`）で **0004→0005→…→0017 を番号順**。0005 失敗時は assert により全体が失敗する想定（トランザクション単位は wrangler の挙動を root が確認）。途中で止めず 1 本ずつ結果を記録。最上位 `migrations/` を指定しない。
5. **Worker 配備**: 全 optional フラグ false（`*_ENABLED` 未設定）・`REALM_EPOCH` 未設定で配備。`fleet/self-test/console.jsonc` は既に `*_ENABLED` と `REALM_EPOCH` を持たない。
6. **検証**: `/health`、Access 経由で `/` `/devices` `/enrollments` `/audit` `/devices/:id/inventory` の GET。読取り監査が `audit_events` に入ること。POST は影響の小さい経路から。
7. **フラグを 1 つずつ有効化**: `PROVISION_ENABLED`(0014) → `DIAGNOSTICS_ENABLED`(0015)＋`REALM_EPOCH` → `WEB_ENABLED`(0012) → `SUPPORT_ENABLED`(0008〜0017 全て必要、`REALM_EPOCH` 必須) → `SUPPORT_TRANSFER_ENABLED` → `SUPPORT_CONFIG_ENABLED`。`REALM_EPOCH` を設定すると `realm_settings` が `initialized=1`/一致 epoch である必要があり（`tenancy.js:27`）、**0005 は未初期化の行しか作らない**。有効化手順（realm 活性化）は本評価では未確認。
8. **ingest Worker**: 同じ FLEET_DB を使う（`fleet/self-test/ingest.jsonc`、binding `FLEET_DB`）。0005 適用で旧 ingest が影響を受けるかは未確認（下記）。

### 3.3 戻し方

| 層 | 案 |
|---|---|
| Worker | 前回 version `4c340f5f-bf07-45e8-a7ad-00f1d9677be9`（記録）へのロールバック。ただし旧版が 0005 適用後のスキーマで動くかは**未確認**（旧 `console.js` はハッシュのみで内容を読めない） |
| D1 | down-migration は存在しない。復元は退避エクスポートまたは Time Travel（一般機能）。可否・手順・復元時の既存書込みの扱いは root が確認 |
| フラグ | `*_ENABLED` を false に戻すのが最速の縮退（表は残る。trigger 保持表は掃除不能） |

## 4. 未確認事項チェックリスト

- [ ] 実D1の現在の適用済み migration 一覧（記録は 2026-10-24 時点・0001〜0003のみ）と、実表の実スキーマ
- [ ] 退避方法（エクスポート/Time Travel）の可否と保管先
- [ ] `config-console.js` 置換後の bundle 成功と、`console.js` 最新版（`626cc97f…`）での再確認（本書の行番号は評価時点）
- [ ] Access application の route / audience / issuer が `CONSOLE_HOST` と一致していること（`access.js:10-18`、変数名: `ACCESS_ISSUER`, `ACCESS_AUDIENCE`, `CONSOLE_HOST`）
- [ ] 必須 var/secret の存在（名前のみ）: vars `ENVIRONMENT`, `AUDIENCE`, `CONSOLE_HOST`, `ACCESS_ISSUER`, `ACCESS_AUDIENCE`、secret `CSRF_SECRET`（`access.js:45`）、binding `FLEET_DB`。`FLEET_KEK` は Console に持たせない（example の注記）
- [ ] `REALM_EPOCH` の値と `realm_settings` の活性化手順（SUPPORT/DIAGNOSTICS/顧客scope のみ必須）
- [ ] 実D1に `tenants(self)`・`installations(self,self,<env>)`・`admin_memberships`（operator_owner）・`request_limits` の行があること（`docs/release/r1-pr06-deploy.md:48` は初期化済み、`r1-pr06-d1-verification.md:33` は未実施と記載が分かれる。tenants/installations/admin_memberships は 0005 の件数一致 assert 対象）。`request_limits` が無いと `/` は「受付停止」表示、端末受付は 503（`repository.js:79`）
- [ ] 0005 前提: 実D1に trigger/view/index が無いこと、FK 違反が無いこと（assert で失敗する条件）
- [ ] 旧 ingest Worker と 0005 の互換、および旧 Console 版へ戻す場合の互換
- [ ] wrangler の migration 適用の単位（1 ファイル 1 トランザクションか）と失敗時の状態
