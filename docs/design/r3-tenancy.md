# R3: 顧客分離と監視契約

2026-10-23。対象は [v2.0 第19章](../specs/implementation-v2.0.md) の顧客監視。中央とMCS Connectorは [ADR-0002](../decisions/0002-repository-separation.md) の別リポジトリで実装する。既存テストの開発継続受入は [ADR-0003](../decisions/0003-user-test-acceptance.md)、今回の境界判断は [ADR-0004](../decisions/0004-customer-boundaries.md) を参照する。

## 現在権限をデータ取得・保存の条件にする

[tenancy.js](../../fleet/tenancy.js) は `tenant / installation / environment` と必要に応じて `device` を認可へ束縛する。

- 端末の所属はclaim時に登録tokenのhash、以後はdevice/keyと登録台帳から解決する。bodyのtenantを採用しない。HMAC検証後も、[repository](../../fleet/repository.js) の同一受付CASで現在のdevice/credential、policy epoch、realm、期限、nonceを再確認する。
- 管理者はAccess JWTの署名・issuer・audience・時刻を確認した上で、現在のmembershipと期限付きgrantを使う。顧客roleは `tenant_admin / support_operator / auditor`。roleだけでは権限を得ず、permission、対象installation/device、environment、policy/realm epochが一致するgrantも必要となる。
- [顧客Console](../../fleet/console.js) の `/tenants/{tenant}/{installation}/` では、一覧・詳細・構成・監査・exportのデータを返すSELECT自体に現在grantを含める。更新も同じguardを受付CASへ含める。事前のmembership確認だけを保存許可にしない。
- 接続先一覧 `/tenants`（`/tenants/-/{page}`、`CUSTOMER_ENABLED` 必須・GETのみ）は、検証済みidentityが現在 `fleet.read` を持つ接続先だけを並べる。候補の列挙は、現在のmembership・契約（policy epoch）・realm epoch・grantを同じSQLで確かめ、全ページを通して重い順に並べるためだけに使い（重さはそのgrantが届く端末だけから数える）、接続先ごとに上と同じguardで端末を読み、同じ閲覧監査（`CONSOLE_VIEWED`、resourceは `/tenants/{tenant}/{installation}/summary`）のcommitを通ったものだけを表示する。commitでは読んだ端末すべてのgrantを再検査する（`adminReadGuard`。顧客の端末一覧も同じ）。1画面は48接続先まで。配備版の分布はこのとき読んだ端末の報告から、閲覧期限は候補の列挙で得た自分自身のgrantの期限から出す。
- 全顧客の稼働（[ADR-0017](../decisions/0017-fleet-health-permission.md)）: 自社の `operator_owner` が `tenant_id='self'` の期限付きgrant `fleet.health.read`（migration 0041）を持つ場合、接続先一覧は契約が有効な全顧客の接続先を出す。[`fleetHealthGuard`](../../fleet/tenancy.js) を含めた1回のSELECTで、端末の登録状態・最終接続・観測と時計の状態・プロセス・配備版と実行中の版・直近24時間の途切れ回数だけを読み、端末ID・別名・構成・監査は読まない。閲覧監査 `FLEET_HEALTH_VIEWED` のcommitで同じguardを再検査し、自社へ毎回、各顧客へは接続先ごとに（resourceは `/tenants/{tenant}/{installation}/health`）同じ担当者につき1時間に1行残す。このgrantは `fleet.read` を含まず、顧客の画面と更新操作は接続先ごとのgrantが要る。1画面は500接続先、端末行は5000件まで。grantがなければ上の読み方へ進む。grantは自社Consoleの `/access` で、自社の `operator_owner` が自分自身に期限付き（最長30日）で発行・失効する（`POST /admin/v1/access/health-grants`、`…/revoke`。自社scopeだけで、顧客scopeの同じ経路は拒否する）。
- 顧客Consoleの未許可と対象不在は固定の `SCOPE_DENIED` へ収束する。応答はno-store、HTMLはescapeする。後続のcache・通知・download・R2 bucket・操作承認にも同じscopeを要求し、未実装経路を分離済みとは数えない。

`operator_owner` は従来のselfだけを管理する。初期化前のself互換経路は `realm_settings.initialized=0` の場合に限定する。realm初期化後に設定を消して旧self認可へ戻すことはできない。

## 顧客資格情報はKeychainだけに保存する

製品側の `adapters/sdc/keychain.py` は固定serviceとローカル生成UUIDv4のaccountだけを扱う。system frameworkは初回操作まで読み込まず、対話を禁止して固定エラーへ分類する。`storage.py` は0700の新しい私有rootと0600の `credential-store.json` を検証し、顧客credentialの読取・更新・削除をそのKeychain項目だけへ送る。

`mcs connect --customer` の既定rootは `~/.mcs-security-customer`。既存credentialやself状態を自動移行・削除しない。marker不正、customer状態に対するmarker欠落、Keychainのlocked/unavailable時は平文へfallbackしない。最初の鍵を保存できる前にclaimせず、通常tickは鍵を読める前に状態を進めない。明示disconnectのローカル停止は中央確認と分離する。

独立確認で見つかったmarker単独コピーの誤採用を防ぐため、未配備のmarkerを`sdc.credential-store.v2`へ固定する。`root_fingerprint`は安全に開いたrootの絶対path・uid・device・inode、`endpoint_hash`は承認済みorigin/audience/environmentの正規JSONに束縛する。各アクセスで一致を確認してからKeychainを呼ぶ。コピー、移設、endpoint変更、旧v1を自動移行せず、元markerと鍵を残して拒否する。同一UIDが任意の私有ファイルを書換可能な攻撃に対するOSの権限境界とは説明しない。

未登録時はこのrootと接続先に束縛したaccountへ初回鍵を保存し、claimの応答でserver発行device/key IDを受ける。登録後は既存credential/stateのkey ID照合と、中央のdevice/key/environment/realm台帳で検証する。markerへ登録stateを二重保存する新しい分散更新を作らず、鍵交換も同じaccountと既存receipt経路を使う。

customer claimだけに `credential_storage: "keychain"` を付け、status/confirmで `sdc-customer-monitoring-v1` と `version-process-status-only` を照合する。中央はこの自己申告をKeychainの実機証明として扱わない。既存selfのwireは維持する。接続後は既存サービス管理が記録する `cfg.sdc.state_root` を確認・停止・鍵交換・tickで共有する。

## 契約・上限・復元

`tenant_contracts` は同意範囲/期間、管理者、保守窓、通知、事故連絡、停止、返却削除、backupの参照と料金上限を保持する。active条件をDB制約でも検査し、同意期限切れや停止中の通常読取・受付を拒否する。PHIや自由な説明文を契約参照へ入れない。

| 条件 | 動作 |
| --- | --- |
| 顧客経路 | `CUSTOMER_ENABLED="true"`、DB外で管理する `REALM_EPOCH`、一致する初期化済み・非quarantine realm、現在契約/grantが必要 |
| global quota | [0006](../../fleet/migrations/0006_lifecycle.sql) は `global_request_limits` を空で作る。承認した正のday/month値を明示設定するまで、対象のmetered受付は503。inventoryと情報源取得もglobal枠を共有し、専用のheartbeat枠を消費しない。上限到達は429 |
| 安全処理 | 通常受付のdevice/tenant/global counterを同一batchで更新する。失効・停止・解除の安全処理をmetered受付と分ける。request上限は請求額の保証ではない |
| DB復元 | 先に外部epochを更新し、信頼した運用側から `quarantineRealm` を実行する。公開HTTPへ復元操作を追加しない |

[retention.js](../../fleet/retention.js) の復元処理は、approval ID/hashをreceiptへ束縛してrealmをquarantineへ移す。同一batchでdeviceを停止、credential/grantを失効、inventoryを無効化し、既存解除は `reconcile_only` にする。再承認前に通常処理を再開せず、復元した古い許可を有効化しない。運用者が隔離手順を省いた復元まで自動安全とは保証しない。

保持・停止helperは `stopping → retention → deleted` と、独立した解除receiptを持つ。ADD終端とauthoritativeな完全取得による不存在証拠がそろうまで、保持後の破棄へ進めない。dispatch開始後の不明な解除は盲目的に再送しない。初期保持は状態遷移/構成履歴30日、監査180日（self90日）、解決finding180日。最新構成と最後の完全構成、未解決finding、失効の最小識別子/epochを残す。診断7日はR4の保存先が未実装のため残件。helperの呼出元・定期実行・一括試験の統合は別に追跡する。

## migrationと検証の限界

[0005](../../fleet/migrations/0005_tenancy.sql) は外側transactionを前提に、`foreign_keys=ON` のASSERTと `defer_foreign_keys` を使う。想定外のtrigger/view、再構築対象の追加index、非NO ACTION参照、既存FK違反があれば中止する。再構築する3表は退避後に復元し、行数と全列の双方向EXCEPTで全行保存をASSERTする。最後にも全DBのFK整合を検査する。FK無効化、canary一行だけの保存確認、旧migrationの書換えは行わない。

合成試験の対象は [tenancy](../../test/tenancy.test.js)、[retention](../../test/retention.test.js)、製品側のKeychain/customer adapter・CLI。実行結果は親担当の固定候補・結果票で管理する。この文書作成では試験やmigrationを実行していない。

Oracleの一般的な助言とローカルSQLiteの合成結果は、実D1のtransaction/PRAGMA挙動を確認した証拠ではない。**実D1へのR3 migration、実Keychainのlock・再起動・ユーザー切替・移行、顧客有効化は未実施**。共有D1を物理隔離とは説明しない。
