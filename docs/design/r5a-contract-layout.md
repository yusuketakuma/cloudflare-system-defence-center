# R5a 機械契約の構成（WIRE）

2026-10-24。状態：**純契約部品・独立レビュー前**。[R5設計](r5-release-updates.md)の §4–§5、§7 手順1を、閉じた記録と純粋な検証関数として固定する。中央API・DB・CAS・製品ownerの接続・実鍵・配布・配備は対象外。

| 所有 | ファイル |
| --- | --- |
| WIRE（本書） | `fleet/releases/contracts.js`、`contracts/releases/release.schema.json`、`contracts/releases/release-vectors.json`、`test/release-contracts.test.js`、本書 |
| SIGNATURE（root） | `fleet/releases/signatures.js`、`contracts/releases/signature-vectors.json`、`test/release-signatures.test.js` |

## 1. WIREとSIGNATUREの境界

- WIRE：記録の形、用途を分けたhash、範囲（scope）の一致、並びと重複の排除、期限の窓、H/I/Fの観測reducer、例外modeの導出、計画と事前条件の束縛。鍵のimportはしない。
- SIGNATURE：SPKIのimportとRSA-3072/65537の健全性、`kid = hex SHA-256(CJSON({e,kty:"RSA",n}))` の照合、`SDC-SIGNED-v1` 改行 purpose 改行 kid 改行 CJSON のenvelope検証、同じpayloadへの2-of-3（root proof配列）、旧Trustとの比較（逐次N+1、tombstoneの単調保持、通常交換でepoch不変・回復ならold+1、affected鍵が旧activeだったこと）、bootstrapの期待digest、失効とcurrent authority。
- WIREはTrustの `kid` を64桁hexの形としてだけ検査し、SPKIとの一致はSIGNATUREで確認する。

## 2. 公開する定数・関数

| export | 内容 |
| --- | --- |
| `RELEASE_PURPOSES` | `['release-root','release-attestation']` |
| `RELEASE_EXPECTED_FIELDS` | `['product','trust_domain','environment','stream_id']` |
| `RELEASE_LIMITS` | payload 8192 / envelope 16384 / root proof 98304 bytes、root鍵3・閾値2、release鍵≤3、revoked≤16、retired≤16、root steps≤32、SPKI≤2048 bytes、Trust寿命≤365日 |
| `RELEASE_POLICY_CEILINGS` | 署名済みpolicyの各値の上限（下表）。値の既定ではない |
| `RELEASE_PREFIXES` | `SDC-RELEASE-{TRUST,CORE,MANIFEST,PLAN,PRECONDITION}-v1` と改行 |
| `hashReleaseTrust/Core/Manifest/Plan/Preconditions(v)` | SHA-256（prefix＋正確なCJSON）の64桁hex |
| `validateReleaseTrust(v,{now,allowExpired=false})` | 型付きclone。`now` 省略時は形だけの検査（鮮度は見ない）。`allowExpired` はbooleanのみ |
| `validateReleaseAttestation(v,{now,trust})` | 型付きclone。`now` 必須。`release_id === hashReleaseCore(core)` を検査 |
| `validateReleaseState(v)` | T/R/H/I/F/J |
| `observeRelease(state,attestation,{trust,existingBinding,now})` | `{state,binding,binding_new,highest_seen_raised,manifest_digest}`。`now` 必須 |
| `deriveReleaseModes(targetSeq,state)` | `select_below_seen`（target<H）、`code_rollback`（target<F） |
| `validateReleasePlan(v,{trust,attestation,state,now})` | 型付きclone。`now` 必須。期限切れ・未来の計画も読取り記録としては有効で、開始可否はblockersで示す |
| `releasePlanBlockers(plan,attestation,trust,state,{now})` | 開始を止める事実の固定コード一覧。`now` 必須。空でも開始の許可ではない |

拒否は `400 RELEASE_INVALID_CONTRACT`、既知の (stream, sequence)、State内のH/I/F同士、Planの対象とH/I/Fで、同じsequenceに別IDがある衝突は `409 RELEASE_CONFLICT`。非同期の検証関数は、呼出側の値（state・plan・trust・existingBinding・attestation）を最初の `await` より前にすべて複製し、途中の変更の影響を受けない。

## 3. 記録の形

- **Trust**：`schema_version`（`sdc.release.trust.v1`）、`product`・`trust_domain`・`environment`・`stream_id`、`root_version`、`previous_trust_digest`（版1はnull）、`root_keys`（ちょうど3つの `{kid,spki}`、kid昇順）、`root_threshold`=2、`release_keys`（1〜3の `{kid,spki,not_before,expires_at}`、kid昇順）、`revoked_release_kids`・`retired_root_kids`（各16以下、昇順・重複なし）、`metadata_epoch`、`issued_at`・`not_before`・`expires_at`、`policy`、`recovery`（nullか回復checkpoint）。1つのkid・SPKIは同時に1つの役割だけで、tombstoneのkidは戻らない。
- **policy**（全項目必須、fallbackなし）：`download_origin`（小文字hostのHTTPS origin。認証情報・port・path・query・fragmentなし）と次の値。上限は今回の設計上の初期値で、実測の保証ではない。

| 項目 | 上限 |
| --- | --- |
| max_attestation_ttl_ms | 24時間 |
| plan_ttl_ms | 30分 |
| preflight_ttl_ms | 5分 |
| max_artifact_bytes | 256 MiB |
| max_unpacked_bytes | 1 GiB |
| max_archive_entries | 50000 |
| download_timeout_ms | 300000 ms |
| max_clock_skew_ms | 1000 ms（0可） |

- **回復checkpoint**：`sdc.release.recovery-checkpoint.v1`、`previous_epoch`、`new_epoch`=previous+1=Trustの `metadata_epoch`、回復先の `release_id`・`manifest_digest`、`reason`（`metadata_forward_attack` / `release_key_compromise`）、`affected_release_kids`（1〜3、昇順。このTrustで失効済みかつactiveでない）、`preserve_bindings`・`preserve_successful_frontier`=true。root版1では使えない。
- **Core**（`sdc.release.core.v1`）：scope4項目、`code_seq`、40桁hexの `commit`、`artifact {format:"git-bundle-v2",object_format:"sha1",sha256,size}`（format/object_formatは固定値、sizeはpolicy上限以下）、`lock_sha256`、`platforms`（`{os,cpu,python:[3,minor]}`、正規順・重複なし）、`minimum_updater`（整数3要素）、`schema {accepts_installed,target,migration,rollback_requires_db_restore}`、`apply {quiesce_required,restart_required}`、`recovery {code_rollback,db_recovery:"separate_approval"}`。URL・path・tag・自由文・hookは置けない。
- **Attestation**（`sdc.release.attestation.v1`）：scope4項目、`metadata_epoch`（Trustと一致）、`core`、`release_id`、`issued_at`・`not_before`・`expires_at`（寿命はpolicy以下）。`manifest_digest` はAttestation全体のhashで、署名bytesを含まない。
- **State**（`sdc.release.state.v1`）：scope、`tenant`・`installation`・`device_id`、R=`realm_epoch`、T=`trust_digest`・`root_version`・`metadata_epoch`、H=`highest_seen`、I=`installed`、F=`highest_installed`（各 `{code_seq,release_id}` かnull）、J=`unresolved`（nullか `{operation_id,plan_sha256,phase:"started"|"unknown"}`）。I≤Fで、Iがあれば F も必須。Hは現在epochの観測なので、回復checkpointの後は過去のFより下やnullになり得る。同じsequenceはH/I/Fのどこでも同じrelease_id。不明を0や1で埋めない。
- **Plan**（`sdc.release.plan.v1`）：`plan_id`、scope、`tenant`・`installation`・`device_id`・`realm_epoch`、T、H/I/F、`release_id`・`manifest_digest`・`target_code_seq`、`preconditions`（現commit、手編集、導入済みlock、空き容量、platform、updater、導入済みschema、backup確認とhash、観測時刻）、`precondition_sha256`、`window`、`canary_stage`（`self_test`/`consented_single`/`customer_batch`）、導出した `modes`、`issued_at`・`expires_at`（寿命はplan_ttl以下、観測からpreflight_ttl以内、Attestation・Trustの期限を超えない）。

## 4. 今回決めた点（レビューで異議を出しやすいように列挙）

1. TrustはJWKではなく `spki` を持つ（root packetの指定）。kidの導出式は設計どおりJWK `{e,kty,n}` のCJSONで、SIGNATUREがimport後に照合する。
2. artifactは未出荷のv1のCoreへ `{format:"git-bundle-v2",object_format:"sha1",sha256,size}` として固定した（R5W-6）。MCSの事実では現行製品の媒体はGit origin tagのpeeled 40桁hex→fetch後の一致→ff-onlyで、archive・SHA-256 artifact・R5署名は製品に無い。この形式は現行媒体の主張ではなく、R5の固定bytesにdigest/sizeを与え、検査後に既存のGit owner（mcs_updateのupdate→run lock/journal/child）へ渡す中央の登録済み配布形式である。tar・zip・未登録形式、別のobject形式は拒否し、任意のrepo/URL/path/tag/hookは置けない。製品側の受入adapter、bundleの制限付き検査と固定commit照合、私有objectの隔離、署名・hash確認前のprecheck禁止（precheckは候補コードを実行するため）、現ownerへの接続は次工程の必須条件で、今は未実装・更新OFFのまま。中央に新しいinstallerは作らない。
3. 対応表（stream, sequence → release_id）はStateに入れない。呼出側がその版の行を独立に読み、`existingBinding`（無ければnull）として必ず渡す。全履歴はDB側で保持し、件数で切り捨てない。
4. Jは端末ごとの単一の未解決枠として `unresolved` 1件で表す。承認（A）とgrant・owner作用はR5bの契約。
5. `releasePlanBlockers` の固定コード：`BASELINE_MISSING`（I/Fが不明）、`TARGET_NOT_OBSERVED`（現在epochのHが対象版に未到達）、`ALREADY_INSTALLED`、`OUTSIDE_WINDOW`、`PLAN_EXPIRED`、`PREFLIGHT_STALE`（今の時点で事前確認がpolicyより古い）、`HAND_EDITED`、`BACKUP_UNVERIFIED`、`INSUFFICIENT_SPACE`（artifact size＋展開上限を最低限とし、実際の必要量は製品ownerが確認）、`UNSUPPORTED_PLATFORM`、`UPDATER_TOO_OLD`、`SCHEMA_INCOMPATIBLE`、`UNRESOLVED_OPERATION`、`EXCEPTION_APPROVAL_REQUIRED`。
6. 生入力は既存の制限付きCJSON（ASCII・ソート済みkey・安全整数・深さ8）と同じ規則で、BOM・不正UTF-8・重複key・小数/指数表記・安全整数外を拒否する。

## 5. 正負vectorとT-ID

`release-vectors.json` の値はすべて合成（鍵は生成直後に秘密鍵を破棄した公開鍵）。policyの数値は試験入力で製品の既定値ではない。

- 正例8件：Trust版1、通常の鍵交換（版2、旧鍵をtombstoneへ）、回復checkpoint（版3、epoch 2）、最大のTrust（7967 bytes、`payload_bytes` 8192以内）、Attestation、State（対象版42を観測済み）、回復後のState（HがFより下）、Plan（今が保守の時間帯内）。
- 負例36件（各vectorに期待status 400/409。artifactの形式なし・tar・SHA-256 objectの3件を含む）：schema層（schemaとvalidatorの両方が拒否）とsemantic層（schemaは通りvalidatorが拒否）に分けて記録。T42（署名対象・鍵の役割・同定・期限）、T43（取得上限・tag・URL）、T44（計画の変化・digest・mode・鮮度）、T45（H/I/Fの順序）、T46（canary段階）。
- 観測3件（H上昇、既知版の別ID=409、`existingBinding` 未指定=400）と、mode導出4件（target=H・F超、H未満のみ、H/F両方未満、回復でHが下がった後のF未満のみ）。

## 6. 未受入

署名・閾値・旧Trustとの比較（SIGNATURE）、中央の配布API・永続化・CAS、製品owner、実鍵ceremonyと真正なroot配布、MacのOpenSSL検証、実機、配備。合成vectorと純粋関数の成功を、これらの受入に読み替えない。
