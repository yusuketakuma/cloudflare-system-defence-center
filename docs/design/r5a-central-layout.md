# R5a 中央：署名済みmetadataの耐久保存と読取り配布の構成

2026-10-25。状態：**設計はroot受入済み（`2ff02fe8…`、`test-results/r5a-central-design/acceptance.json`）。実装（task `CSDC-R5A-CENTRAL-IMPL-20261025`）の反映を §9 に記録し、実装レビュー前**（初版 `007dba5e…` に対するroot指摘 R5C-1〜6 を反映。task `CSDC-R5A-CENTRAL-DESIGN-FIX-20261025`。続いて `16910bf1…` への2点、すなわち32段の鎖による中央の追従と複合FKの参照先を反映。task `CSDC-R5A-CENTRAL-DESIGN-CLARIFY-20261025`）。[R5設計](r5-release-updates.md) §7 手順2の「中央の読取り配布・現在権限」を、[R5a契約構成](r5a-contract-layout.md)の固定部品の上に具体化する。

## 1. 範囲

対象：署名済みTrust（root鎖）とAttestationの**検証後の耐久保存**、同じ版・同じsequenceの**不変性（409）**、現在Trustの**逐次CAS**、端末への**読取り専用の配布**。

対象外：承認A・grant・owner・receipt・適用・canary（R5b）、自由bytesや任意payloadを署名するAPI、artifact本体、製品repo、実鍵・ceremony・真正root配布、実D1、配備、**DB復元後の回復経路**（§2.9）。中央は検証だけを行い、署名秘密を持たない。

**中央は信頼の起点ではない。** 端末は自分の保持する T から逐次N+1だけを検証し、H/I/F を自分の耐久journalで守る（設計 §5）。中央の保存は、配布と不変の記録、二重の拒否のためにある。端末側の検証を省く根拠にはしない。

## 2. 決定事項

1. **端末State（T/R/H/I/F/J）は中央に置かない。** 正本は製品ownerの耐久journal。R5aの中央にはper-device stateのtableを作らない。端末の観測・導入報告はR5bのreceipt契約で別に決める。
2. **登録stream＝導入設定の固定anchor。** env `RELEASE_TRUST_ANCHORS`（JSON配列、最大8件）に `{product,trust_domain,environment,stream_id,trust_sha256}` を置く。`environment` が `env.ENVIRONMENT` と一致する行だけ有効。anchorに無いscopeは `403 RELEASE_SCOPE_DENIED`。release metadataは全tenant共通の公開情報で、tenancyの行には結び付けない。
3. **投入・管理読取りは self tenant の `operator_owner` だけ。** customer tenant の各roleは使えない。
4. **既定OFF。** `RELEASE_ENABLED!=='true'` なら、管理も端末も `403 RELEASE_SCOPE_DENIED`。有効化は、2-of-3 root keyringの実構築と初期rootの真正配布を受け入れた後の別承認とする。OFFであることを「更新の許可がない」以上の意味に読み替えず、ONも更新の許可ではない。
5. **初期Trust（版1）** は `verifyReleaseBootstrap` に anchor の `trust_sha256` を渡す。要求・応答・DBの値から期待digestを取らない。
6. **policy は署名済みTrustから取る。** `RELEASE_POLICY_CEILINGS` を既定値として埋めない。
7. **正本と写し。**

| 記録 | 正本 | 中央が持つもの |
| --- | --- | --- |
| 端末の T・R・H・I・F・J・Bindings | 製品ownerの耐久journal | なし。中央は端末の現在のT/Hを知らない |
| Trustの版の列・現在版 | 中央の `release_trust_*` | 署名済み原本の写し。真正性は root 鍵が担う |
| (stream, seq)→release_id | 端末のBindingsと中央の `release_bindings` | 中央の分は投入の拒否と配布に使う。端末側の検査の代わりにしない |

中央の応答や投入の成功は、導入の成功ではない。I/F を 0 や「導入済み」に初期化せず、未解決の J も解消扱いにしない。報告の無い端末は unknown のままとし、R5aでは表示しない。

8. **認可は既存のguardを再利用する（新しい認可schemaは作らない）。**
   - 管理：self Console の `adminScopeGuard` と `operator_owner` の `identity.guard` を、`repo.commit(..., {admin, globalOnly:true})` の同じbatchに入れる。request_commits は tenant=`self`。署名の正しさとは別に、commitの瞬間の現在権限（membership、JWT期限、CSRF期限）を照合する。
   - realm：`tenantRealmGuard`（`initialized=1 AND quarantine=0 AND realm_epoch=env.REALM_EPOCH`）を、管理と端末の全commitのguardに含める。`REALM_EPOCH` が未設定の legacy self では、flagがONでも拒否する。
   - 端末：`resolveDeviceScope`・`verifyDevice`・diagnostics と同じ `deviceAuth`（active な device と credential、installation・environment の一致、credential の realm）・`repo.commit(..., {auth, metered:true})`（repository は `globalLimits:true`）をそのまま使う。request_commits・nonce・quota は端末の `s.tenant` で記録する。tenantを持たない metadata 表と、認可上のtenantを混同しない。読取りの間隔や quota の値・配分は変えない。
9. **D1の復元後の回復経路は作らない（R5C-2）。** 復元の手順では `quarantineRealm` が `quarantine=1` を立てる（[運用手順](../runbooks/r3-customer-lifecycle.md) 33行）。立った後は、§2.8 のrealm guardにより投入も配布も止まる。quarantine中の再投入は行わない。また `verifyReleaseBootstrap` は版1を現在時刻で検査するため、期限切れの版1からは入れ直せない。そのため、本phaseの通常APIでは回復できない。回復は、別の認証済み回復設計を受け入れるまでholdとする。quarantine や bootstrap の鮮度を緩めて解決しない。中央のbinding表をすべて失った場合、中央だけでは回復できない。その間に別のCoreが来ても、拒否できるのは端末のBindingsだけである（限界）。
10. **中央は `observeRelease` を使わない（R5C-6）。** observeRelease は端末の完全な State を要求するため、中央で T/H/I/F/J の仮の値や null の基線を作ることになる。中央の検査は、`verifyReleaseAttestation` と、独立に読んだ binding 行の `release_id` との一致で足りる。既存の純契約とgoldは変えない。
11. **既存の固定pathの変更は最小にする。** `contracts.js`・`signatures.js`・3つのvector・`test/support.js`・`fleet/repository.js`・`src/security.js` は変えない。`src/security.js` は、`contracts/provision/provision-vectors.json` の `source_sha256` で、認証まわりの wire source として固定されている（§9）。

| 実装で触るファイル | 変更の範囲 |
| --- | --- |
| 新 `fleet/migrations/0018_releases.sql` | §3 |
| 新 `fleet/releases/state.js` | 読取り・候補選択・CASのSQL |
| 新 `fleet/releases/wire.js` | 管理3本・端末2本の handler、anchor・flagの判定 |
| 新 `test/release-state.test.js`、新 `test/release-wire.test.js` | §7 |
| `fleet/console.js` | self Console の POST で、`/admin/v1/releases/` のときだけ `wire.js` の `readReleaseJSON` で読み、その分岐へ委譲する。他の route は従来の `readJSON`（16KiB）のまま（読取り1行の変更と分岐1つ） |
| `fleet/support/broker.js` | `/v2/releases/` を委譲する1分岐（diagnostics と同じ形） |
| `fleet/console.wrangler.example.jsonc`、`fleet/support.wrangler.example.jsonc` | `RELEASE_ENABLED:"false"`、`RELEASE_TRUST_ANCHORS:"[]"` |
| 台帳（matrix・results 等） | VERIFY時の記録 |

## 3. 大きさの上限（R5C-1）

- **管理投入は、`verifyReleaseRootChain` と同じ最大32段の逐次鎖を1要求で受ける。** 本文は `{scope, proofs}` に CSRF を足したもの。`proofs` は1〜32個の proof の配列。各proofは署名部品が受け取る形で、2〜6個の envelope の配列、正規CJSONで `root_proof_bytes`=98304 以下。base64url と hex だけの文字列なので、JSONのescapeでは増えない。中央が版Nで止まっている間に、署名済みの N+1 が既に期限切れになり、N+2 が現在有効という正当な鎖を、既存の検証器の規則（期限切れの中間版は鎖の中だけで使え、最後の版は今有効でなければならない）のまま採用できるようにするためである。
- **`RELEASE_ADMIN_MAX_BODY` = 3147776 bytes**（32×98304＋scope・CSRF・key名の余裕2048）。この上限は `/admin/v1/releases/` の時だけ適用し、他routeの `MAX_BODY`（16384）は広げない。全体の上限に加えて、各proofの98304 bytes以下、scope 各項目の形式、CSRF の形式を個別に検査する。content-type・content-encoding・UTF-8の厳格な復号・`strictJSON`（重複key拒否・深さ8）・BOM拒否（raw先頭の検査）・JWT・CSRF は、既存の16KiBの経路と同じ順で全部行う。本文の深さは「本文→proofs→proof→envelope」で4段。
- **応答**：端末の Trust 読取りは1要求で1版を返し、上限は100352 bytes。attestation の読取りは envelope 1件で、上限は16384 bytesに見出し分の1024を足した値。管理の read は件数を固定（最新の版1件、binding最新10件）し、32768 bytes以下とする。
- **最大の合法fixture**：既存goldの最大proof（62845 bytes、6 envelope）と、gold の「32段（既知の再送を含む）」の鎖を正例とする。読み込みの上限は、3147776 bytesちょうどの本文（形は正しく署名は不正→400）と3147777 bytes（→413）で検査する。98304を超えるproof、33段の鎖は、署名部品の上限で400になる。上限は試験時間の推測で下げない。
- 端末は1版ずつ取得する（最大32回の取得になり、それぞれが既存のquotaを使う）。端末は、取得した中間版を単独で現在のauthorityとして採用しない。最後の current までの鎖を、既存の検証器で検証する。

## 4. DB（`0018_releases.sql`）

scope = `(product, trust_domain, environment, stream_id)`。tenant列は持たない。1要求の変更は、D1 の1 batch（1 transaction）に収める。

| table | 主キー・一意 | 中身 |
| --- | --- | --- |
| `release_trust_versions` | PK(scope, root_version)、UNIQUE(trust_digest)、UNIQUE(scope, trust_digest)（attestations の複合FKの参照先） | `previous_trust_digest`、`metadata_epoch`、`not_before`・`expires_at`、`trust`（CJSON ≤8192）、`proof`（CJSON ≤98304）、`created_at` |
| `release_trust_current` | PK(scope) | `root_version`、`trust_digest`、`metadata_epoch`、`updated_at` |
| `release_bindings` | PK(scope, code_seq) | `release_id`、最初の `metadata_epoch`、`created_at` |
| `release_attestations` | PK(manifest_digest, trust_digest) | scope、`code_seq`、`release_id`、`metadata_epoch`、`signer_kid`、`issued_at`・`not_before`・`expires_at`、`signer_not_before`・`signer_expires_at`、`attestation`（envelope CJSON ≤16384）、`created_at`。FK(scope, code_seq)→bindings、FK(scope, trust_digest)→versions の UNIQUE(scope, trust_digest) |

trigger（R5C-4、実行可能な形に固定する）：

- versions：INSERT は「版1かつ `previous_trust_digest IS NULL`」か「同じscopeの版N−1があり、そのdigestが `previous_trust_digest` と一致する」場合だけ。UPDATE と DELETE は常に拒否する。
- current：INSERT は「行が無く、版1の versions 行を指す」場合だけ。UPDATE は「`NEW.root_version = OLD.root_version+1`」かつ「NEW の `(root_version, trust_digest, metadata_epoch)` が versions の行と一致し、その行の `previous_trust_digest = OLD.trust_digest`」の場合だけ。DELETE は常に拒否する（消して版1から入れ直し、floorを下げることを防ぐ）。
- bindings・attestations：UPDATE と DELETE は常に拒否する。attestations の INSERT は、binding の `release_id` と一致する場合だけ。
- 1要求の batch は、鎖の各段について「versions を1行 INSERT」→「current を INSERT（版1）か N→N+1 の UPDATE」を、段の順に並べる（最大32段で64文）。各UPDATEは上のtriggerの +1 規則をそのまま満たす。どの文で失敗しても、batch全体が rollback する（試験で確認する）。

期限切れ行の掃除はR5aでは行わない。

## 5. 管理（self Console、POST、CSRF必須、`globalOnly:true`）

**共通の原則（R5C-5）。** 再送・既存行・CASに負けた場合も含め、すべての応答は、現在の認可（admin・realm・flag）と鮮度を照合する `repo.commit` を通る。書くものが無い場合も、空の writes で commit する。応答の code は、`adopted`（今回保存した）と `already_current`（今回は書かなかったが、今も現在で有効）を分ける。過去に採用した行があっても、今の鮮度・鍵の条件を満たさなければ成功にしない。

**時刻。** `$NOW` は `unixepoch()*1000`（秒単位）なので、実時刻より最大999ms小さい。期限の条件は `$NOW + 1000 <= expires_at` とし、期限を緩める方向に誤らないようにする。試験は D1 の `clock` を進めて検査する。

- **`/admin/v1/releases/trust/adopt`** `{scope, proofs}`
  1. current が無ければ、先頭のproofを `verifyReleaseBootstrap`（anchorのdigest）で検証して版1とする（bootstrap の鮮度は緩めない）。残りのproofは、版1を trusted として `verifyReleaseRootChain` で検証する。current があれば、その版の `trust` を trusted として `proofs` 全体を `verifyReleaseRootChain` で検証する。期限切れの中間版は鎖の中でだけ使え、最後の版は今有効でなければならない。これは既存の検証器の規則そのままで、中央では緩めも狭めもしない。
  2. 検証に通った各段の payload（各proofの envelope に共通の payload）を、`validateReleaseTrust(…, {allowExpired:true})` の型付きcloneとして取り出し、versions の行にする。最後の版以外の鮮度は、検証器の判定に従う。
  3. commit の guard：admin・realm・flag の現在の条件、current が読んだ `(root_version, trust_digest)`（または行が無い）、**最後の版**の `$NOW+1000 <= expires_at` かつ `not_before <= $NOW + max_clock_skew_ms`。writes は §4 の段ごとの INSERT・UPDATE の列。
  4. 鎖の先頭が current 以下の版（既知の再送）であれば、検証器の既知の再送の規則に従い、同じdigestであることを照合し、その段の文は出さない。保存済みの版と別のpayloadがあれば 409。すべての段が既知で、最後の版が既に current なら、空の writes で commit して `already_current`。guard に負けたら読み直し、最後の版の digest が current なら `already_current`（この判定も同じ guard の commit を通る）。それ以外は 409。
- **`/admin/v1/releases/attestations/adopt`** `{scope, attestation}`
  1. current の `trust` で `verifyReleaseAttestation` を実行する（epoch、release鍵の有効期間、失効、期限）。中央の検査は、これと binding 行の照合だけ（§2.10）。
  2. binding `(scope, code_seq)` を独立に読む。`release_id` が違えば 409。
  3. guard：admin・realm・flag、current の `(root_version, trust_digest)` が検証時と同じ、`$NOW+1000 <= min(attestation.expires_at, signer_expires_at, trust.expires_at)`、binding が無いか同じ `release_id`。writes：binding が無ければ INSERT、`(manifest_digest, trust_digest)` の行が無ければ INSERT。両方あれば空の writes で `already_current`。
  4. Trust が更新された後（同じepochでの鍵の失効・期間の短縮・policyの変更を含む）、古い trust_digest で検証した attestation 行は配布の候補にならない（§6）。配布を続けるには、新しい current のもとで同じ envelope を再投入して検証し直す。
- **`/admin/v1/releases/read`** `{scope}`：現在の版・epoch・binding の件数・最新の10件。これも現在の admin admission を通す commit（空の writes、`globalOnly:true`）で行う。

公開code：既存の `RELEASE_INVALID_CONTRACT`(400)、`RELEASE_CONFLICT`(409)、署名部品の `RELEASE_SIGNATURE_*` を再利用する。新規は `RELEASE_SCOPE_DENIED`(403) と `RELEASE_TRUST_UNAVAILABLE`(503、current が無い) だけ。本文上限の超過は既存の `BODY_TOO_LARGE`(413)。

## 6. 端末の読取り（Support Broker、`/v2/releases/`）

- **`/v2/releases/trust`** `{scope, known_root_version}`：`known_root_version+1` の版1つの proof を返す。端末の版が current 以上なら、`{proof:null}` を返す。古い版は返さない。guard：端末の認可（`deviceAuth`・realm・nonce・quota、§2.8。provision guard は使わない）・flag と、current が読んだ `(root_version, trust_digest)` であること（端末が追いつくまでの途中の版は、current の digest が変わらない限り同じ応答になる）。Trust の版の列は、期限切れの中間版を含めて配る。端末が、期限切れの中間版を含む鎖で追いつけるようにするためである。
- **`/v2/releases/attestations/current`** `{scope}`：配布する候補を一意に決める（R5C-3）。
  - 候補の集合：同じscope、`trust_digest` が current と一致、`$NOW+1000 <= expires_at`、`$NOW+1000 <= signer_expires_at`、`not_before <= $NOW + max_clock_skew_ms`、`signer_not_before <= $NOW`、さらに **current の Trust 自体が `$NOW+1000 <= expires_at` かつ `not_before <= $NOW + max_clock_skew_ms`**。attestation が Trust より長く有効でも、Trust が期限切れになった後は配らない（root指摘 P2）。失効鍵・同epochでのpolicy変更は、trust_digest の一致で除外される（新しいTrustのもとで再検証された行だけが候補になる）。
  - 順序：`code_seq` 降順 → `issued_at` 降順 → `manifest_digest` 昇順。最上位の候補が無効なら、条件を満たす次の候補を返す。1件も無ければ `{attestation:null}`。端末の H は下がらない（観測するのは端末側）。
  - guard には、この選択の副問合せ全体を入れる。「current の digest が読んだ値のまま」かつ「同じ選択を `$NOW` で実行した結果が、返す manifest_digest（または null）と一致」という条件である。読取りから commit までに、時計の進行・Trustの更新・新しいattestationの投入・端末鍵の失効・realmのquarantineが起きた場合は 409 になり、古い値を返さない。

応答には artifact のURLもpathも含めない。端末は返された値を自分の T で再検証し、`observeRelease` で H を上げる。

## 7. 試験（完全合成、新規2ファイル）

既存 `signature-vectors.json` の公開goldだけを使い、試験中にRSA鍵を生成しない。DB は `test/support.js` の `D1`（`node:sqlite` の `DatabaseSync` による実SQLite、`unixepoch` は試験の clock）を使い、試験ファイル側で 0018 を exec する。trigger と CHECK は実際のSQLiteで検査される。D1本番engineとの差は未受入。件数を先に上限にせず、次の行をすべて覆う。

| 攻撃・途中失敗 | 期待 | T-ID |
| --- | --- | --- |
| anchor不一致の版1、自己署名だけの版1、期限切れの版1 | 拒否、保存0 | T42 |
| 版飛ばし、同じ版の別payload、旧側だけ/新側だけの閾値、別kidの同じ鍵 | 署名部品のcode、versions・current不変 | T42 |
| 中央が版N、署名済みのN+1は期限切れ、N+2は今有効（正当な旧新2-of-3の鎖） | 全段を保存し、current=N+2 | T42 |
| 同じ鎖で中間版の署名が不正、最後の版が期限切れ、途中の文で DB 失敗 | 保存0、current=N のまま | T42/T45 |
| 32段の鎖（goldの上限）、33段 | 保存成功、400 | T42 |
| 並行する2つの trust adopt（同じN→N+1、別の候補） | 片方だけ確定、もう片方は409 | T42 |
| batch の途中失敗（最後の文を失敗させる） | 全rollback、versionsの追加0 | T42/T45 |
| current の DELETE、版を飛ばす・digestを変える UPDATE、versions/bindings/attestations の UPDATE・DELETE | SQLite trigger で拒否 | T43/T45 |
| 同じ(stream, seq)への別Core | 409、binding・attestation不変 | T43 |
| 失効鍵・別epoch・別scope・期限切れの attestation | 拒否、binding追加0 | T42 |
| 検証とcommitの間に clock を進め、Trust・attestation・署名鍵の期限を越える | 管理・端末ともに拒否か409 | T42 |
| 同じepochでの Trust 更新（release鍵の失効、policyの短縮） | 古いtrust_digestの行は配布されない。新しいTrustで再投入した行だけが配布される | T42 |
| 同じseqの鮮度の再表明が2件、最上位の候補だけが期限切れ | 決めた順序で1件を選ぶ。null の場合も含めて確認 | T42 |
| 回復checkpoint（epoch+1）の後 | bindingを保持し、新epochの候補だけを配布 | T42/T45 |
| 冪等の再送で、membership が失効・CSRF が期限切れ・realm が quarantine | 403/409。`already_current` にしない | — |
| `RELEASE_ENABLED` OFF、customer tenant_admin、anchor外のscope、legacy self | 403 | — |
| 管理本文 3147776 bytes（400）と 3147777 bytes（413）、最大gold proof（62845 bytes）の正例、BOM・重複key・不正UTF-8・深さ超過 | 期待のcode | T42 |
| 端末読取りで `known_root_version` が current 以上、途中の版の取得 | null、1版ずつ、古い版は返さない | T42 |
| 端末の読取りが quota を超える | 既存の 429 | — |

計画（T44）・適用（T45の実行側）・canary（T46）は製品ownerとR5bの範囲。

## 8. 予算と未受入

- 正式runner（`test/run_sandbox.py`）は wall上限90秒に対し、R5a固定時に83.2秒（試験本体77.1秒、R5aの既存110件で約3.6秒）。余裕は約6.8秒。goldの再利用で1件あたりを軽くするが、§7を覆う件数は実装時に決める。90秒を変えるかどうかは、実装後の計測を根拠にrootが判断し、推測では延長しない。
- 未受入：実D1（0018）、配備、真正root配布と鍵ceremony、DB復元後の回復（§2.9、hold）、端末側の取得と検証の接続（製品owner）、R5b、実機OpenSSL。合成の成功を、これらの受入に読み替えない。

## 9. 実装で確定した点（実装レビューの対象）

- **端末の認可に `provisionDeviceGuard` を使わない（設計受入時の記述からの変更。rootが意図した差分として確認済み）。** この限定は、公開の署名済みmetadataの読取りだけに適用する。action や apply の権限には流用しない。 既存の provision profile は `monitor`・`support`・`restart` だけで、release 用の profile は無い。`support` を流用すると、支援の provision が更新情報の取得条件になってしまう。release 用の profile を足すと provision 契約の変更になり、本段階の範囲を超える。そのため diagnostics の端末routeと同じく、端末鍵・device・credential・realm・nonce・quota の現在の条件で読取りを認可する。読取り専用で、公開の署名済みmetadataだけを返す。採否はrootの実装レビューで判断する。
- **proof の正規化。** 既存の `canonical` は1つの値を16384 bytesまでしか扱わないため、proof は「各 envelope の canonical を `,` で連結して `[...]` で囲む」形で保存し、大きさを測る。署名部品が proof の大きさを数える方法と同じである。
- **管理の現在権限。** self Console が設定する `identity.guard`（`adminScopeGuard` に含まれる `tenantRealmGuard` と、`operator_owner` の membership）と、JWT・CSRF の期限を `repo.commit` の admin guard として使う。監査の actor は `actorRef` の hash。
- **既知の前半の段。** current 以下の版の proof は、payload の digest を保存済みの不変digestと照合して除く。一致しなければ 409。照合していない過去の Trust を trusted には使わない。残りを現在の版から `verifyReleaseRootChain` で検証する。鎖の中の同じ版の再送は、行を増やさない。
- **DB 失敗。** batch の途中で失敗すると全体が rollback し、応答は 503 になる（HttpError 以外の例外）。保存は0。
- **試験。** 新規の2ファイルで14件（`release-state` が5件、`release-wire` が9件）。root の実装レビューの指摘（P2、Trust の期限）と、試験の追補①〜⑤を反映した。
  - 変異試験：guard を一時的に外すと、どれも試験が失敗することを確認した。対象は次の6つで、変異は試験ファイルには残していない。
    - attestation 採用時の鮮度
    - 端末の選択CAS
    - 既知の前半の照合
    - 競合に負けた場合の読み直し
    - 現在の Trust の期間（bind の数を保った変異）
    - commit 時の binding guard
  - commit の時点での membership の失効と CSRF の期限切れを、`beforeBatch` で入口の後に起こし、採用と再送の両方で保存0と403を確認する。端末の credential を commit 直前に失効させると 403 になることも確認する。
  - 配布の選択（SQL層の合成行）：
    - 最上位の候補が無効なとき次の候補へ移る（attestation の期限、署名鍵の期限、not_before、null）。
    - attestation が Trust より長く有効でも、Trust の期限後は配らない。読取りの後、commit の前に Trust が期限切れになると、CAS が偽になる。
    - 同じ epoch で Trust の digest が変わると、古い digest の行は配らない（epoch だけで絞る実装なら失敗する形）。
    - envelope を通した順序は、同じ seq の再表明（`issued_at`）で確認する。
  - 別Coreの既存binding：独立した読取りで見える場合と、読取りから commit の間に書かれた場合の両方で 409、不変。
  - 最大の gold proof（62845 bytes）：maximum_scope・maximum_now とそのanchorで、handler から検証器を経て DB まで保存する。Console の CSRF token は10桁の秒数を前提にしているため、maximum_now では HTTP の入口を通れない。入口の上限は別の試験で確かめている。maximum の head は gold に版1からの鎖が無いため、試験の準備で順序のtriggerを一時的に外して置き、直後に戻す。
  - DB の失敗：最初の UPDATE で失敗する場合、64文の後の文で失敗する場合（SQL層）、全段の後に書く監査行で失敗する場合（route）。いずれも全体を rollback する。
  - 不正な UTF-8 と深さ9の本文：既存の reader が 400 で拒否する。
- **実D1で未確認の点。** 試験用のD1は bind 100件の上限を強制しないため、各文の引数の数を試験で直接数えている。32段の採用は約3 MBの1 batchになるが、D1 の転送上限との関係は未測定である。`json_each` を相関副問合せで使う `packed` guard の挙動が node:sqlite と同じであることも、実engineでは未確認である。
- **共通 reader は固定（VERIFY の初回全体試験で判明）。** 初版の実装では `src/security.js` の `readJSON` に上限の引数を足していた。しかし同ファイルは provision の契約試験（`test/provision-contracts.test.js` の固定hash試験）で `d5f6007b…` に固定されており、正式な全体試験の1回目で1件が失敗した（`test-results/r5a-central-verify/run1-*`）。固定の期待値は変えず、`src/security.js` を変更前の bytes へ完全に戻した。release の route だけは `fleet/releases/wire.js` の `readReleaseJSON` で読む。これは既存 reader と同じ契約（media type、identity encoding、stream 上限と cancel・releaseLock、fatal な UTF-8、strictJSON の深さと重複key）を同じ順で持ち、上限だけが `RELEASE_ADMIN_MAX_BODY` である。BOM は、Console の release 分岐で raw 先頭を検査して拒否する（従来どおり）。
