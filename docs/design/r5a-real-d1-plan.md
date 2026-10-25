# R5a 実D1確認の計画（sdc-fleet-self-test）

2026-10-25。状態：**計画（PREP、所見D1P-1〜4とTIMEOUTの所見を反映）。migration適用・probe実行・D1への書込みは未実施**。同タブユーザーの直接指示「いまのcloudflare環境で直接テストして良い」と、対象の選択「既存 sdc-fleet-self-test を使う」に基づく。対象はこの1 DBだけで、同じアカウントの他の7 DB、既存Worker（`sdc-fleet-ingest`・`sdc-console`）のroute・secret・再配備・停止には触れない。

## 1. 目的

R5a中央の未受入4点を、実D1のエンジンで確かめる（[結果票](../release/r5a-central-results.json) `not_accepted`）。

1. 0018の適用（と、その前提になる0004〜0017の適用）。
2. 32段の採用batch（64 write、bind値の合計約3.2MB）がD1の上限内で1つのtransactionとして動くこと。
3. 各文のbind数が実エンジンの上限（100）以内であること。
4. packed json_each guard（`currentIs` / `freshUntil`）の相関副問合せが実エンジンで同じ意味になること。

## 2. preflight（読取りのみ、実施済み）

証跡は `test-results/r5a-real-d1-preflight/`。業務行の中身・秘密値・認証headerは保存していない。

| 項目 | 結果 |
| --- | --- |
| DB | `sdc-fleet-self-test`、uuid `19bfc855-9d32-4f66-b030-1dbfbd4a0e27`（`id_matches:true`）、APAC、13表（`d1-info.json`） |
| wrangler | 4.151.3（global install、`wrangler-version.txt`） |
| 適用済みmigration | 0001〜0003の3本。未適用は0004〜0018の15本（`migrations-list-before.txt`） |
| 0005の前提 | `foreign_keys=1`、FK違反0、trigger・view 0（`pragmas.json`） |
| 表件数（観測時点） | admin_memberships 1、admission_usage 9、audit_events 64、d1_migrations 3、device_credentials 1、devices 1、enrollments 1、ingest_receipts 274、installations 1、nonces 2、request_commits 282、request_limits 1、tenants 1（`table-counts-before.json`）。R1 self-testのcron（10分ごと）で一部は並行して増えるため、全件数の一致は自動要件にしない |
| `self` tenant | 1件あり。global limit表は未作成（0005以降で作成） |
| 復元点 | Time Travel bookmark `00000370-00000000-0000510f-f2ee216342fc5b75ae46abe186726cee`（`time-travel-before.json`）。復元は自動では実行しない |

## 3. 0004〜0018のSQLの性質と既存R1への影響

| 項目 | 内容 |
| --- | --- |
| 作り直し | 0005だけが `tenants` / `installations` / `admin_memberships` を一時表へ複製→DROP→再作成→戻し、件数と内容の一致をCHECK表 `_sdc_0005_assert(ok=1)` でassertする。前提（foreign_keys ON、trigger/viewなし、FK違反なし）が崩れていれば、この1本が失敗する |
| 列の追加 | R1が書く表への変更は、null可の列追加3つだけ（`device_credentials.realm_epoch`、`enrollments.realm_epoch`、`devices.last_state_hash`）。0005の `UPDATE vulnerability_findings` は0004で作る表が対象 |
| triggerの追加 | 0009以降のtriggerは支援・release系の新しい表だけが対象。R1が書く表（devices・device_credentials・enrollments・ingest_receipts・nonces・request_commits・audit_events・admission_usage）にtriggerは付かない |
| R1 Workerへの影響 | 古いR1のコードが使う列は残るので、ingest/consoleは動き続ける見込み。ただし実際に確かめたわけではない。新しいschemaとの組合せは未受入で、壊れた場合も再配備・停止はしない（ユーザーが承知の選択） |
| 戻せないこと | migrationにdownは無い。適用後はschemaを戻さない |

適用の手順は `wrangler d1 migrations apply sdc-fleet-self-test --remote -c fleet/deploy/d1-self-test.jsonc`（wrangler 4.151.3）。各ファイルのSHA-256は次のとおり。適用の直前に再計算して一致を確かめる。

| ファイル | SHA-256 |
| --- | --- |
| `fleet/migrations/0004_inventory.sql` | `0f4bf1d3ef38767cecc5f279bb81c9baeb85a9fd7cde4415ab11e8b74367f832` |
| `fleet/migrations/0005_tenancy.sql` | `59f8fd44e0f197e28b6f19a58edbb700f2c883fd79f1b86e1678fac35ff2a3d4` |
| `fleet/migrations/0006_lifecycle.sql` | `bdd37c3badb2373941112a1fb6acf03636297b3d6203b0af5f659eae0ab9fc79` |
| `fleet/migrations/0007_notifications.sql` | `9a6d6aa9078caa158d6d871b3097dfc267d9dca8f382545d5364c83e1facd488` |
| `fleet/migrations/0008_support_cases.sql` | `45b2c752dfb9690b62fb6d661b026236bf94f94a7fa402b821297c6fc4ed099b` |
| `fleet/migrations/0009_support_operations.sql` | `557ac07523993f20f71744fb00a5df1723f4c6fef26beb4834edc7fe9f30263e` |
| `fleet/migrations/0010_support_previews.sql` | `fd30709c9c959308826d736a940965f4f23a55b2551b9b8ada34e076da27e4fe` |
| `fleet/migrations/0011_support_local_consents.sql` | `62f6d13643513bab9caeabf1f4aab62b76a83a8f7e25be900aff60be1d17c2e8` |
| `fleet/migrations/0012_web_observer.sql` | `c91d762ecfc47bbc089d5dcf88dc25ea5ce71bca45e29e4dcd702658fa9f1244` |
| `fleet/migrations/0013_support_restarts.sql` | `8beb0da1796d5d9a56b8c920396faf30f3b924dcbcb2f101ef821432a914555b` |
| `fleet/migrations/0014_provision.sql` | `0df8dea6a78561bd43f4ec95c69719ef95235bad3211385a19c8109c0bf946fe` |
| `fleet/migrations/0015_diagnostic_events.sql` | `1fb1f467688463104226959eb9960c1e99e3b190f2697e5b9be0a7d413107634` |
| `fleet/migrations/0016_support_transfers.sql` | `168d7190f4666bc9d62267cec580f9e3fa0734e5814687ec8c170481a1e96f4a` |
| `fleet/migrations/0017_support_configurations.sql` | `68daf4ee0cf962629a43a4239c0e5b8b95666ff1b573c48f28194ffca6946fa5` |
| `fleet/migrations/0018_releases.sql` | `c9b773b5663b0738dbe44521b8424720c761fdf708daf41b2b7598e14a1ae5f2` |
| `fleet/deploy/d1-self-test.jsonc` | `a586fd8396c3a10139639a4c9ed3821d3e91e2c514d8748ec467533e43be809e` |

**停止と再試行**：wranglerはファイルごとに適用し、失敗したファイルで止まる。失敗または応答不明のときは再試行せず、まず `d1 migrations list --remote` と対象表の `sqlite_master` を読み、どこまで適用されたかを確かめてからrootへ報告する。0005のassert失敗は前提の崩れなので、原因が分かるまで止める。復元・resetは自動で行わない。

## 4. 実エンジンでの確認（probe）

**置き場所と形**：scratchpadの次のファイル。repoには追加しない。初回のprobe（`a666da74…`）はPREP-REVIEWの所見D1P-1〜4で、次の版（`1ddf8bbe…`）はTIMEOUT-REVIEWの所見で置き換えた。

| ファイル | SHA-256 | 役割 |
| --- | --- | --- |
| `…/scratchpad/r5a-d1-probe/probe.mjs` | `6d7ebbe06cf7da2a7c5ee297db87c4719ffda0ccbb07327c3f7e60289e2675cc` | 実D1へのprobe（`runProbes` / `verdict` をexportし、直接実行時だけproxyを開く） |
| `…/scratchpad/r5a-d1-probe/wrangler.jsonc` | `75c4a6e101f3f3a8fbf9402f03aa4d68e719d7c7eb2b325a8589db82ebdf205b` | 対象D1だけを `remote:true` で持つ設定 |
| `…/scratchpad/r5a-d1-probe/selfcheck.mjs` | `54ab03823d6bf0af9f5ab8bdc335f02c626376182010b7f8e02951cce28c54e1` | proxyを使わないローカル自己確認（node:sqlite、P4の形とbind数） |
| `…/scratchpad/r5a-d1-probe/selfcheck-timeout.mjs` | `a23266916b44c6499bada137f8e2145f480e5c1e85ca4b153867eaffd4cd398c` | proxyを使わない停止の自己確認（通常・遅いbatch・予期しない成功） |

probeはNodeのscriptで、wranglerの `getPlatformProxy` から対象D1だけを `remote:true` のbindingとして取得する。HTTP endpointは作らず、任意のSQLやbindingも受け付けない。repoの `FleetRepository.commit`・`trustSteps`・`attestationWrites`・`currentIs`・`freshUntil`・`selectionIs`・`packed` をそのまま呼び、実装と同じSQLを実際のD1 binding（`db.batch`）で流す。

**外部への送信**：導入済みwrangler 4.151.3の `getPlatformProxy` は、remote bindingを既定で有効にし、remote proxyのsessionを開始する。このとき、wranglerは一時的なproxy用のWorkerをCloudflareへuploadし、previewとして実行する。これは配備ではなく、route・secret・varsは持たず、終了時に `proxy.dispose()` で閉じる。「Cloudflareへの送信が0」とは書かない。送るのは合成のTrust値・合成のattestation行と、固定の詰め物文字列（`A` の繰返し）だけである。実行時に、これ以上の資源の作成や範囲の広がりが見えたら、開始前に止める。

**データを残さない方法**：0018の4表は削除禁止のtriggerを持つので、行を入れてから消すことはできない。triggerを外したり緩めたりもしない。そこで、各write batchの末尾に次の3文を足し、batch全体を意図したエラーで必ずrollbackさせる。

1. `ASSERT`：期待する状態を1つの式で確かめ、外れていれば `json('r5a-probe-assert')` で失敗する（`malformed JSON` = 確認の失敗）。
2. `DELETE FROM release_trust_versions`（合成scopeだけ）：行があれば削除禁止triggerが `RELEASE_IMMUTABLE` で止める。
3. `SENTINEL`：`abs(-9223372036854775808)` の `integer overflow`。2で止まらなかった場合だけここに来る。

エラーの文言から、どこで止まったかを判別する。「batchが失敗した」だけでは成功にしない。各probeの後に、4表と `request_commits` / `audit_events` のprobe用ID（`r5a-d1-probe-` で始まる）が0件であることを読み取りで確かめ、probeごとの `post` として残す。

| probe | 内容 | 期待する停止 |
| --- | --- | --- |
| P1 32段 | bootstrapから32版（64 write、proofは各98000 bytes、bind値の合計約3.2MB）を、`currentIs(null)`＋`freshUntil` のpacked guardで `repo.commit` に通す。ASSERTでhead=v32、32行、新headへのpacked `currentIs`（json_each）、commit行の存在を確かめる | `RELEASE_IMMUTABLE` |
| P2 偽のguard | 存在しないheadへの `currentIs` で1段を書こうとする。ASSERTで何も書かれていないことを確かめる | DELETEが0行なのでSENTINELの `integer overflow` |
| P3 順序trigger | v1なしでv2を入れる | `RELEASE_TRUST_SEQUENCE`（先に入れたcommit行もrollback） |
| P4 selectionIs | 同じbatchでv1・binding 1件・attestation 2件（期限内の `a…` と期限切れの `b…`）を入れ、実際の `selectionIs(S,head,0,m)` をpacked json_eachへ通す。ASSERTで、`a…` は一致・`b…` は不一致・`null` は不一致を確かめる。SQLの形だけの合成行で、署名の検証ではない | `RELEASE_IMMUTABLE` |

**bind数の計測**：probeは `repo.commit` に渡すdbを薄く包み、`prepare(...).bind(...)` の時点で、実際に束縛した値の数とbytesを文ごとに記録する。`$COMMIT` / `$TIME` の展開で増えるtenant・request IDの分も含む。末尾の3文も数える。記録するのは、data write数（`data_writes`）と、request_commits・audit・最後のSELECT・末尾3文を含むbatch全体の文の数（`batch_statements`）を分けた値、1文の最大bind数（`max_binds`）、bind値の合計bytes、SQL文の最大bytes。100bindの上限はこの実測値で判定する。ローカルの自己確認（node:sqlite、proxyなし）では、P4と同じ形のbatchで最大22 bind・7文、selectionの結果は期待どおりだった（`test-results/r5a-real-d1-preflight/local-selfcheck.json`）。

**時間の上限と終了**：

- 全体の予算は120秒。`getPlatformProxy` の開始は最大60秒で打ち切る。D1へのすべての要求（読取り・batch）は、**送る前に**予算の残りを確かめ、残りが無ければ送らずに `TIMEOUT` とする。送った後は、予算の残り（1回最大60秒）だけ待つ。待ちを打ち切っても、送った要求がD1側で取り消されたとは扱わない。
- 次のどれかが起きたら、その時点で**後続のwriteを一切送らず**、最後の読取りと終了へ進む：`TIMEOUT`、期待と違う停止（予期しない `COMMITTED` を含む）、probe後の件数の読取りの失敗、件数が0でない。
- `TIMEOUT` が一度でも起きたら、判定は常に `inconclusive` で、自動では再試行しない。`TIMEOUT` の後はそのprobeの件数の読取りも行わず（`SKIPPED_AFTER_TIMEOUT`）、最後の読取りだけを行う。
- 最後の件数の読取りはwriteを含まないので、予算の後でも20秒だけ許す。続けて `proxy.dispose()`（最大15秒）を試し、それぞれの成否を記録する。
- 予算の30秒後（150秒）に、それまでの結果を `inconclusive` として出力し、processを強制終了する。
- 実行はBashの `run_in_background` で `node probe.mjs` を1回起動し、出力をファイルへ保存する。起動前と終了後に、この実行が起動したworkerdのprocessが残っていないかを確かめる。残っていれば、そのPIDだけを報告する（他のprocessには触れない）。
- この停止の規則は、ネットワークを使わない自己確認で確かめた（`test-results/r5a-real-d1-preflight/local-selfcheck-timeout.json`）。通常の流れでは4 probeが期待どおりに止まり（最大22 bind）、batchを4回送った。batchが期限を超えて遅い場合は、1回目を送った後に `TIMEOUT` で止まり、2回目以降は送らず `inconclusive` になった。batchが予期せず成功した場合は、1回目の後で止まり `fail` になった。

**合否**：次をすべて満たすときだけ `pass` とする。4つのprobeがそれぞれ期待どおりに停止し、事後の件数が0。最後の件数の読取りが成功して0。`dispose` が成功。全文の実測bindが100以下。`TIMEOUT`、最後の読取りの失敗、`dispose` の失敗は `inconclusive`、それ以外の不一致は `fail` とする。P1でD1がbatchの大きさを理由に拒否した場合は、それ自体が実エンジンの上限を示す結果として記録し、上限を回避する変更は別に判断する。

**資源の上限**：probeは1回だけ実行する（write batch 4つ、読取り約10回）。

**preflightから外した前提**：`globalLimits:false` で実行するため、global quotaの式は今回のbatchに入らない（実Consoleでは入る）。管理者の認可は合成の `guard:'1=1'` で、Access JWT・CSRF・membershipの経路は通さない。確かめるのはSQLとbatchの層だけである。

## 5. 実行の順序（REAL-D1段階、PREP-REVIEW後）

1. heavy slotを取得する。適用直前に、DB IDと15ファイルのSHA-256を再照合する。
2. `migrations apply` を1回行う。適用後に `migrations list` と表の一覧を保存する。
3. probeを1回行う（§4の時間の上限・合否）。結果のJSON・各probeの `post`・`final`・`dispose` の成否を別々に保存する。
4. 適用後の表件数と、0018の4表が0件であることを読み取りで記録する。
5. slotを解放する。結果を `docs/release/r5a-real-d1-results.json` と `test-results/r5a-real-d1/` に記録する（所有はrootの登録に従う）。

## 6. 範囲外

R5bの0019、Workerの再配備と動作確認、Access、実鍵、`RELEASE_ENABLED=true`、他のDB。R1 self-test Workerが新しいschemaで実際に動くかの確認は、今回の受入に含めない。

## 7. 初回実行の阻害と0005の互換修正

初回の実行（[結果](../release/r5a-real-d1-results.json)）では、0004だけが適用され、0005が `not authorized: SQLITE_AUTH`（7500）で拒否・rollbackされた。0006〜0018は未適用で、probeは実行していない。この記録は残したまま、新しい候補として扱う。

- **原因**：0005の前提assertが `sqlite_master` の全表に `pragma_foreign_key_list(m.name)` を当てており、D1はその内部表 `_cf_KV` に対するpragmaを許可しない。初回の結果票では「相関引数が未対応」と書いたが、これは広すぎた。rootの独立した読取り（`m.name='devices'` に絞ると成功、`_cf_` 以外に絞ると成功）と、こちらの再現で、内部表への走査が拒否されると特定した。
- **修正**：その走査に `AND m.name!='_cf_KV'` を足すだけ（0005の他の文、view・trigger・parent index・FK違反・行の完全保存のassert、foreign_keys ON、rollbackは不変）。`_cf_` 全体は除外しない。利用者の表はすべて今までどおり走査する。
- **確認**（`test-results/r5a-d1-migration-compat/`）：0005は `59f8fd44…` → `c08cf1a8…`。`test/tenancy.test.js` に回帰試験を1件追加し、`_cf_KV` だけが除外され、似た名前の利用者の表（`_cf_kv`・`_cf_KV2`・`cf_KV`・`x_cf_KV`）のCASCADE参照は今までどおり拒否されることを確かめた（対象16/16）。変更前の0005はこの試験で拒否される。Node 24以降のauthorizerで `_cf_KV` へのpragmaを拒否する再現では、変更前は `not authorized`、変更後は成功した（この再現はsandboxのNode 22では動かないため試験には入れていない）。実D1への読取りで、新しい条件式が許可され、FKの行32件・CASCADE 0件・内部表は `_cf_KV` だけであることを確かめた（書込み0）。
- **再実行**：独立レビューと正式一括の検証の後、別の段階（REAL-D1-RETRY）として行う。直前に、新しい0005のhash、`d1_migrations` が0001〜0004であること、pendingがちょうど0005〜0018であること、0019以降が無いことを照合する。
