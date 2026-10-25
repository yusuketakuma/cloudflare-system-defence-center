# R5b 実D1確認の計画（sdc-fleet-self-test、0019）

2026-10-25。状態：**計画（PREP）。0019の適用・probe実行・D1への書込みは未実施**。ユーザーの直接指示「いまのcloudflare環境で直接テストして良い」、対象の選択「既存 sdc-fleet-self-test を使う」、残りR5bの選択「0019 を self-test D1 で確認」に基づく。対象はこの1 DBだけで、他のDB、既存Worker（`sdc-fleet-ingest`・`sdc-console`）のroute・secret・再配備・停止、実鍵、`RELEASE_APPLY_ENABLED` には触れない。

## 1. 目的

R5b中央（[結果票](../release/r5b-central-results.json) `accepted_local_components_only`）のうち、実D1のエンジンでしか確かめられない2点を確かめる。

1. 0019が実D1に適用できること（0018までの適用済みschemaの上で）。
2. 0019のguardが実エンジンで同じ意味になること：削除禁止、4系統の端末slot共有、apply同士の1端末1枠、identity不変、holdの伝播、`released_prestart` のCHECK。

## 2. preflight（読取りのみ、実施済み）

証跡は `test-results/r5b-real-d1-preflight/`。業務行の中身・秘密値・認証headerは保存していない。

| 項目 | 結果 |
| --- | --- |
| DB | `sdc-fleet-self-test`、uuid `19bfc855-9d32-4f66-b030-1dbfbd4a0e27`（`id_matches:true`、`d1-info.json`） |
| 適用済みmigration | 0001〜0018。未適用は0019の1本だけ（`migrations-list.txt`、`d1-migrations.txt`） |
| schema | 表90・trigger 129・index 188、`release_apply_*` のobjectは0、`foreign_keys=1`、FK違反0（`schema-before-raw.json`） |
| 表件数（観測時点） | 元の13表は `table-counts.json`。R1 self-testのcronで一部が並行して増えるため、全件数の一致は自動要件にしない |
| release・支援の行 | release系・support_cases・4系統のoperationはすべて0件（`release-and-support-rows.txt`） |
| `PRAGMA defer_foreign_keys` | 読取り可（値0、`defer-fk-readable.txt`） |
| 復元点 | Time Travel bookmark `00000394-00000000-0000510f-8ca1ada943edebf9752386b2bff29338`（`time-travel.json`）。復元は自動では実行しない |

| ファイル | SHA-256 |
| --- | --- |
| `fleet/migrations/0019_release_apply.sql` | `3a0c60585242821c90699c975826f69f28c53b702f97bb3b63b0fd3bbc85c9f7` |
| `fleet/deploy/d1-self-test.jsonc` | `a586fd8396c3a10139639a4c9ed3821d3e91e2c514d8748ec467533e43be809e` |

適用の直前にDB IDと上の2つを再計算し、未適用が0019だけであることを `migrations list` で再照合する。一致しなければ適用しない。

## 3. 0019のSQLの性質と既存への影響

| 項目 | 内容 |
| --- | --- |
| 作るもの | `release_apply_*` の11表、partial unique index、triggerだけ。ALTER・DROP・作り直し・行の投入は無い（seedしない） |
| 既存表へのtrigger | `support_cases`（1）、`support_operations`（5）、`support_restart_operations`（5）、`support_config_operations`（4）。どれも端末slot・hold・案件の失効のguardで、現在これらの表は0件 |
| R1が書く表 | 変更なし。devices・device_credentials・enrollments・ingest_receipts・nonces・request_commits・audit_events・admission_usageにtriggerは付かない |
| 戻せないこと | migrationにdownは無い。適用後はschemaを戻さない。問題があっても自動でTime Travel復元はしない（ユーザーの判断） |

手順は `wrangler d1 migrations apply sdc-fleet-self-test --remote -c fleet/deploy/d1-self-test.jsonc`（R5aと同じ経路）。

## 4. 実エンジンでの確認（probe）

probeは `test-results/r5b-real-d1-preflight/probe/`（`probe.mjs`、`wrangler.jsonc`、自己検査3本と出力）。EXECはscratchpadの同じファイルを実行し、実行直前に添付コピーとSHA-256が一致することを照合する。R5aのprobeと同じ構造で、endpointを持たず、呼出し側からSQLを受け取らない固定のbatchだけを流す。

### 4.1 行を残さない仕組み

- 各batchは1つのtransactionで、先頭で `PRAGMA defer_foreign_keys=ON` にして、合成行のFK（support_cases・device_credentials・enrollments）の検査をcommit時まで遅らせる。
- 各batchは必ず意図した失敗で終わる。期待した失敗が出ればそこでrollbackされ、commitに到達しない。万一途中の文が通っても、最後の `SELECT abs(-9223372036854775808)`（integer overflow）でrollbackされる。
- 合成行はtenant `self`、IDはすべて `r5b-d1-probe-` 接頭辞、hashは固定の繰返し値。実データ・実鍵・実端末を使わない。
- 各batchの後と最後に、`release_apply_*` の11表の件数と、支援・再起動の表の接頭辞行の件数を読み、すべて0であることを合格条件に含める。開始前に1つでも0でなければ何も流さない（`PRECONDITION_FAILED`）。

### 4.2 probe（7本、各1回）

| probe | 内容 | 期待 |
| --- | --- | --- |
| q0 | `defer_foreign_keys=ON` の後、FK先の無いplan_reportを1件入れる | 途中で失敗せずSENTINELに到達。`FOREIGN KEY` で落ちたらD1がbatch内の遅延を効かせていないとみなし、`FK_DEFERRAL_UNAVAILABLE` で止めてq1〜q6を流さない（guardの不具合ではなくprobe設計の前提が崩れた扱い。再設計と再実行の可否はrootの判断） |
| q1 | plan_report・authority receipt・proposedのoperationを入れ、同じbatchで `slot_held=1` が見えることをassertし、operationを削除 | `RELEASE_APPLY_RETAINED` |
| q2 | applyが端末slotを持つ間に、同じ端末の `support_restart_operations` を作る | `SUPPORT_DEVICE_UNRESOLVED` |
| q3 | 同じ端末に2つ目のproposedのapplyを作る | partial unique index（`UNIQUE constraint failed: release_apply_operations.tenant_id, release_apply_operations.device_id` に限る） |
| q4 | operationの `release_id` を書き換える | `RELEASE_APPLY_IDENTITY` |
| q5 | grant済み・`failed`・`released_prestart=1`・slot解放済みのoperationにholdを付け、同じ端末の再起動を作る | `RELEASE_APPLY_INTEGRITY_HOLD` |
| q6 | `released_prestart=1` なのに `installed_code_seq` 等が分かっているoperationを作る | `CHECK constraint failed: released_prestart=0 OR …` |

q5は、`released_prestart=1` で5つの事実がすべてnullの行がCHECKを通ること（q6の対照）も兼ねる。

### 4.3 時間の上限と異常時

- 全体の期限120秒、各呼出し60秒上限、期限を過ぎたら次のbatchを送らない（`TIMEOUT:…:before-dispatch`）。proxyの起動60秒、`dispose` 15秒、process全体150秒で強制終了。
- 期待と違う結果、件数が0でない、timeoutのどれかが出たら、そこで止めて後続のprobeを流さない。最後の件数は期限を延ばして必ず読む。
- timeout・最後の件数の読取り失敗・`dispose` 失敗は `inconclusive`、期待違いは `fail`。どちらも**再試行しない**。結果を報告して判断を待つ。
- proxyは `getPlatformProxy` のremote binding（一時的なproxy previewのuploadを伴う）。設定は同梱の `wrangler.jsonc`（R5aの設定の複製で、名前とコメントだけ変更。route・secret・varsは無く、bindingは対象DBの1つだけ）。

### 4.4 ローカル自己検査（実施済み、proxy・network無し）

`test/support.js` の `fleetDatabase()` に0018と0019を載せたnode:sqliteで同じbatchを流した。

| 検査 | 結果 |
| --- | --- |
| `selfcheck.mjs` | 7本すべて期待どおり、各回とfinalの件数0、`verdict:pass`（`selfcheck.out`） |
| `selfcheck-timeout.mjs` | 期限切れでbatchを1つも送らず、finalの件数は読め、`verdict:inconclusive`（`selfcheck-timeout.out`） |
| `selfcheck-nodefer.mjs` | `defer_foreign_keys` を無効にした場合、q0だけを送って `FK_DEFERRAL_UNAVAILABLE` で止まり、件数は0（`selfcheck-nodefer.out`） |

D1がbatch内で `defer_foreign_keys` を効かせるかだけはローカルで確かめられないため、q0が最初にそれを判定する。node:sqliteとD1のエラー文の違い（接頭辞やcauseの包み方）は、分類で `message` と `cause.message` の両方を見ることで吸収する。それでも分類できない場合は `OTHER:` として `fail` になり、再試行しない。

## 5. 実行の順序（EXEC段階、PREP-REVIEW後）

1. heavy slotを取得する。DB ID・2つのSHA-256・probe一式のSHA-256・未適用が0019だけであることを再照合し、Time Travel bookmarkを取り直す（復元点は適用直前のもの）。
2. `migrations apply` を1回行う。適用後に `migrations list`、表・trigger・indexの件数、`release_apply_*` の11表の作成を保存する。
3. probeを1回行う（§4.3）。結果のJSON、各probeの `post`、`final`、`dispose` の成否を保存する。
4. 適用後の表件数と、`release_apply_*` が0件であることを読取りで記録する。
5. slotを解放する。結果を `docs/release/r5b-real-d1-results.json` と `test-results/r5b-real-d1/` に記録する（所有はrootの登録に従う）。

## 6. 範囲外

Workerの再配備と動作確認、Access、実鍵、`RELEASE_APPLY_ENABLED=true`、製品updaterとの接続、hold解除の手順、他のDB。R1 self-test Workerが0019の上で動くかの確認は、今回の受入に含めない。
