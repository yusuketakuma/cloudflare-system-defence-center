# MCS自動更新v3 — P0 棚卸し記録

作成: 2026-11-10 / 実施者: Devin（csdcタブ単独）/ 仕様: `~/dev/csdc-autoupdate-spec/hermes_csdc_autoupdate_devin_v3_1/`（v3.1指示・技術v3.0、SHA256SUMS全件一致確認済み）

## 基準と現行HEAD

| repo | 基準SHA（package指定） | 現行HEAD | 基準との関係 | 開発worktree/branch |
|---|---|---|---|---|
| cloudflare-system-defence-center | `239642c2c25b4a5e01d713e45bc7f680f3a37cda` | main `e3e730f` | 基準は祖先、+28 commit | `/Users/yusuke/workspace/csdc-autoupdate-v3` @ `feat/mcs-autoupdate-v3-central`（`a2aefef` TypeError修正を先行commit） |
| hermes-mcs | `e85763b5addaabee516f6f69b8ea7465f26fe9d8` | `5337981c`（detached） | 基準は祖先、+126 commit | `/Users/yusuke/.mcs-wt/auto-update-v2-20261110` @ `feat/mcs-autoupdate-v3-client` |

- 両repoとも基準SHAへ強制resetしない。main checkout `/Users/yusuke/workspace/csdc` は `AGENTS.md` のユーザー既存変更のみ残し、fleet sourceはHEADへ復帰済み。`/Users/yusuke/.mcs` は稼働checkoutで開発に使わない。
- MCS側worktreeには旧v2資料（`docs/specs/auto-update-v2.md`、`docs/dev-records/auto-update-v2-task-map.md`）が未追跡で残る。v3のW01〜W15分解は本v3 task ID（C0〜C8/M1〜M9/I1〜I7）へ置き換える。

## CSDC側の既存実装（再利用対象・CEN01対応）

- `fleet/releases/`: `contracts.js`（trust/attestation/state/plan/preconditions・hash DAG・blockers）、`signatures.js`（root/attestation PS256検証）、`state.js`、`wire.js`、`apply.js`+`apply-wire.js`+`apply-signatures.js`（v1個別承認apply系）、`registration.js`。v3はこれらを変更せず共存させる。
- `fleet/support/`: `broker.js`（route dispatch）、`operations.js`/`restarts.js`/`configurations.js`/`transfers.js`（4family未解決枠の正本）、`cases.js`/`consent.js`/`receipts.js`/`preview.js`、各 `*-wire.js`/`*-signatures.js`/`*-state.js`/`*-contracts.js`/`*-maintenance.js`。
- `fleet/repository.js`（tenant scoped commit・`db.batch`・request_commits短期guard）、`fleet/tenancy.js`、`fleet/access.js`（Access/MFA）、`fleet/console.js`/`console-ui.js`（CSRF・membership）。
- migrationは `0019_release_apply.sql` まで。v3追加は `0020_mcs_auto_*.sql` 以降の新規fileのみ（既存migration不変）。
- 未解決枠guardは migration `0009_support_operations.sql`・`0013_support_restarts.sql`・`0016_support_transfers.sql`・`0017_support_configurations.sql`・`0019_release_apply.sql` に存在（CEN06の4family＋関連）。
- `integrations/hermes-mcs/` は歴史patch記録。新実装先ではない。
- wrangler設定は `wrangler.example.jsonc`・`fleet/wrangler.web.example.jsonc` の例のみ（実配備設定はrepo外管理）。

## MCS側の既存実装（再利用対象）

- `adapters/sdc/`: `storage.py`（`NAMES`/`LIMITS`にrelease-owner系file登録済み: release-owner.json/.lock、release-owner-activation.json、release-entry.lock、release-bootstrap.json、release-planning.json、release-plan.json、release-change.json、release-successor.json、release-authority.lock）、`release_state.py`、`release_apply_contract.py`、`support_contract.py`、`transport.py`、`contracts/`（v1 schema/vector mirror）。
- `mcs/ops/`: `update_apply.py`、`update_cli.py`（facade `mcs_update.py` 経由）、`mcs_update.py`、`release_apply_owner.py`、`release_apply_checks.py`、`release_owner_source.py`、`sdc_support_signatures.py`（purpose/pins機構）、`update_services.py`。
- `mcs/core/`: `writer_lock.py`、`error_codes.py`（固定エラーコード、v3統合候補）。
- `deployment/sdc-release-owner.json` 存在。v3の `sdc-release-lock.json`/`sdc-update-control.json` は未存在。
- v3新設予定の未存在file: `adapters/sdc/release_auto_contract.py`・`release_auto_state.py`・`release_auto_transport.py`、`mcs/ops/release_auto_bridge.py`・`release_auto_owner.py`、`mcs/core/runtime_entry.py`、`mcs/ops/release_runtime_proof.py`（旧v2案の名前。v3 task mapで再確定）。

## 旧版・試作の所在

- CSDC: `docs/specs/remote-support-v2.1.md`、`docs/specs/bidirectional-support-v2.1.md`（旧support仕様）、`integrations/hermes-mcs/r5b-product/`（p1 patch群・受入記録）。v3 APIは旧v2提案と互換と称さない（SPEC §8）。
- MCS: 上記worktreeのv2文書、`docs/dev-records/auto-update-plan.md`（旧計画）。
- 旧`CODEX_START_HERE.md`・Codex/Claude分担・agmsg送信指示は v3.1 により失効。

## ローカル差分の状態

- csdc main checkout: `AGENTS.md` のみ変更（本task開始前からのユーザー既存差分。内容未確認・保持）。
- csdc開発worktree: `a2aefef`（release契約TypeError→固定4xx、1099/1099・npm check済み）をfeature branchへcommit済み。
- MCS開発worktree: HEAD `5337981c`、未追跡は旧v2文書2件のみ。実装差分なし。
- その他のMCS worktree多数（別タスク用）。本taskは `auto-update-v2-20261110` のみ使用。

## v3で新設が必要な主な対象（P0時点のgap）

- CSDC: `contracts/mcs-auto/v3/`（契約正本）、`fleet/releases/auto/`（contracts/broker/authorization/repository/rollout/health/publication/artifact-store/signatures/admin）、`fleet/migrations/0020+`、`/v3/mcs/releases/*`・`/v3/mcs/publications/*`・`/admin/v3/mcs/*` route、device-slot共通guard、tenant/global slot、publication OIDC、16MiB chunk object store、Console rollout/policy UI。
- MCS: `adapters/sdc/contracts/mcs-auto/v3/`（byte一致mirror）、`release_auto_*` 契約/state/transport、owner v3状態（intent/SPENT/terminal/outbox・容量予約）、bridge/全入口loader/Q、prepare/drain、v3 capability→共通effect、quarantine/activation/generation、recovery世代、health/rollout binding、publisher workflow、tagged lock/source manifest。
- flag: `MCS_AUTO_ENABLED`/`MCS_ROLLOUT_ENABLED`/`MCS_PUBLICATION_ENABLED`/`MCS_AUTO_ENROLLMENT_ENABLED` 全て既定false。

## MCS側P0詳細棚卸し（r41/r47対応・2026-11-11追記）

本書は当初file/reuse候補の一覧に留まり、P0-a〜dの具体的caller/lock/filename対応が不足していた。MCS worktree `docs/dev-records/p0-auto-update-inventory.md` に仕様04 §2の要求どおり詳細版を生成し、r47レビュー指摘（caller非切詰め保存・A→M→O実証・C-FD借用・Store read/write caller対応・D-4記述修正）を反映した。raw grep証拠は`docs/dev-records/p0-auto-update-inventory/`の5 fileへ非切詰め保存。要点:

- **P0-a**: 更新経路の全callerをfile/function/profile/親process/lock/data変更/送信/再起動/借用FDで記録。`mcs_update.py`のsubcommand全種・`mcs_update.sh` cron・`mcs_cli update`→`mcs_upgrade.py`・post-merge子・独立recovery（org.mcs.recovery）を網羅。**`_run_native_release`/`_issue_planning_consent`/`_prepare_native_plan`は全てtest専用dormant**（v1 apply owner機構は実装済みだがproduction未配線）と記録。r49/r50対応で`apply()`wrapper上位3caller（update_cli L192/L195/L212）とfacade re-export、`_call_legacy`/`_legacy_entry`による**標準入口の外側G(SH) gate**（`cmd_check`/`rollback`/`recover_interrupted`/`reinstall_done`/`apply`が全てG(SH)保持下で動作 — pipeline内部のU→Rのみではない）、post-merge子のpass_fds構成（固定本数でなく`_inherited_fds`が全active lifetime_fds+extraをdup — 標準経路も実質G+U+R継承）を実測記録。
- **P0-b**: `writer_lock.py`全API（acquire_run_lock/unlocked_transport/wait_run_lock/writer_blocked/updater_state/code_stamp/RunLockLost）と37 fileのcaller分類、SQLite境界（ledger.py+30+接続元）、通知sender（notify spool 9 dir+具体file名）、課金admission（llm_admission）、OCR、backup/offsite（update marker skip実装済）、手動CLI全command、profile別（hermes/standalone/lineworks）runtime一覧。extract-drainerは**3 worker**（固定2ではない）と明記。
- **P0-c**: `config_edit._edit_lock`の実配置を`mcs/ops/setup/config_edit.py`へ解決（`mcs/ops/config_edit.py`は不存在）。同一`config.json.edit.lock`への第2取得経路として`mcs/core/provider_settings.py`の`_edit_lock_at`/`_verify_lock`を記録し、**`config_edit.apply`→`provider_settings.commit_locked(lock_fd=)`のFD借用関係**（再取得しない）を明記。**2つのstore rootに跨るlock DAG**を記録: monitor=`~/.mcs-security`、control=`~/.mcs-release-control/<sha256(runtime_home)>`。実測で**A→M→Oを同一process内で実証**（`_issue_planning_consent` L147/153/162、`_prepare_native_plan` L479/522 — `control.release_authority_lock()`+`monitor.lock()`(tick.lock) nest内で`release_owner_lock()`）。G lockはEX（release owner）/SH+拒否（mcs_upgrade `_open_release_gate`・`release_apply_checks._legacy_scope`）の形態。**標準更新入口は`_call_legacy`/`@_legacy_entry`経由で全て外側G(SH)保持下**（`update_lifecycle_context` L250–268・L305–309 — `cmd_check`/`apply`/`rollback`/`recover_interrupted`/`reinstall_done`が対象、pipeline内部のU→Rのみではない）。family lock順序: support-state→tick、restart-state→tick、support→restart→tick（restart_planning L217）。**Q(`runtime-entry.lock`)は未実装**。C lockとrelease lockの逆順edgeは静的grepで未検出だが、動的caller網羅はM3継続と明記。
- **P0-d**: `storage.py NAMES/LIMITS`全33 nameのfilename表を生成し、Store read/write caller対応を`p0d-store-access.txt`/`p0c-lock-callers.txt`で保存。**`release-owner.json`はv1(`mcs.release-owner.v1`)とv3(`mcs.release-owner.v3`)で同名共有**（control root配下、schema constで判別、v1 fileはparse const不一致で`INVALID`拒否 — `SCHEMA_MISMATCH`はparse成功後の防御check、`UNKNOWN_BASELINE`はmissingのみ）。`release-start-intent.json`/`release-migration-v3.json`はv3新設。notify spool具体file名・recovery `.prev`・data/主要fileを列挙。`deployment/sdc-release-lock.json`欠損は「実profile準備待ち」。
- 未確認項目（v1 apply ownerのproduction trigger、lineworks adapterのrun.lock遵守、実機profile差分、C lock動的交差、nested lock再帰DAG、unlocked_transport×Q整合）は推測で埋めず列挙。

## 未確認・ブロッカー

- 実D1 migration適用・実鍵・実機・実GitHub/Cloudflareは全て未実施（I7・別承認）。
- `03_CONTRACTS.md` のSEM規則・`08_STAGED_ROLLOUT.md` のROL/TX規則はC0で精読してから実装へ入る。
- CSDC `Plans.md` のv3工程登録は本記録と同じcommitで行う。
