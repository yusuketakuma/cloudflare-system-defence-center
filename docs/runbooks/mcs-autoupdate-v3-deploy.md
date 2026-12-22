# mcs-autoupdate-v3 の配備と有効化

本書は mcs-autoupdate-v3（CSDC側の自動更新central面）の配備順・必要設定・rollback・有効化前提を固定する。実行許可・実値・実鍵・実resource IDを含まない。対象account・D1・host・資格が確定し、別途承認された後に、その値へ束縛して実行する。

## 対象面と前提

- device面: `POST /v3/mcs/releases/*`（select/metadata/start/status/cancel-prestart/result/health/artifact/consent-preview/consent-confirm/consent-revoke）。端末HMAC認証。
- publication面: `POST /v3/mcs/publications/*`（reserve/object-manifests/objects verify・chunk PUT/finalize/register）。GitHub OIDCのみを認証とし、端末HMAC・Console権限を受け付けない。
- admin面: `POST /admin/v3/mcs/*`（enrollments/policies/rollouts/acceptances等）。既存のadmin認証・CSRFに従う。
- 全auto面は `SUPPORT_ENABLED==='true'` と `RELEASE_ENABLED==='true'` を前提とする。`RELEASE_APPLY_ENABLED` では代替しない。realm quarantineは既存のcredential realm guardが拒否する。

## migration適用順

`fleet/migrations/` を番号順に適用する。auto v3の基盤は0020〜0021、面別拡張は0022〜0033と0036、device/telemetry側の付随変更は0034〜0035、provision auto profileのCHECK拡張は0043。適用順は次のとおりで、全flag OFFの状態で先に適用する（schema先行）。

```
0020_mcs_auto_foundation.sql
0021_mcs_auto_rollout.sql
0022_mcs_auto_enrollment_profile.sql
0023_mcs_auto_policy_admin.sql
0024_mcs_auto_rollout_permission.sql
0025_mcs_auto_publication_request.sql
0026_mcs_auto_rollout_create.sql
0027_mcs_auto_publication_finalize.sql
0028_mcs_auto_select_requests.sql
0029_mcs_auto_rollout_actions.sql
0030_mcs_auto_wave_soak.sql
0031_mcs_auto_oidc_jti.sql
0032_mcs_auto_acceptances.sql
0033_mcs_auto_publication_register.sql
0034_devices_active_per_installation.sql
0035_device_telemetry.sql
0036_mcs_auto_rollout_scope.sql
0043_provision_auto_profile.sql
```

`0044_tenancy_admin_requests.sql` は運営側テナント管理（`/admin/v1/tenancy/`）の冪等要求台帳で、auto面とは独立に、対応するWorkerの配備前に適用する。画面とAPIは `CUSTOMER_ENABLED=true` のときだけ開く。

前提として、既存系列（少なくとも `0018_releases.sql`・`0019_release_apply.sql` とsupport各migration）が適用済みであること。auto表が無いDBでは対応するguard項が空になり、旧familyの動作は変わらない。down-migrationは用意しない。schemaは残したままflagで閉じるのがrollback経路である。

## flagと公開面

flagは全て既定OFFで、文字列 `'true'` のときだけ対応面を開く。OFFのrouteは404を返す。

| flag | 開く面 |
| --- | --- |
| `MCS_AUTO_ENABLED` | device面の select/metadata/start と、面別flagに該当しないadmin経路 |
| `MCS_AUTO_ENROLLMENT_ENABLED` | device面の consent-preview/confirm/revoke と admin `/admin/v3/mcs/enrollments/*` |
| `MCS_ROLLOUT_ENABLED` | admin `/admin/v3/mcs/policies/*`・`/admin/v3/mcs/rollouts/*` |
| `MCS_PUBLICATION_ENABLED` | publication面 `/v3/mcs/publications/*`（OIDC）と admin `/admin/v3/mcs/publications/*`・`/admin/v3/mcs/acceptances/*` |

`MCS_AUTO_ENABLED` をOFFへ戻した後も、発行済みoperationの結果受領に必要な receipt系route（status/cancel-prestart/result/health）は開いたままとする。発行済みoperationの照合・結果記録・health受領を止めないための例外であり、新規startは開かない。consent系は `MCS_AUTO_ENROLLMENT_ENABLED`、publication面は `MCS_PUBLICATION_ENABLED` が別途必要である。

## 必要な設定（実値は別管理）

vars（公開設定。承認JSONや配備設定へ記録してよい値）:

| 名前 | 用途 |
| --- | --- |
| `MCS_AUTO_SIGNING_KID` | auto payload署名に使うkey id |
| `MCS_AUTO_PINNED_KEYS` | 署名検証用の公開pin集合（既存署名形式のJSON） |
| `MCS_AUTO_RANKING_KEY_ID` | rolloutのdevice順位付けkey id |
| `MCS_GITHUB_REPOSITORY` | publication検証対象のGitHub repository |
| `MCS_PUBLISHER_ALLOWED_REFS` / `MCS_PUBLISHER_ENVIRONMENT` / `MCS_PUBLISHER_OIDC_AUDIENCE` / `MCS_PUBLISHER_OWNER_ID` / `MCS_PUBLISHER_REPOSITORY_ID` / `MCS_PUBLISHER_RELEASE_POLICY` / `MCS_PUBLISHER_STREAM` / `MCS_PUBLISHER_WORKFLOW_CLOSURE_SHA` / `MCS_PUBLISHER_WORKFLOW_MAP` | publisher OIDC claimとworkflow束縛の照合値 |
| `MCS_VERIFIER_CLOSURE_SHA` / `MCS_VERIFIER_TOOLCHAIN_SHA` | 検証closure/toolchainの固定hash |

secrets（Worker Secret。値を記録・出力しない）:

| 名前 | 用途 |
| --- | --- |
| `MCS_AUTO_PRIVATE_KEY` | auto payload（consent preview・operation・grant・receipt）の署名鍵 |
| `MCS_AUTO_RANKING_KEY` | rollout順位付けの対称key（32 byte以上） |
| `MCS_GITHUB_API_TOKEN` | publication検証で使うGitHub API資格 |

bindings:

| 名前 | 種別 | 用途 |
| --- | --- | --- |
| `MCS_AUTO_OBJECT_STORE` | R2 bucket binding | publication chunk bytesの保管。D1はmanifest/chunk台帳のみを持ち、bytesはobject storeへ置く |
| `FLEET_DB` | D1 binding（既存） | 全auto表の正本。read replica/sessionを安全判定へ使わない |

署名pin・publisher照合値・ranking keyは、受入済みの実装と現在の登録に基づいて独立に確認する。合成試験のhashや登録IDを転用しない。

## 配備順（CEN10）

1. **schema OFF**: 上記migrationを全flag OFFで適用する。auto表・guard項は存在するが、どの面も開かない。
2. **backend OFF**: Workerを4flag全て未設定または `'false'` で配備する。`/v3/mcs/*`・`/admin/v3/mcs/*` が404を返すことを確認する。
3. **MCS bridge/資格**: MCS側の `release_auto_*` bridge・owner状態・署名資格と、publisher workflowの受入を済ませる。この段階でも中央flagはOFFのままとし、中央はまだ更新を開始しない。
4. **自社受入**: self tenantで enrollment→publication→rollout→端末適用→health/result受領までの限定的な受入を実施し、証跡を記録する。
5. **限定enable**: 自社受入の証跡と下記enable前提を確認した後、対象範囲を限定してflagを開く。全面開放は別の受入を経る。

## enable前提（AT148）

旧Workerと新autoWorkerが同じD1へ混在する期間を安全にするため、**旧4family（support_operations・support_restart_operations・support_config_operations・release_apply_operations）の全mutation guardが `mcs_auto_operations` の未解決枠を拒否する経路を網羅した検証証跡が揃うまで、auto面をenableしない**。

- 網羅対象は各familyの proposal/admit/grant のmutation guard。結果受領・照合経路（report/status/poll/read）は対象外とし、発行済みoperationの結果を塞がない。
- 対応状況の正本は `test/release-auto-*.test.js` のguard網羅試験とする。欠落が見つかった場合はguard追加と再検証を先に行い、証跡が揃ってからenableへ進む。

## rollback

- **即時停止**: 該当flagを `'false'` または未設定へ戻して再配備する。device面・publication面・面別admin面は404化する。receipt系routeは発行済みoperationの結果受領のため開いたままとなる点に注意する。
- **未解決operation**: `slot_held=1` または未解決phaseのoperationはflag OFFでもdurableに残り、device slotを保持する。結果不明を成功扱いせず、`reconcileOrphanedStarts` 等のscheduled保守はflagと独立に収束させる。長期offlineの影響は未解決のまま保持される既知の制約である。
- **schema**: migrationの削除・巻戻しは行わない。再enable時は同じmigration状態から再開できる。auto表が残ってもflag OFFでは参照されない。
- **publication/rollout**: publication面を閉じると新規確定を止める。登録済みpublication・rollout行は残り、pause/resume/cancelは各面別flagの有効なadmin経路で扱う。

## 記録

配備したWorker版・migration適用の記録、flag変更の承認者と日時、受入証跡への参照、自社受入の結果票を非機密の記録へ残す。secret・実値・顧客情報・生ログを含めない。unknownを成功扱いしない。
