# R4c-2 設定差分：有効化の前提と手動対応

対象は自社 Cloudflare と自社 Mac 1台。現在は中央のローカル実装と合成試験まで（[結果](../release/r4c-configuration-central-results.json)、904/904）。実 D1 への migration、真正な pin の配布、製品 owner の登録・適用、実機での受入は行っていない。判断の根拠は [ADR-0014](../decisions/0014-r4c-configuration-local-integration.md)、[設計](../design/r4c-configuration.md)、[中央設計](../design/r4c-configuration-central.md)。

## 有効化の前提（すべて満たすまで OFF）

1. 既定値は `SUPPORT_CONFIG_ENABLED=false`。`SUPPORT_ENABLED=true` と両方そろったときだけ、新しい提案・承認・preview・受付・poll・admission・grant を受け付ける。`SUPPORT_CONFIG_ENABLED=false` でも、既に grant を消費した操作の端末からの報告・状態照会は続く。管理者の読取り・取消も続くが、親の `SUPPORT_ENABLED=true` と、その案件の現在の担当・閲覧権限が必要で、権限を広げるものではない。
2. 対象は登録した `support-poll` の `poll_interval_seconds`（30秒／60秒）の1キーだけ。期間は最長30分。任意の key・path・全置換・秘密値は受け付けない。
3. 署名鍵は専用の `SUPPORT_CONFIG_PINNED_KEYS` / `SUPPORT_CONFIG_PRIVATE_KEY` / `SUPPORT_CONFIG_SIGNING_KID`。Console には公開の pins・kid・policy と公開 host だけを渡し、秘密鍵（`SUPPORT_CONFIG_PRIVATE_KEY`）と HMAC の `FLEET_KEK` は Support Broker だけに渡す。Console の提案・承認・登録表示は公開情報だけで動き、署名は Broker の端末向け経路（preview・受付・grant）だけで行う。purpose は `config-consent-preview`、`config-operation`、`config-execution-grant` だけ。R4a/R4b/R4c-1 の鍵は流用せず、fallback もない。端末への真正な pin の配布は、未受入の外部 gate として残す。
4. 登録の正本は `SUPPORT_CONFIG_POLICY`（`schema_version`、正の整数の `policy_revision`、製品 owner の `registrations`、端末ごとの `device_registrations`）。信頼済みの運用者が、HTTP に公開しない helper `configureConfigAuthority` を、期待する旧 revision/hash（初回は 0/null）と承認 UUID を付けて呼び、現在の realm と同じ batch で CAS する。製品 owner の事実と端末の登録が受け入れられるまでは、policy を作らない（提案は拒否される）。
5. 提案の基準は、R4c-1 で受け取った同じ案件・同じ端末の `config_excerpt`（`available`、取消なし、転送と本文の期限内、全bytes・version を照合済み）だけ。基準の revision や現在値が不明なら提案を作らない。R4c-1 の有効化（`SUPPORT_TRANSFER_ENABLED`）が前提になる。
6. migration `0017_support_configurations.sql` を、0004〜0016 とあわせて、バックアップ・復元の手順と一緒に受け入れる。現在の実 D1 は 0001〜0003 だけ（root の読取り確認、`test-results/console-live-preflight-20261024.json`）。本書の作成は、実 D1 への適用ではない。0017 の trigger は、R4a 診断・R4b 再起動にも共通の未解決枠として効く。

## 手動対応が必要な状態（自動では解除しない）

| 状態 | 意味 | 運用者の対応 |
| --- | --- | --- |
| 枠を保持したままの `grant_consumed`・`applying`・`applied`・`verified`・`unknown`・`restore_pending`・`restore_unknown` | 効果が残っているか、結果が分からない | その端末では、R4a・R4b・R4c-2 の新しい操作を作れない。期限・取消・案件の終了だけでは解放しない。`verified` は元に戻った証拠ではない。製品 owner の終端 receipt（`apply_failed_prewrite`・`restored`・`restore_conflict`）が届いた場合だけ解放する |
| 取消後の `cleanup_requested=true` | grant 消費後の取消。新しい実行許可は止めたが、即時停止・復帰の完了ではない | 状態照会と報告の受付は続く。元 receipt の自分の世代だけを戻す条件付きの復帰を、製品 owner の報告で確認する |
| integrity hold（`SUPPORT_CONFIG_INTEGRITY_HOLD`） | 同じ sequence で内容の違う報告など、事実が矛盾した | 端末単位で新しい操作と初回の grant を止める。自動解除・削除の手段は無い。保存済みの報告と端末の記録を独立に照合し、扱いを手動で決める |
| tenant の最終削除（`configurations:'deletion_pending'`） | 枠を保持した操作、終端の証拠が無い consumed 操作、または integrity hold が残っている | tenant データの破棄は保留のまま。上の各状態を先に解消する |

## 運用上の制限

- 効果の絶対期限は、提案のときに一度だけ固定する（提案時刻＋期間、案件・案件同意・監視契約の期限の最小）。以後の承認・preview・grant・再送で延長しない。残りが1分未満なら提案できない。
- grant の有効期間は最長30秒で、依頼者の権限、担当、端末の鍵、端末側の同意（同じ世代のもの）、登録、provision の期限のうち最も短いものに切り詰める。基準の revision が端末の申告と一致しなければ 409 として、再取得・再承認に戻す。
- 端末が鍵を更新しても、消費済み操作の報告・状態照会は、元の登録（claim と元の鍵）から現在の鍵へたどれる鍵の系譜（最大64段）で受け付ける。新しい提案や実行許可には、更新後の鍵と世代で新しく承認する。
- quarantine・realm 変更・authority の変更では、grant 前の操作を取り消し、grant 済みの操作には復帰を要求する。復元のときは、外部の `REALM_EPOCH` と復元 receipt を基線にし、旧 realm の承認・grant・receipt を再開しない。
- Console の表示は中央の記録で、端末での適用・復帰の実証ではない。`unknown` や未復帰を成功として表示しない。

## 未受入

製品 owner の lock・原子書込み・実行中設定の witness・条件付き復帰、真正な pin と登録、実 D1（0004〜0017）、旧 Console binary と新 schema の互換（不明）、Time Travel による復元（未試験）、Mac の FileVault（OFF）、実機、費用、顧客での有効化。合成試験の成功を、これらの受入に読み替えない。
