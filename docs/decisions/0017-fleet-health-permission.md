# ADR-0017: 全顧客の稼働だけを読むglobal permission `fleet.health.read`

日付: 2026-12-02。状態: 所有者の選択（「履歴の保存と新しい権限の両方を、別々のPRで順に作ります」）に基づく採用。発行画面は同日の所有者の指示（「発行用の画面はまだありません」を修正）で追加。本番へは未適用。

## 背景

接続先一覧 `/tenants` は、検証済みidentityが接続先ごとに `fleet.read` のgrantを持つものだけを並べる（[R3設計](../design/r3-tenancy.md)）。顧客が増えると、運用者が全体の稼働を見るために顧客の数だけmembershipとgrantを発行・更新することになり、発行漏れの顧客は一覧に出ない。D1の呼び出しも1接続先あたり2回かかる。

自社の `operator_owner` は顧客へ暗黙の権限を持たず、管理者の読取りは接続先ごとのgrantを同じSQLに含める（[ADR-0004](0004-customer-boundaries.md) の決定1）。この決定に、稼働の把握だけを対象とする例外を1つ加える。roleだけでは通さず、期限付きのgrantを要求する点は変えない。

## 決定

`admin_scope_grants` のpermissionへ `fleet.health.read` を加える（[migration 0041](../../fleet/migrations/0041_fleet_health_permission.sql)）。`release.rollout.manage`（migration 0024）と同じglobal permissionの形にする。

- **持てる場所**: `tenant_id='self'`・`scope_kind='installation'` の行だけ（CHECK）。顧客tenantの行としては発行できない。
- **通る条件**（[`fleetHealthGuard`](../../fleet/tenancy.js)）: `CUSTOMER_ENABLED`、realmが初期化済みで隔離中でなくepochが一致、自社の有効な `operator_owner` membership、同じidentity・environmentの期限内で未失効のgrant、grantのpolicy epochが自社契約と一致、realm epochが一致、Access JWTが期限内。
- **読めるもの**: 契約が有効な顧客の接続先ごとに、端末の登録状態（有効・承認待ち）、最終接続、観測の状態、時計の状態、MCSプロセスの状態、配備版と実行中の版、直近24時間の接続の途切れ回数（進行中の途切れを含む。端末の履歴と同じ数え方）。画面は接続先名と集計だけを出す。
- **読めないもの**: 端末ID、別名、snapshotの他の項目、構成と脆弱性、監査、テレメトリ、診断、サポート案件、export。顧客の画面 `/tenants/{tenant}/{installation}/…` と全ての更新操作は、従来どおり接続先ごとのgrantが要る。`fleet.health.read` は `fleet.read` を含まない。
- **読み方**: guardを含めた1回のSELECTで読み、閲覧監査のcommitで同じguardを再検査する。commitが通らなければ表示しない。
- **監査**: 表示のたびに自社の監査へ `FLEET_HEALTH_VIEWED` を1行残す。一覧に出した各顧客の監査にも、接続先ごとに同じactionを残す（resourceは `/tenants/{tenant}/{installation}/health`。顧客の監査画面に出る）。同じ担当者・同じ接続先については1時間に1行までとする。顧客側の行は読取りの結果から作る。上限で読まなかった接続先には残さず、読取りの後に契約が切れた顧客にも残す。
- **発行と失効**: 自動付与しない。自社Consoleの「全顧客の閲覧権限」（`/access`、`CUSTOMER_ENABLED` のときだけ）で、自社の `operator_owner` が自分自身に期限付きで発行し、失効する（[`fleet/health-grants.js`](../../fleet/health-grants.js)）。期間は8時間・24時間・7日・30日から選ぶ。発行は置き換えで、有効なgrantは1人1行になる。他の担当者への発行と、他の担当者のgrantの失効はできない。発行・失効はAccess・CSRF・`operator_owner` のguardを受付のcommitで確かめ、自社の監査へ `FLEET_HEALTH_GRANTED` / `FLEET_HEALTH_GRANT_REVOKED` を残す。realmが初期化済みで隔離中でなく（自社Console全体の前提で、満たさなければ画面自体が開かない）、policy epochの基準になる自社契約の行（`tenant_contracts` の `self`）があることが前提で、自社契約の行が欠けていれば画面はその状態を出して発行させない。この画面は自社契約の行を作らない。realmの隔離とgrantの失効は既存の経路がそのまま効く。

接続先一覧は、このgrantがあれば全顧客の稼働を出し、なければ従来の読み方（接続先ごとのgrant）へ進む。全顧客の稼働では1画面500接続先、端末行は5000件までを読み、超えた場合は表の見出しに出す。自分のgrantがある接続先だけ、顧客の画面へのlinkを付ける。

## 結果

- 運用者は顧客ごとのgrantを持たなくても、全顧客の稼働を1画面で把握できる。D1の呼び出しは顧客数によらず4回になる。
- 稼働に限っては、顧客ごとのgrantなしで自社の担当者が読めるようになる。顧客側の監査で、どの接続先の稼働がいつ見られたかを確認できる（顧客の監査画面は操作者を出さない）。見た担当者は自社の監査（`FLEET_HEALTH_VIEWED`）に残る。顧客との契約がこの閲覧を含むことは、grantを発行する側が発行前に確かめる。
- `admin_scope_grants` を再構築するため、配備はmigration 0041をcodeより先に適用する。未適用のままでも `fleet.health.read` の行が存在できないので、画面は従来の読み方で動く。
- この権限は職務の分離ではない。`operator_owner` は自分に発行できるので、効くのは期限・失効・監査（自社と各顧客）である。
- 諦めたもの: 顧客ごとの閲覧範囲の絞り込み（このgrantは全顧客が対象）、5000端末行を超える規模での全件表示、端末単位の表示。必要になった時点で別の判断として扱う。
