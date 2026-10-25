# PR-06 実 D1 確認（CSDC-PR06-D1-VERIFY）

実施日: 2026-10-22（JST）。実施者は Claude。Codex が利用枠の上限に達したため、ユーザーの指示（Codex 停止扱いで引き継ぐ）で実施した。承認済みの専用 D1 だけを対象とし、Workers・Secret・Access・DNS は作成していない。

## 対象

- D1: `sdc-fleet-self-test`（`19bfc855-9d32-4f66-b030-1dbfbd4a0e27`、APAC）。設定は `fleet/deploy/d1-self-test.jsonc`。
- Wrangler 4.151.3。認証は既存の OAuth。
- 適用した migration と SHA-256:

| ファイル | SHA-256 |
| --- | --- |
| `0001_fleet.sql` | `588b9304477c53c8a6ff43b5595659e5678630f438b9346a755ef9145c4e0934` |
| `0002_request_limits.sql` | `d66d000dde2fb621aa435039dc2200822f6f1d47ae5e78f6b1dea9d1d1f6f69c` |
| `0003_observation_axes.sql` | `66438c0ad4efe9d3085651e22156574ab4cb35dee1d91d879799607f42b96506` |

## 結果

| 確認項目 | 結果 |
| --- | --- |
| migration の適用 | 適用前は 3 本とも未適用。`wrangler d1 migrations apply --remote` で 3 本とも成功した。`0001` の `PRAGMA foreign_keys=ON` も拒否されなかった |
| 外部キー制約 | `PRAGMA foreign_keys` = 1。存在しない tenant・installation を参照する devices の INSERT は `SQLITE_CONSTRAINT_FOREIGNKEY` で拒否された |
| 一括実行の取り消し | tenants と request_commits を INSERT した後、外部キー違反で失敗する同じ一括実行では、先の 2 行も残らなかった（全テーブル 0 件） |
| `unixepoch()` | 利用できる。返り値は秒単位（例: `unixepoch()*1000` = 1792676688000）。ミリ秒の期限比較では最大 1 秒の粒度になる |
| 受理時刻（`$TIME`）の参照 | 同じ一括実行の中で、request_commits の `created_at`（`unixepoch()*1000`）を後続の audit_events がサブクエリで参照し、同じ値になった（`same_time` = 1） |
| 受理条件が偽のとき | request_commits の INSERT が条件で 0 行になると、`EXISTS(request_commits)` を条件とする後続の audit の INSERT も 0 行になった |
| `sqlite_version()` | D1 の API では拒否された。実装はこの関数を使っていない |
| 後片付け | 検証用の行（tenants の self、request_commits・audit_events の `verify-*`）を削除した。終了時は tenants・request_commits・audit_events・devices がすべて 0 件 |

## 範囲と未確認事項

- この確認は SQL の意味論を wrangler の `d1 execute` で見たものである。Worker の binding 経由の `db.batch()` で同じ原子性になることは、仕様 §14・S01 と公式文書に基づく前提で、Worker を配備した後に実際の ingest・console で確認する必要がある。
- ingress と失効の競合を primary D1 で確かめる試験、`request_limits` などの初期化（runbook 手順 3）、Workers の配備、Access、Mac 側の受入は未実施である。Workers と Access は、利用できる zone が 0 件、Access organization の取得が HTTP 403、ブラウザがログイン待ち、という状態のため止まっている。
- R1 の実機受入・有効化・MVP の準備完了は、いずれも false のままである。
