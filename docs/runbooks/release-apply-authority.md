# R5適用authorityの設定

R5の登録証明取得、計画、poll、grantには、現在の `release_apply_authority` と外部設定の一致が必要である。`fleet/provision-operator-cli.js` は、公開承認JSONのschemaを識別して既存の `configureApplyAuthority` を呼ぶ。初回公開設定のprovision authorityとは別の設定である。

## 公開承認JSON

トップレベルの項目は次の8個に限る。秘密鍵、資格情報、自由文の実行命令を含めない。

| 項目 | 値 |
| --- | --- |
| `schema_version` | `sdc.release.apply.authority-approval.v1` |
| `target` | `account_id`、`database_id`、`database_name`。形式は[共通の運用CLI](initial-provision.md#非http運用cli)と同じ |
| `env` | 下記10項目の公開設定だけ |
| `policy_hash` | `applyPolicy(env).hash`。policy、公開pins、signing kid、audience、support host、console host、realmを束ねたSHA-256。policy単体のhashではない |
| `expected_policy_hash` | 初回は `null`。更新時は独立に照合した現在の64桁hex hash |
| `expected_policy_revision` | 初回は数値の `0`。更新時は現在の正の整数。新policyのrevisionはこれより大きくする |
| `approval_id` | 承認を識別するUUID。同じ承認の結果照合では変更しない |
| `impact` | `supersede-release-apply-authority-all-tenants` |

`env` は `REALM_EPOCH`、`CONSOLE_HOST`、`AUDIENCE`、`SUPPORT_HOST`、`SUPPORT_ENABLED`、`RELEASE_ENABLED`、`RELEASE_APPLY_ENABLED`、`RELEASE_APPLY_POLICY`、`RELEASE_APPLY_PINNED_KEYS`、`RELEASE_APPLY_SIGNING_KID` だけを受け取る。3つの `*_ENABLED` は文字列の `true` が必要である。policyとpinsは既存のJSON文字列形式を使う。選択したsigning kidには適用操作・個別同意preview・実行grantの3用途をすべて持たせ、公開鍵は既存署名形式のRSA-PSS 3072 bitとする。

設定JSONのowner証拠と端末登録証拠は、受入済みの実装・現在の登録に基づいて独立に確認する。合成試験のhashや登録IDを転用しない。`RELEASE_REGISTRATION_*` の証明署名設定と秘密鍵は別に管理し、このJSONへ混ぜない。

## 実行と影響

既定の検査はWranglerやD1へ接続せず公開設定を検証する。適用には承認済みの実行条件と、明示した引数が必要である。

```sh
node fleet/provision-operator-cli.js --approval /path/to/public-apply-approval.json
node fleet/provision-operator-cli.js --approval /path/to/public-apply-approval.json --apply --confirm-human --reason approved-change-ref
```

更新はDB全体の現在authorityを切り替える。旧authorityと一致しない、全tenantの未grant操作を取り消し、予約slotを解放する。grant済み・実行中・結果不明の操作を取り消す手段には使わない。既存の履歴receiptと結果照合を保持する。

初回の期待revisionは `0`、成功応答のrevisionは正の整数となる。provision authorityが使うUUID revisionと混同しない。同じ承認の再照合、期限、専用子プロセス群、結果不明、proxy後始末の扱いは[共通の運用CLI](initial-provision.md#非http運用cli)に従う。`configured` はauthorityの設定receiptを確認した結果であり、製品の接続・登録・遠隔更新が完了した証拠ではない。

このコマンドはWorkerの環境変数を配備せず、実鍵の導入や顧客更新の有効化もしない。実運用では配備済み設定と同じbinding hash、真正な公開pin、現在realm、owner・端末証拠、個別同意を別に照合する。
