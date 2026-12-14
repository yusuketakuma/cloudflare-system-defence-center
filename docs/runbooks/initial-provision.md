# 初回公開設定の導入・更新・失効

対象は自社Cloudflareと自社Mac1台。中央・製品の所有を分け、実鍵・秘密・業務データをこの手順やrepoへ保存しない。現在は合成統合候補で、配備・真正配布・実機受入は未実施。

## 中央を準備する

1. [本番gate](../release/production-gates.md)と[Mac準備](mac-production-preparation.md)を確認する。FileVault、専用ユーザー、既存hostのAccess/MFA、費用と復旧条件を受け入れるまでは有効化しない。
2. 承認した段階に必要な既存migrationと `0014_provision.sql` を、バックアップ・復元手順とともに確認する。本書作成は実D1への適用ではない。ERRを使う場合は `0015_diagnostic_events.sql` も別に受け入れる。
3. 信頼済み運用者が、既知のConsole origin、用途別origin/audience、公開RSA pinと期限、issuer/channel、DB外REALM_EPOCHを別経路で照合する。サーバー応答や登録コードからorigin/pinを自己採用しない。
4. [設計](../design/initial-provision.md)どおりの `PROVISION_POLICY` と新しいUUID policy_revisionを作る。秘密鍵は含めない。下の非HTTP運用CLIから `configureProvisionAuthority` に期待する旧hash/revision（初回は両方null）と承認UUIDを渡し、現在realmと同batchで設定・監査する。HTTPへこのhelperを公開しない。CLIの合成検証と、真正な実運用者・外部基線・実D1への適用の受入は区別する。手動SQL差替えで迂回しない。
5. Console/ingest/Brokerで同じ承認policy/hash/realmを設定する。既定の `PROVISION_ENABLED=false` は実受入まで保持する。新しい有料資源・プラン変更は含めない。

### 非HTTP運用CLI

同じCLIで扱うR5適用authorityの公開承認JSONと更新の影響は、[R5適用authorityの設定](release-apply-authority.md)を参照する。以下は初回公開設定用のprovision authorityを扱う。

`fleet/provision-operator-cli.js` は既定で公開承認JSONの検査だけを行う。検査やhelpではWranglerを読み込まず、外部通信・DB操作を開始しない。適用は信頼済み運用者が、承認されたCloudflare accountと外部基線を照合して実施する。

承認JSONの必須項目は次のとおり。秘密値や資格情報を含めず、記載した項目以外は追加しない。

| 項目 | 内容 |
| --- | --- |
| `schema_version` | `sdc.provision.authority-approval.v1` |
| `approval_id` | 独立に保存する承認UUID。結果不明でも変更しない |
| `target` | 承認対象の `account_id`、`database_id`、`database_name` |
| `env` | 配備予定と照合した `ENVIRONMENT`、`REALM_EPOCH`、`CONSOLE_HOST`、`PROVISION_ENABLED`、`PROVISION_POLICY`。後二つは文字列。policyも既存のJSON文字列形式 |
| `policy_hash` | 別に確認したpolicyのcanonical SHA-256 |
| `expected_policy_hash`、`expected_policy_revision` | DB外で照合した旧設定。初回だけ両方null |
| `impact` | `revoke-all-active-provision-heads`。authorityの切替えで全tenantのactive配布headが世代+1で失効することを承認する |

```sh
node fleet/provision-operator-cli.js --approval /path/to/public-approval.json
```

適用には、同じNodeの導入prefixに既存のWrangler 4.151.3が必要である。自動installやAPI課金経路への切替えは行わない。承認した適用時だけ次を実行する。

```sh
node fleet/provision-operator-cli.js --approval /path/to/public-approval.json --apply --confirm-human --reason approved-change-ref
```

適用は専用の一時configから、承認したD1一つのremote proxyを起動する。一時proxy Workerのupload/previewを伴う外部操作であり、ローカル検査の一部ではない。稼働用config・`.dev.vars`は流用せず、proxyからはDBだけを取り出す。承認JSONの `PROVISION_ENABLED` が `true` でなければ通信前に停止するが、Workerの公開flagや配備状態をCLIが変更・証明するわけではない。migrationやrealmの初期化も行わない。

`configured` は既存helperの設定receiptを確認した結果で、製品の接続成功や個別配布の完了ではない。proxyの後始末は `cleanup` で別に確認する。`unknown` や `cleanup=unconfirmed` では同じ承認JSONとIDを保持し、後着のDB処理やproxyの終了を確認する。自動再送・rollbackはしない。適用は専用の子プロセスで動かし、起動から150秒の期限や操作者の中断では、このCLIが作ったプロセス群だけを終了させる。既に送信したD1 batchの取り消しは保証しない。未終了proxyがある間は新しい実行を開始しない。結果不明の照合後、同じ承認の再適用は同じreceiptを確認するが、別IDへ置き換えない。

## 個別に導入する

1. 現地担当者がMCSの私有state rootへ永続保存したroot UUIDを確認する。不明な既存rootを自動で新規化しない。
2. 独立に確認した管理画面へAccessでログインし、「初回設定の配布」を開く。monitorは未使用enrollmentを選び、device未発行のまま発行できる。support/restart/autoは同じ登録からactiveになった端末に限定する。autoはv3自動更新の専用profileで、policyへautoを登録した場合だけ画面に現れる。
3. 対象・環境・用途・root・有効期間を確認し公開JSONを発行する。画面のSHA-256と**exact取得bytes**を現地validatorで照合する。JSONの自己申告、HTTPS形式やREAD成功だけでは真正性の確認にならない。
4. 製品所有者のvalidator・耐久保存・receiptへ渡す。monitorは従来の登録/二重承認を行い、そのenrollmentの端末が `/v2/provisioning/ack` を送る。ACKを従来R1登録/heartbeatの新条件へ追加しない。
5. ACK不明は同じID/bytesの再送かmetadata-only statusで照合する。receiptは保存の申告であり、実機の稼働・支援・再起動成功の証明ではない。

管理画面の一覧はinstallationごとUTC日60回まで。61回目は409で翌UTC日まで開けないため、周期reloadに使わない。既知IDの個別read/revokeは別枠で、一覧の上限を解除したり新IDを作ったりして迂回しない。

## 更新・取消・復元

- 再発行は現在headのID/世代を明示する。同じrootのmonitorを別enrollmentへ移さない。用途をまたいでpinを使わない。選択pinは全て現在有効を要求し、未来のrollover pinは別承認のpolicy切替で扱う。
- 「失効」は中央headを世代+1で墓標化する。新しい支援のCASは現在headと鍵ACKを確認する。既知receiptのstatus/reportによる照合は残す。
- 鍵更新後に新しい現在鍵のACKがない支援は拒否する。import期限後は旧資料を編集せず、同じroot/enrollmentの新しい個別発行・現地確認を行う。通常R1 heartbeatにはこのACK条件を追加しない。
- authority設定後はflagをfalseへ戻しても新規支援を許可しない。新コードでの未導入R4互換はDB authorityが存在しない場合だけで、初期化競合もCASで拒否する。旧binaryへの配備rollbackは別の運用gateで管理する。
- 取消前に送信済みのbytesや中央grant後最大30秒のin-flight開始窓を即時回収したとは表示しない。外部Keychain writerと製品側開始境界の直列化はMCS所有者の受入事項。
- 復元は先にquarantineし、DB外epochと独立した最新head/失効基線を照合する。DBとOSと基線の同時rollbackをローカルcounterだけで検出したと主張しない。基線が不明ならholdし、新しい個別承認へ戻る。

### 鍵更新後の配布確認と現MCSの不足

R1の鍵更新は現在鍵だけでなく、端末の `policy_epoch` も進める。旧support/restart資料の `device_epoch` は一致しなくなるため、旧資料のACK・statusは期限内でも拒否される。別のACK IDやlocal receipt IDを作るだけでは解決しない。monitorの同じACKの再送は過去のreceiptを返せるが、その中の旧key IDを現在鍵の確認済み証拠として使わない。

中央は、同じroot・enrollment・用途と現在headを指定した次世代の個別発行、新しい資料に対する現在鍵ACKを受け付ける。旧receiptは不変のまま残す。R1のheartbeatにはこの配布ACK条件を追加しない。

2026-10-31の調査対象MCSは、初回の `generation=1` と `previous_provision_id=null` だけを取り込み、異なる資料への入替を拒否する。また保存済みACKがあれば現在鍵を取得せずに `acknowledged` を返す。このため、上記の再発行を製品コマンドで導入し直す経路は未実装である。過去のACK有無と現在鍵での利用可否を区別し、既存receiptの書換えや登録のresetで代替しない。後継資料の導入には、旧証拠を保持した世代・bindingの検証と原子的な保存をMCS側で実装する必要がある。

## 実施済みと未実施の区別

機械契約・中央保存・現在権限CAS・画面・合成試験を[結果票](../release/provision-results.json)に固定する。実D1 migration、真正actor/channel/pin配布、MCS caller、Cloudflare/Mac・復旧演習の証拠は別に取得する。配備・顧客有効化・追加課金はこの文書によって許可されない。
