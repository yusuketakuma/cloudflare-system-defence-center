# R6: Web観測の接続境界

2026-10-23。**中央のローカル実装。製品接続・実環境受入・有効化は未完**。[v2.0 第23・25・26章](../specs/implementation-v2.0.md)と[ADR-0007](../decisions/0007-independent-web-observer.md)に従う。R3後に独立した開発を行い、R4a→R4b→R4c→R5のrelease順序・署名契約は変えない。

## 対象と所有

初期Workerは登録済み`WEB_ASSET_ID`一つだけを扱う。CSDCは中央契約・受信・認証付き取得・保持を所有し、製品の業務認証・outbox・配置は製品所有者に残す。

ZAITAKU所有者の回答`e7288297aa094961bbedd8e846da1638`（HEAD `e21ff42bc0a51aeafd9137b2475ec3144b86a98c`、clean）はsource情報のみ。臨床Worker/SPA、共通マスターWorker、share Workerは別資産・認証境界である。臨床を候補にしても他二Workerを含めない。実配備SHA・host/zone・環境・Access policy/membership、実ログsink・sampling・保持・全件性はunknown。

臨床では`verifyAccessJwt`後にactiveな`app_users`と職種policy/資格/permissionを解決する。アプリ到達後の`AUTH_REQUIRED`、`CLINICAL_ACCESS_REQUIRED`、`INSUFFICIENT_PERMISSION`を固定codeとして区別できる。Access edgeで止まった要求はアプリログに届かず、JWT拒否の詳細も推測しない。既存PDF/通知outboxは製品ownerのlease/revisionで管理されるが、CSDC用outbox・配送ownerは未実装。既存の共通マスターへのtenant lease確認は別契約であり、R6で変更しない。

## 実装した中央経路

| 対象 | 契約 |
| --- | --- |
| [`fleet/web/observer.js`](../../fleet/web/observer.js) | POST `/v2/web/observations`とPOST `/admin/v1/web/observations/query`。固定host、query/redirect/Range不許可。既定無効 |
| [`observation.schema.json`](../../contracts/web/observation.schema.json)・[`contracts.js`](../../fleet/web/contracts.js) | 16KiB以内の厳格UTF-8 JSON。未知field、重複key、BOM、自由文・任意path・IP・主体IDを受理しない |
| [`crypto.js`](../../fleet/web/crypto.js) | 専用`SDC-WEB-HMAC-v1`。audience、POST、固定path、producer/key ID、時刻、nonce、raw bytes hashへ束縛。R1/support鍵を流用しない |
| [`0012_web_observer.sql`](../../fleet/migrations/0012_web_observer.sql) | asset/producer/credential、明示`web.read`、nonce、観測、予算を別tableに保存。現在realm/tenant/許可/期限のCASと同じbatchで受領・監査 |

観測の15項目は`schema_version/event_id/tenant/installation/asset_id/environment/app_id/boundary_id/source_kind/kind/code/route_class/coverage/observed_at/count`。scopeは独立した登録と一致させ、`count=1`のみ。applicationの三拒否とaccess_edgeの認証成否・不明を混同しない。`route_class`は固定列挙、`coverage`はunknown/sampled/complete。登録cap以内の生成元申告であり、認証できても完全取得の証拠にはならない。観測が来ない期間をゼロ件と表示しない。

受理可能な観測時刻は直近7日以内、未来を拒否。認証時刻の許容幅は前後300秒で、nonceを601秒保持する。同じevent ID・同じraw bytesは初回receiptへ収束し、異なるbytesやproducerは409。再送で保持期限・payloadを更新しない。ACK喪失時も元ID/bytesを保持して照合する。

新規eventの分/日予算、受理requestの分/日予算、閲覧requestの分予算をasset内で別々に合算する。再送は新規event予算を消費しないがrequest予算には算入され、上限で429。時刻はDBの固定分窓・UTC日を使用。R1の通信予算、R0 lease・WAF・Queueへ接続しない。共通D1の物理負荷・費用の独立を保証するものではない。

## 閲覧・保持・取消

Access JWTの署名・issuer/audience・期限に加え、現在membership、対象assetの専用`web.read`、tenant policy/realm/asset世代を照合する。Fleet/support権限やowner roleだけでは読めない。`limit`は1〜100、固定cursorは`received_at/event_id`。認証付きPOST応答は`no-store`。

取得本文をバッファし、返却行のhash・payload・期限と現在権限を最終DB commitで再検査する。その確定後の取消で送信済みbytesを回収する保証はしない。JWT検証はAccessセッションの即時取消を別途証明しない。

保持期間は登録で明示する1ms〜30日。期限到達時点でcleanup前にも閲覧を拒否し、短縮した現在保持も照合する。cleanupはpayloadをNULL化し、ID/hash/receiptの墓標を保持する。再送、再許可、保持延長でNULL本文を復活させない。復元後はrealm quarantineと失効照合が必要であり、単純なDB復旧を再有効化の根拠にしない。

## Consoleの閲覧画面

2026-10-24にGET `/web/observations`とGET `/tenants/{tenant}/{installation}/web/observations`を追加した。Consoleの検証済みAccess identityを、既存POST取得と同じ`web.read`・現在membership・asset/tenant/realm世代・保持・quota・監査CASへ渡す。URLのtenant/installation/environmentと固定`WEB_ASSET_ID`の登録が一致する場合だけ、最新100件を表示する。Fleet/supportの閲覧許可を代用しない。

アプリの認証・所属・操作権限の拒否とAccess edgeの観測、送信元が申告するcoverage、観測時刻と中央受信時刻を区別する。空表示を攻撃ゼロ・全件成功と表示しない。既存のCSP/no-store/HTML escapingを使い、狭い画面の表はフォーカス可能な領域で横スクロールする。

Consoleは既存primary D1と`WEB_ENABLED`/`WEB_ASSET_ID`/`WEB_AUDIENCE`/`WEB_KEYRING_REVISION`/`REALM_EPOCH`の非秘密設定を必要とする。観測の送信用秘密`WEB_KEYS_JSON`をConsoleへ追加する必要はない。既定OFF、公開POST契約は不変。画面の合成確認は実Access認証や製品outboxの受入ではない。[結果票](../release/r6-console-results.json)へ候補と検証を記録する。

## 実接続前に残る条件

1. 実配置1app・1認証境界・環境・host・deployment証拠・tenant/installationとの対応と停止ownerを確認する。rootのplaceholderを実配置正本にしない。
2. 承認済み運用でasset・producer・credential・閲覧grantと予算/保持を登録する。登録APIや自動seedはない。`realm_settings`初期化、顧客modeでは現行同意も必要。
3. [`wrangler.web.example.jsonc`](../../fleet/wrangler.web.example.jsonc)を基に承認済みprimary D1 binding・固定host/audience/asset/realm/keyring revisionを設定する。`WEB_KEYS_JSON`は最大8つの新規key IDと32byte secretを秘密設定へ保存し、出力・repoへ入れない。同IDの秘密差替えをせず、新IDで更新し旧資格を失効する。
4. 製品ownerが閉じたDTOの生成と既存非同期ownerへのoutbox接続、永続event ID/ACK/再試行/上限を実装する。新しいCSDC送信を業務認証の同期依存にせず、既存業務契約は維持する。
5. 実D1、Access/鍵配布・失効、復元、製品相互接続、Consoleの実配置、負荷・費用・実asset受入を完了する。中央合成試験から配備・全件観測・WAF許可を推定しない。

検証結果と固定hashは[`r6-central-results.json`](../release/r6-central-results.json)で管理する。raw-IPが必須のR0イベントやpollerへkindだけを追加する近道は採用しない。R7のchallenge・誤検知・解除gateは別に受け入れる。
