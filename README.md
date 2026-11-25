# システム防御センター（CSDC）

[実装着手仕様v2.0](docs/specs/implementation-v2.0.md)と[追加仕様v2.1](docs/specs/bidirectional-support-v2.1.md)に基づく中央側の実装です。Fleet監視、顧客分離、固定診断・限定再起動、型付き支援契約、Web観測を段階別に管理します。機能の実装・合成検証と、実環境受入・有効化は別です。[準備状況](docs/release/readiness.md)と[本番gate](docs/release/production-gates.md)を正本にしてください。

## 開発・検証

Node.js 22.16以降（`node:sqlite`使用）。アプリケーションに外部依存はありません。

```sh
npm run check
python3 -m unittest discover -s test -p test_sandbox_sources.py
python3 test/run_sandbox.py
```

試験には完全合成データ、インメモリーSQLite、注入した暗号・API/provider fixtureを使います。実Cloudflare、Keychain、MCS・患者データへ接続しません。テストは節目の固定候補でまとめて実行します。

隔離runnerはローカルにあるdigest固定の公式Node 22.16.0 imageを使用し、実行時に取得しません。ネットワークなし、read-only root/source、32MiB tmpfs、256MiB memory、CPU 1、pids 32、最小環境、90秒上限を自己検査します。自己検査が失敗した結果や、skip・対象漏れを成功へ読み替えません。

## 構成と所有

- `src/`、`migrations/`: R0の受信・署名、許可・送信・照合・解除。
- `fleet/`、`fleet/migrations/`: Fleet登録・監視、Access管理画面、顧客認可・保持、support、provision、固定診断イベント。
- `contracts/`、`docs/api/`: 中央が所有する機械契約・正負vector・API仕様。
- `test/`: 競合、認可、暗号、永続化、保持・復元の合成試験と隔離runner。
- `docs/release/`、`docs/runbooks/`: 固定候補の結果、未受入条件、運用手順。
- `integrations/hermes-mcs/`: 過去の分離組込み記録。現行製品Connector・CLI・spool・RuntimeはMCS側が所有し、このrepoから並行編集しません。

元ZIPは未提供のため新規実装しています。過去試験との同等性を主張せず、[基線判断](docs/decisions/0001-new-baseline.md)と既存139要件の対応を保持します。

## 新しい任意機能

[初回公開設定](docs/runbooks/initial-provision.md)は、独立に認証したConsoleと対象root/enrollment・世代に束縛します。受信JSONや登録コードからorigin/pinを自己採用しません。用途別pin、現在head、鍵ACKを新しい支援の認可CASへ含めます。

R4c-1 の型付き資料転送は、中央のローカル実装と合成試験まで完了しています（[ADR-0013](docs/decisions/0013-r4c-local-integration.md)、[運用手順](docs/runbooks/r4c-transfer.md)）。登録した閉じたJSONだけを、認証した経路で非公開R2に保存します。既定はOFFで、実R2・実鍵・製品側の接続・実機は未受入です。

[固定診断イベント](docs/design/fixed-diagnostic-events.md)は別の同意で制御し、16KiB上限・固定enum・7日本文保持・180日receiptと削除照合を使います。患者情報・秘密・生ログ・任意添付・shellは扱いません。R1 heartbeatのDTOと通信枠は変更しません。

R4c-2 の設定差分は、中央の API・migration 0017・Console と、R4a/R4b と共通の未解決枠まで合成試験で受け入れました（[ADR-0014](docs/decisions/0014-r4c-configuration-local-integration.md)、[運用手順](docs/runbooks/r4c-configuration.md)）。対象は登録した `support-poll` の照会間隔1キーだけで、既定はOFFです。製品側の適用・復帰、登録・真正pin、実D1への適用、実機は未受入です。

両方とも既定OFFです。例示configは実配備設定ではなく、真正issuer/channel/pin、外部復元基線、診断の独立観測先は未受入です。

## 現行の追加機能と境界

現行mainには、v3自動更新の中央route・artifact chunk store・publication finalize/register・GitHub再照合・rollout/policy管理、通知delivery adapter、監査整合sweep、KEV修復proposal、支援evidence pack、diagnostics beacon、customer Console dashboardが含まれます。いずれも既定OFFまたは合成検証単位であり、実環境で利用できる状態とは別です。特にv3自動更新は、MCS側のowner tick起動接続・consent wire・RuntimeController観測・standalone drain・trusted recovery driver・`contract_digests`仕様確定が残り、end-to-endの端末更新はまだ有効化できません。

R7 WAF限定防御とR8 SSH/画面共有は実装が確認できず、R6 Web観測は中央実装と製品outboxの接続が残っています。現行の有効化判断は[production-gates.public.json](docs/release/production-gates.public.json)を正本にし、2026-10-24時点の実装台帳や2026-11-11時点のv3 acceptance ledgerを現行完了率として使わないでください。

## 本番適用

ユーザーは現在の自社Cloudflareアカウントと自社Mac1台、既存workers.dev環境の利用を指定済みです。候補を自動配備せず、FileVault・専用OSユーザー、性能・障害/復旧・鍵交換・撤去、Access/MFA、費用条件を該当段階ごとに確認します。[Macの具体的な準備手順](docs/runbooks/mac-production-preparation.md)を参照してください。新しい有料資源・プラン変更の許可は含みません。

全体レビューの既存基線は[2026-10-24結果](docs/release/full-review-20261024.md)に保持します。追加実装の試験・配布・実機受入は、その結果へ遡って混ぜません。
