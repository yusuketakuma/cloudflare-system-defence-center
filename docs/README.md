# docs/ の歩き方

| フォルダ | 内容 |
| --- | --- |
| `docs/specs/` | 正式仕様。追加仕様は既存仕様を上書きせず保存する |
| `docs/decisions/` | 設計判断の記録（ADR）。`NNNN-タイトル.md` の連番で追加する |
| `docs/agents/` | Codex・Claude の agmsg 連携規約 |

実装状況は [準備状況](release/readiness.md) と [全仕様の台帳](release/implementation-matrix.md) を参照してください。R3の [顧客分離設計](design/r3-tenancy.md)、[導入・停止・復旧手順](runbooks/r3-customer-lifecycle.md)、[分離したConnector候補](../integrations/hermes-mcs/README.md) もここから確認できます。

現在のMCSとの接続・診断・遠隔対処の不足と受入条件は、[完成に向けた計画](design/mcs-connection-completion.md)を参照してください。過去の部品結果と、現在の製品入口から結果照合までの接続状況を区別しています。

R4aの中央コード・機械契約は[344件の合成結果](release/r4a-results.json)を固定しました。製品側runner/watchは所有者報告の固定43f624b1で1333合成成功。実HTTP相互接続・Mac実機受入・配備・顧客有効化は未実施、既定OFFです。[R4契約](design/r4-support-contract.md)、[R4a運用手順](runbooks/r4a-support.md)、[OpenAPI](api/support-openapi.yaml)、[制御schema](../contracts/support/control.schema.json)、[operation/approval/grant schema](../contracts/support/operation.schema.json)、[診断schema](../contracts/support/diagnostic-result.schema.json)を参照してください。制御・署名vectorの存在を全SUP受入の完了とは扱いません。

## 仕様書

- [実装着手仕様 v2.0](specs/implementation-v2.0.md)
- [双方向データ連携・遠隔サポート 追加仕様 v2.1](specs/remote-support-v2.1.md) — 2026-10-23提供。仕様と受入条件の追加のみ。R0→R1の順序とR1の送信専用契約を維持し、実装・配備・OpenAPI／Schema更新は含まない。

v2.1本文は提供内容を保持し、見出しをMarkdown化した。［B01］の参照SHA-256は `3969e7e524eba6b8c86c6b8f3242cb1580171be81ecaa1cb0b20dd40cf8d0e12`。保存済みv2.0の実測SHA-256は `f7fbbc17fe0607efd28f6ae6262e13f5f0b5b4620b08af076db487c8176cbccd` で一致しないため、参照原本との同一性は未確認。本文の参照値は書き換えていない。


[R4c-1の型付き転送設計](design/r4c-transfer.md)のmetadata部品は、[16件の合成結果](release/r4c-contract-results.json)を履歴として保持しています。その後、本文DTO、認証API、保存・保持・照合を含む[中央ローカル実装](release/r4c-central-results.json)を受け入れました。製品provider、実R2、真正な鍵配布、配備の受入とは別です。

- [R4a 初回同意・受領照合の中央344件結果](release/r4a-bootstrap-results.json) — 合成検証。製品runner・実機・配備は未完。

- [R4b 承認付き再起動の接続契約](design/r4b-restart-contract.md) — ownerの静的事実を受領し、対象計画・新鮮なowner観測の純検査部品[14件](release/r4b-contract-results.json)を固定。service登録・個別変更同意・owner一回開始・因果receiptは未接続。
- [ADR-0006 契約部品の独立準備](decisions/0006-support-contract-preparation.md) — 追加30件と既存344件を一括検証して374成功、94path/hash一致。既存R4aの公開契約は不変。段階順・実機・有効化のgateを維持。

- [R4a 既知pregrant receiptの照合結果](release/r4a-pregrant-status-results.json) — status全15件。本文・grantを返さず、local未開始証拠と中央terminalを合わせて復旧する。control schema/OpenAPIは説明digestのみ更新。
- [R6 Web観測の境界](design/r6-web-boundary.md) / [中央component結果](release/r6-central-results.json) / [ADR-0007](decisions/0007-independent-web-observer.md) — 専用HMAC・登録asset・閲覧grant・quota・保持。追加の[Console結果](release/r6-console-results.json)を含め中央60件・一括537合成成功、製品outbox・実配置・実asset受入・有効化は未完。

- [R4b 個別変更wire候補](design/r4b-restart-wire.md) / [ADR-0008](decisions/0008-restart-wire-preparation.md) / [結果](release/r4b-wire-results.json) — 型/hash/署名componentの38件を含む一括465/465成功、109path前後hash一致。中央API/DB・製品owner・実機には未接続。

- [R4b 中央API・DBの統合結果](release/r4b-central-results.json) / [ADR-0009](decisions/0009-restart-central-integration.md) / [OpenAPI](api/restart-openapi.yaml) — 現在の中央候補。新58件を含む523/523成功、116path/hash一致。登録・個別変更同意・現在許可CAS・共有未解決枠・Console・保持を接続。製品Runtimeと実機・配備は未完。上の部品結果は各時点の履歴。

- [本番適用前の阻害台帳](release/production-gates.md) / [ADR-0010](decisions/0010-conditional-production-acceptance.md) — 自社Cloudflare＋Mac1台、全該当阻害解消後の適用を承認済み。ドメイン・追加費用は後決め、実機/環境gateを維持。
- [PR06 最終通信状態観測](release/r1-pr06-final-observation.md) — 約24時間290標本で固定項目の異常記録なし。性能・全HTTP成功率・正式R1受入とは別。

- [R4b 初回登録基線の取得](design/r4b-registration-read.md) / [ADR-0011](decisions/0011-restart-registration-read.md) / [追加OpenAPI](api/restart-registration-openapi.yaml) / [結果票](release/r4b-registration-results.json) — 保存済み案件receiptに束縛して現在のservice revisionを取得する追加1 POST。旧R4a/R4b契約は維持。真正origin/pin配布、製品caller、実機・配備は別途受入。
- [R5 署名付きリリースの設計](design/r5-release-updates.md) / [R5a 契約構成](design/r5a-contract-layout.md) / [部品結果](release/r5a-contract-results.json) — 1014/1014は純契約と署名部品の履歴です。その後、[中央の配布API・耐久state](release/r5a-central-results.json)と[適用認可の中央実装](release/r5b-central-results.json)を接続しています。製品の本番入口・真正root配布・実機での更新完了は別に受け入れ、更新はOFFを維持します。

Consoleの画面設計と段階計画は [Console UI/UX 再構築の設計](design/console-ux.md) を参照してください。
