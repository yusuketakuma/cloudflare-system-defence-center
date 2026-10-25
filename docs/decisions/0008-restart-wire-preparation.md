# ADR-0008: R4bの個別変更契約を独立部品で固定する

2026-10-23。採用、ローカル契約部品のみ。中央API・DB・製品ownerへの接続、実機受入、有効化は未完。

## 根拠

MCS所有者fc8552ecは、固定9d7029b6/base2627c7ffでR4aの永続receipt・同一alive continuation・grant/STARTED・provider・report/status異常回復を1292合成で接続済みと報告した。fake transport/provider/verifierと独立OS PS256の範囲であり、実HTTP・鍵配布・実機ではない。CR1のCLI config破損時stop/status可用性minor修正候補は別に検証中。watchをR4aの追加gateにしない。

[ADR-0006](0006-support-contract-preparation.md)の段階順とruntime接続gateを保ち、独立したR4bの閉じた型・hash・署名部品まで準備範囲を広げる。R4aの完成宣言やCLI最終票を捏造せず、実行経路は接続しない。既存のR4a契約を広げる互換fallbackを作らない。

## 決定

- [新wire候補](../design/r4b-restart-wire.md)で、安定intent→個別approval→署名preview→確認したpreview payload hashとローカル変更receipt hash→accept→operation hashの非循環な順序を使う。診断同意を変更許可へ昇格させない。previewの5分は初回accept窓で、30秒grantは開始窓。再送で期限・開始予算を増やさない。
- 新PS256の3purposeと独立pin allowlistを使用する。旧R4a JSON/vector/7route/署名allowlistは不変。CJSONや厳格JSON・UUID等は既存実装を再利用し、登録済みtypeを検証する内部署名helperに限定する。
- MCS82b8fb14のowner境界を受け、v1は既存Runtime自身の単一生存continuationが最終grantを取得してdrainへ入る方式だけとする。foregroundでgrantを先取りしmailboxへ保存する方式を含めない。RAM予約・SPENT耐久化後の最終検査・native commandの同期受付と実寿命・update入口との短いCAS/barrierは製品ownerで受け入れる。
- service/profile/revisionの現在登録、全scope/epoch、receipt、独立expectedを照合する部品を作る。構造・署名・hashだけで現在DB許可、人の確認、真正owner、生存continuationを証明したことにしない。登録とDB current-guard/単一未解決枠/取消/保持はruntime接続時に実装する。
- SPENT、実開始、drain、実OS終了、因果的な後継、readyを別の証拠として扱う。既存supervisorのexit→当該launch対応と、そのlaunch IDを返したsuccessorを検証できない場合はunknown。新世代やmarker転記で成功を補わず、新launcherを追加しない。causal_evidence_supportedは明示的な登録能力で、falseなら成功確定を拒否する。

## 助言・検証・残件

Oracle `restart-consent-hash-dag`（browser/GPT-6-pro/Pro、2026-10-23 11:41:34 UTC完了）へ一般設計のみを送り、私有sourceや実データは添付しなかった。[助言](../../test-results/r4b-wire-oracle-design.md)をhash/時刻/個別receipt/因果証拠の反証へ照合する。device HMAC秘密のhash送信や、新launcher、中央closeによる既発行grantの即時回収という仮定は採用しない。

中央API・管理画面・current-guard/CAS・migration・service登録、製品ownerのnative/update競合と実終了追跡、実HTTP・実鍵・実機・配備・顧客有効化は未受入。契約部品の結果は段階全体とは別の票に固定する。

MCS本番の時間超過警報ca52d67fを受け、新しい重い試験はMCS担当への通知とslot調整後に一括実行する。既存427成功は同じ旧sourceにだけ再利用し、新部品を実行済みと扱わない。
