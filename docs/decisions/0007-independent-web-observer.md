# ADR-0007: R6観測専用の中央経路を独立して実装する

2026-10-23。**採用・ローカル実装のみ**。

## 根拠と段階順

v2.0第26章はR6をR3後に独立開始でき、同時のrelease段階は原則一つとしている。現在R4aの中央契約は固定済みで、MCSが製品runnerを所有する。R6の中央開発を独立したローカル作業として進め、release・配備・有効化は行わない。R4a→R4b→R4c→R5の依存は変更しない。

ZAITAKU所有者のsource回答`e7288297aa094961bbedd8e846da1638`（HEAD `e21ff42bc0a51aeafd9137b2475ec3144b86a98c`、clean）は、臨床・共通マスター・shareの三つの資産/認証境界を報告した。臨床の三つの拒否codeと既存PDF/通知outboxの所有箇所は確認されたが、実配備、host/zone、Access policy、sampling、CSDC用outboxはunknown。根拠を他二Workerや実配置へ広げない。

## 決定

- R0のraw-IPイベント/outbox/leaseへ流さず、専用Worker・HMAC用途・登録asset/producer/credential・明示`web.read`・quotaを持つ。R1 heartbeat、fleet/support grant、WAF、Queueは拡張しない。共通D1のguard/transaction builderと固定検証だけを再利用する。
- 初期Workerは固定`WEB_ASSET_ID`一つだけを扱う。完全scopeとapp/boundaryは独立した登録から解決し、bodyと照合する。実asset登録は現配置・所有者・停止方法・deployment証拠を確認する運用工程で、fixtureや型検査から自動登録しない。登録APIは追加せず、初期設定の承認済み運用へ残す。
- applicationの三拒否とaccess_edgeの認証観測を固定codeで分離。後者をoriginの401/403から推測しない。coverageは登録cap以内の**生成元の申告**であり、欠落ゼロ・完全取得の立証ではない。無通知をゼロ件にしない。IP/主体ID/任意path/実ログ/秘密/PHIをDTOに含めない。
- 現在のrealm/tenant/asset/producer/credential・scope/cap・期限をDBの受入commitで再検査し、全書込みを同じ成功条件へ従属させる。同ID同raw bytesは元receipt、別bytesは409。credential/epoch変更でIDの重複排除を分割しない。受領は防御・業務認証・全件観測の成功を意味しない。
- 新規イベント予算、受理request予算、閲覧request予算を分離し、asset内のproducer/viewerで合算する。受入DB時刻の固定分窓・UTC日を使う。再試行はevent予算へ再加算しないがrequest予算は消費し、上限時は429となる。R1のusageとは別に保存する。値は登録時に明示し、実負荷・費用の受入前に有効化しない。
- payloadの期限は初回受入時に固定し、cleanup前でも期限到達で閲覧拒否。NULL化後に再送・再許可で復活させない。ID/hash/receipt墓標と登録identityは保持し、別asset/producer/keyへ再割当てしない。key IDのsecret差替えを禁止し、更新は新ID・keyring revision・現在DB資格で行う。
- 取得はバッファし、現在membershipと専用grant、返却行の期限を最終DB commitで照合してから返す。その確定後の取消で送信済みbytesを回収する保証はしない。JWTの署名・期限検証は外部Accessセッションの即時取消を独立に証明しない。

## 検証と残件

一般化した設計だけをOracle `web-observatio-authorizat-design`（browser/GPT-6-pro/Pro、2026-10-23）へ相談した。[助言](../../test-results/r6-oracle-design.md)は実装・実D1受入の証拠ではない。CASが0行でも後続書込みを走らせないこと、event/request予算の分離、鍵ID再割当て禁止、取消の最終判定点をコードと反証試験へ照合する。

実D1のprimary/replica・transaction・復元後失効照合、Key/Access設定、実配備、製品の非同期outboxと保持・負荷、Console UI、実asset有効化は未受入。既存の共通マスターへのtenant lease確認は別契約であり、R6のために変更しない。共有D1の物理的な負荷や費用まで独立しているとは保証しない。
