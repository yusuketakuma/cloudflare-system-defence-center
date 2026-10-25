# R0 停止・結果不明・解除

現在は新規のローカル合成実装。**本番enforceは未受入・OFF**。この文書は実API操作や配備の承認ではない。

## 停止

1. 承認済み担当が主DBに対して `stopPolicy(db)` を実行する。policyをobserveへ変更しepochを進め、plannedをcanceled、送信確定後をrevoke_requestedにする操作と監査を同一batchで保存する。公開の管理APIはない。
2. MODE=observeは追加denyであり、再配備だけを即時停止の証拠にしない。未送信停止、in-flight、結果不明、解除待ち、manual_conflictをそれぞれ台帳で確認する。
3. ADD権限を縮小しても、残る解除担当の資格情報・Cron・receiptを先に消さない。イベントやlease行を削除して停止済みにしない。

## 照合と解除

Cronは解除・照合を先に試行し、Queue再投入と別のtry/catchで処理する。ADDとDELETEのreceiptは別行で履歴を保持する。dispatching/outcome_unknownのADDは自動再POSTしない。保存済みprovider operationを確認し、完全なページ取得とaccount/list/IP/owner commentの一致を照合する。

ADDがpending/running/unknownなら、現在itemが見えなくても解除完了にしない。遅延ADDを継続追跡する。owner commentの変更、複数一致、CIDR混在、不完全な取得は自動削除・不存在確定を止める。削除直前にも所有itemを再読する。providerにcompare-and-deleteがないため最終読取直後の外部編集との原子的照合は保証できず、実環境のdrift受入と運用上の排他が必要。

DELETEの応答喪失も別receiptに結果不明として残す。同じitemがまだ見えるだけで別attempt IDへ替えて再送しない。後着ADDが別の安定したitem IDを生成した場合は、旧DELETEが新IDへ作用しない保証の下で別の解除意図を記録する。ADDの終端確認と、その後のauthoritativeな完全取得による不在確認を両方満たす場合だけconfirmed_absentとし、scope/世代/時刻の証拠を保存する。

実Cloudflare adapterは排他的writer・snapshot整合性・item ID安定性の実運用受入を未確認として固定しているため、MODE/WRITES_ACCEPTEDを変更しても自動mutationは拒否する。R0では合成providerの明示された保証で安全経路を検証し、実環境の残留は承認済み解除担当が確認する。R7前に単一writerの運用制約とAPIの限界を再評価する。

## 人による解決と移行

receiptや監査を保存できない、ADDのoperation IDが不明で終端を証明できない、期限を超えて残留、所有権が衝突した場合は固定codeとreceiptを担当へ提示する。秘密・自由文ログ・raw payloadは出力しない。何が不明か、許可された最小照合、再開条件を記録する。

0001/0002は新規基線のmigrationで、今後は書き換えない。hash追加前のイベントは原本を推測せず再送を409で拒否する。IP単独主キーというR0の制約は残るため、完了した同一IPを別leaseへ無断転用しない（R7で資産付きの履歴schemaへ移行する）。

照合は1回100行・期限順に制限している。R0は単一account・active上限100以下が前提。複数accountへ広げる前に、古い未解決行が新しい行を飢餓させないカーソル/公平性を受入する。manual_conflictやconfirmed_absentは古い並行照合で自動復活させず、人の解決gateを保持する。

## 根拠

[D1 batch](https://developers.cloudflare.com/d1/worker-api/d1-database/) の原子的実行と通常bindingのprimary経路、[Lists API](https://developers.cloudflare.com/waf/tools/lists/lists-api/) の非同期更新・429を2026-10-22に公式本文で確認した。実Cloudflareの挙動を合成試験だけで受入済みとしない。

Oracleの設計助言を[Lists endpoints](https://developers.cloudflare.com/waf/tools/lists/lists-api/endpoints/) と[Get list items](https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/list/) で照合した。POSTが既存commentを置換し、DELETEがitem ID指定で、IP検索が文字列prefixである点を確認した。再読だけでは共有writerとのTOCTOUを解消できない。実APIのFIFO説明と、受理前の遅配・結果不明を区別し、合成モデルの敵対的遅配を実APIで観測した結果とは称さない。
