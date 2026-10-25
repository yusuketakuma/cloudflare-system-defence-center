# PR06 最終通信状態観測

2026-10-24。判定：**約24時間の固定項目の観測で異常記録なし。正式なR1受入は未完了。**

原CSVと引継ぎ後CSVを保持し、byte数・SHA-256を[結果票](r1-pr06-final-observation.json)へ固定した。2026-10-23 00:13:06〜2026-10-24 00:13:04 JST、86,398秒・290標本。sequenceは5→278で逆行・1超の飛びなし。last_resultは全標本SDC_ACCEPTED、clock正常、dropped 0、ジョブloaded。継続217標本のread_codeは全てOK。旧73標本は固定項目の欠損なし（read_code列なし）。最大観測間隔301秒。

これは全HTTP要求の成功率や、CPU/RSS/FD・実通信量の測定ではない。観測途中にtransport/Pythonが更新されているため、同一buildの24時間負荷試験とは扱わない。予定期限は経過しobserver PIDは存在しないが、終了codeの永続receiptは取得していない。最後の標本時刻は予定期限より1秒前。

残件は性能予算、非PHI代表処理の接続前後比較、offline/鍵交換中断/取消競合/撤去・復旧、正式なMac・Cloudflareの環境条件。[本番移行の阻害台帳](production-gates.md)で追跡する。既存の開発継続受入は維持し、この結果だけで本番有効化しない。
