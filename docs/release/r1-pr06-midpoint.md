# PR06 半日時点の判定（2026-10-23）

## 結論

**通信の継続観測は良好。R2への移行は保留し、R1の残る受入を進める。** ユーザーの「問題なければ次のフェーズに移行する」は、未測定項目を成功に置き換える指示とは扱わない。v2.0 §16、v2.1 §09の段階gateを維持する。

## 実測結果

観測範囲は2026-10-23 00:13:06〜2026-10-23 14:03:55 JST、13時間50分、168標本。凍結した入力prefixのbyte数/hashは [機械可読結果](r1-pr06-midpoint.json) に記録した。

| 指標 | 観測結果 |
| --- | --- |
| sequence | 5→163、巻戻り0、1を超える飛越0 |
| last_result | 全標本SDC_ACCEPTED |
| 時計・破棄 | 全標本clock ok、dropped最大0 |
| SDCジョブ | 全標本loaded、現在のlast exit code 0 |
| 観測間隔 | 最大301秒。引継ぎの同一sequence再観測あり |
| tickプロセス | 観測時0〜1件。短時間ジョブの不在を停止と判定しない |
| 状態ファイル | 426〜781 bytes、最新428 bytes |

独立した読取り集計も同じ傾向を確認した。これは状態/sequenceの標本であり、全HTTP要求の成功率や未観測時の異常ゼロを保証しない。現在の端末側はseq 162・active・failures 0、未処理sendingなし、認証応答のserver_time診断は04:56:10 UTCに更新済み。保存済み状態遷移に失敗コードはない。

公開ingest healthは200/ok、未認証consoleは正確なAccess issuerへ302。D1直接照会はAPI code 7403で失敗し、Chrome再読込み用の操作経路もtimeoutしたため、今回の中央DB直読/画面再確認は未実施。管理画面へのログイン完了とCLIの照会成功を混同しない。

## 版とリポジトリ

測定中に別のMCS既存作業で版が変わった。確認時HEADは`e541b697550d0da52fef027094a841c1139aa3a0`、09:52:50 JSTの`6d661cf1`にtransportのwall deadline変更がある。Pythonも当初3.14.8から現在3.14.9になっている。測定全体を同一候補・同一環境の24時間試験とは扱わない。

ユーザー指示に従い、CSDCは`/Users/yusuke/workspace/csdc`、Connector開発は独立cloneの`/Users/yusuke/workspace/hermes-mcs-sdc`へ分離した。[ADR-0002](../decisions/0002-repository-separation.md)を参照。現行Connectorを新cloneのプロジェクトrunnerでまとめて検証し、Python 3.14.9で関連90件成功。実データ/資格情報は与えず、live MCS・既存observer・サービスは変更していない。Cloud側は既存30ファイルのhash一致を確認し、無変更の89件suiteは再実行していない。

## 残件と次の作業

既存CSVはCPU/RSS p95、FD推移、実payload byte量、業務p95の測定を含まない。過去の1回CPU 0.11秒/RSS約30MiBはp95ではなく、接続前の業務基準値もない。現在もFileVault Off・人のOSユーザー1件で、専用ユーザー条件を満たさない。これらは観測時間が延びるだけでは解消しない。

R1内で性能計測と非PHIの業務比較、offline/鍵交換中断/失効競合/撤去を埋め、正式な環境・費用条件をそろえる。既存の状態観測は10/24 00:13:05 JSTまで継続する。未達を残したままR2や遠隔サポートの実装・配備へ進めず、受入条件を緩めない。
