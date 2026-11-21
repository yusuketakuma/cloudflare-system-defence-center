# 中央の固定エラーを確認する

2026-10-31。対象はCSDC中央のエラーで、MCSから送る診断イベントとは別である。D1障害時にも同じD1へ記録しようとせず、Workerの標準ログへ固定情報を出す。実配備と実環境のログ受領は未確認である。

## 出力される情報

既定のingest、Console、Support Broker、診断Brokerは、既存の `DIAGNOSTICS_ENABLED=true` の条件を満たす中央障害を、`fleet/diagnostics/platform-logs.js` へ渡す。出力は次の4項目に限る。

| 項目 | 内容 |
| --- | --- |
| `schema_version` | `sdc.diagnostics.platform-fault.v1` |
| `component` | ingest、console、support、diagnostics、retention、web、mcs-auto、mcs-auto-publicationの固定分類。呼出し側が渡した `*_UNAVAILABLE` コードは分類ごとに PLATFORM_CODES へ正規化される |
| `code` | D1_UNAVAILABLE、ACCESS_UNAVAILABLE、KEY_UNAVAILABLE、SIGNING_UNAVAILABLE、LIMITS_UNAVAILABLE、CONFIG_UNAVAILABLE、UNEXPECTEDの固定分類 |
| `bucket_start` | 10分単位に丸めた時刻。個々の要求時刻ではない |

例外文、要求本文、ヘッダー、URL、path、tenant・端末・案件のID、秘密値はアプリケーションからログへ渡さない。未知項目や分類、丸めていない時刻を渡すと出力を拒否する。分類は既存の処理が確定した範囲に限り、原因が不明な障害は `UNEXPECTED` とする。

機能が無効なら出力しない。wrangler例は `DIAGNOSTICS_ENABLED='false'` と `observability.enabled:false` が既定なので、既定配備ではplatform faultはどこにも残らない。既定構成で障害コードを残したい場合は、fleet scheduled の失敗が scope・段階ラベル付きで `audit_events`(action `SCHEDULER_FAILED`)へ記録される経路を使うか、Workerのobservabilityを有効化してobserverを結線する。既存factoryの `observer=null` も維持する。独立したobserverを渡す構成では、その受領条件を別に確認する。

なお、HTTPエラーのstatus/code対応はworker間で意図的に揃えていない面がある（例: R0は未知pathを404 `NOT_FOUND`・非POSTを405 `METHOD_NOT_ALLOWED`で返すが、fleetのconsole/ingestは両方とも400 `UNKNOWN_ROUTE`）。各workerの応答はそれぞれのcontract文書（例: `contracts/r0-v1.md`）に従う。

## 実環境で確認する手順

1. 適用対象のWorker版と診断フラグを確認する。ローカルの合成試験結果を配備済みの証拠にしない。
2. 承認済みのCloudflare accountで対象Workerを開き、ログに上のschema・分類・時刻が現れたか確認する。稼働中のDBを壊したり、業務要求へ故障を注入したりして試さない。
3. 出力がなければ、障害がなかった、フラグが無効、未配備、閲覧中の対象が違う、取得が不完全などの可能性を区別する。0件だけで正常と判定しない。

[Cloudflareのリアルタイムログ](https://developers.cloudflare.com/workers/observability/logs/real-time-logs/)は保存されず、高負荷時にはsamplingで欠落する場合がある。標準ログへの書込みが成功しても、運用者の受領・永続保存・警報送信を証明しない。

Cloudflareのログイベントには、アプリケーションが出す固定4項目とは別に、プラットフォーム側の要求metadataが含まれる場合がある。raw tailやログ全体をエージェント間の連絡、fixture、公開資料へ貼らない。確認の連絡は固定分類と取得の成否だけに限定する。

## 保存・通知の設定を変える場合

[Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/)への保存は、observability設定を変えて再配備する別操作である。現行の設定例は `observability.enabled=false` を保持する。この実装はログ保存、外部通知、追加費用を自動で有効にしない。

保存や警報が必要になった場合は、対象account、保持、費用、要求metadataの扱い、運用担当への受領照合を確定する。リクエストの記録を無効にする設定も、それだけで全metadataが除かれると推測しない。送信結果が不明なときに別IDで再送したり、ログにないことを復旧の証拠にしたりしない。
