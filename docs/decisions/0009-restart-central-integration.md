# ADR 0009: R4b 中央API・永続状態の接続

日付: 2026-10-23。状態: 中央ローカル実装・合成受入済み（523件、失敗・skip 0）。実機受入・配備・有効化は別。

## 判断

固定済み restart wire v1 の3 JSONを変更せず、専用のAPI schema・vectors・OpenAPIを追加する。既存R4aのroute・request/response shape・署名用途は維持する。中央の追加先は同じSupport Broker/Consoleとmigration 0013であり、製品コードはMCS所有リポジトリに残す。

サービス登録、受動inspection、操作、個別変更preview/accept、要求receipt、結果を専用テーブルへ保存する。診断と再起動は端末単位の未解決枠を共有し、受付CASと双方向DB triggerで重複を拒否する。ケース取消・世代変更、登録失効、期限清掃はgrant未消費の4状態だけを終端化する。消費済み・実行中・unknownは期限だけで解除しない。

## 認可と開始

登録は現在の顧客管理者/自社owner、対象案件の同意・端末・期間に限定する。固定service/effects以外は受理しない。inspectionはローカルplanning同意の申告で、変更許可ではない。個別approval→署名preview→端末で耐久保存した変更receiptの申告→DB時刻のaccept ACK→operation→単一admission→最大30秒grantという順序を強制する。

grant CASでは現在のcase、assignee、両承認者、登録、鍵/claim/全世代、受領済み変更receipt、期限を再検査する。15秒以内の受動preflightと同じ稼働世代を要求し、開始窓を各許可期限と初回acceptから15分以内へ制限する。原子化するのは中央の許可とreceipt保存であり、OS再起動との分散トランザクションではない。製品は同じ生存Runtime継続で最終確認し、一度だけ開始する。

DB時計は秒精度のため、acceptの時刻はDB commit時刻と認証済みサーバー自身の時刻snapshotの大きい方を保存する。snapshotがDB秒区間内かつpreview/accept期限内であることをCASで確認する。同じ秒のgrant発行もサーバーのミリ秒を保ち、ローカル確認→ACK→grantの時刻が切捨てだけで逆転しないようにする。preflight鮮度とgrant期限はDB秒区間の末尾でも有効な場合だけ受理するため、境界では最大999ms早く拒否し得る。Macと中央の時計差全般を補正する機能ではない。

## 結果と取消

完全な終了→後継起動→readinessの因果証拠がある場合だけ成功、またはreadiness失敗を終端化する。部分的な失敗はunknownを維持する。中央の構文/結合検査はOS証拠の独立取得を意味しない。case終了後は新しい結果本文を拒否し、既知report ACK照合と消費済みreceiptのunknown/null更新だけを許可する。

statusは現在のdevice/key/realm/全scopeに束縛し、既知消費済みreceiptまたは原子的にadmit済みのpregrant receiptだけを返す。report:nullは未開始の証拠ではない。終了済みcaseでも現認証を再確認し、監査commit後の取消も再読取りで拒否する。

## 運用境界

新しい署名設定は `SUPPORT_RESTART_PINNED_KEYS`、`SUPPORT_RESTART_PRIVATE_KEY`、`SUPPORT_RESTART_SIGNING_KID`。旧鍵設定へのfallbackはない。今回のfixturesは合成鍵だけで、実鍵の配布・Mac/Cloudflare受入・サービス操作は含めない。結果本文は7日で読取り拒否・NULL化し、冪等性のtombstoneと監査は保持する。実DBへのmigrationは配備時に別途適用する。
