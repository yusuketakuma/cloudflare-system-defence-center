# ADR-0006: 後続支援機能の契約部品を独立して準備する

2026-10-23。**採用（ローカルの契約部品のみ）**。

## 背景

R4a中央の実装と344件の合成結果は固定済みで、分離したMCS担当が製品のtransport・runner・ローカル同意を接続中。追加仕様v2.1には型付きartifactの容量・期限・再試行・不変IDが定義され、MCS所有者から再起動ownerの世代・時刻単位・drain副作用の静的事実も届いた。

これらの検査部品は既存の診断経路を変えずに実装できる。一方、部品の成功を段階全体の完成や後続機能の有効化へ昇格させてはならない。

## 決定

1. 開発の主系列はR0→R1→R2→R3→R4a→R4b→R4c-1→R4c-2→R5のまま維持する。後続段階のAPI接続・実機受入・有効化は、前段階のgateを満たしてから行う。
2. R4bは対象計画と新鮮なowner観測の閉じた検査、R4c-1はartifact manifest・transfer descriptor・登録情報・ID不変性の検査に限り、純粋な部品を先に実装する。現在の署名dispatcher、case同意、routes、migration、R2 binding、製品ownerへは接続しない。
3. R4b計画は対象runtime世代と副作用profileを束縛し、15秒以内のowner観測はgrant前と実開始直前に取り直す。構造検査をowner真正性・変更同意・一回開始の証明にしない。候補serviceは未登録のまま。
4. R4cの登録情報と期待scopeは、将来のcallerが独立した認証・登録正本から渡す。自己申告Content-Type・生成元・scopeだけでは許可しない。本文DTO検査、予約quota、同一bytesのreceipt、D1/R2照合・削除は後続実装で受け入れる。
5. 状態列挙と終端からの復活拒否は完全なstate machineではない。DBの現在許可・revision CAS、writer終端証拠、削除確認を省略しない。受領・保存を適用成功へ変えない。

## 結果と制約

部品のcode・schema・合成試験の証拠を段階全体とは別に記録する。R4b/R4cの`implementation_complete`・`synthetic_tested`・実機受入・顧客有効化はfalseを維持し、部品の対象外を残件として追跡する。R1 heartbeat、現在の共通署名vector、R4aの公開契約は変更しない。

この判断はCloudflareへの配備、追加費用、サービス再起動、製品repoの所有権移譲を許可しない。
