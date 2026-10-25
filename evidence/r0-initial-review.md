# R0 独立レビュー（初回）

担当: 同タブClaude。2026-10-22 11:14:43〜11:15:15 UTC の agmsg 報告を進行役Codexが要約。読取り専用、コード変更・外部送信・試験再実行なし。

対象: `evidence/baseline.json`、tree `55b1a229de9c9324a8d99ee6ff7d1e71ac414a0b2f79edde2d861887c905d7d4`。開始・終了の24ファイルのhash一致。

R0-01〜08 / F01〜06についてgateを止める欠陥は見つからなかったが、L1 staleな並行照合による終端状態上書き、L2 PREEXISTING_ITEMの監査欠落、L3 複数account化時の100件期限順による飢餓を指摘。親から共有したA1 slow-body時刻、A2 regexによる入力型の暗黙変換、A3 HTTPS未強制も検証し不一致を確認。

L1/L2/A1/A2/A3を6つの実際の回帰関数で再現し、修正前に6失敗を記録。修正後は全55関数が隔離環境で成功。L3はR0の単一account・active上限100以下という前提と後続の公平性gateをrunbookへ記録した。

確認範囲: CAS/現在許可/期限/容量、原子的intent/監査、結果不明・再送禁止、単調な取消、独立解除、receipt分離、late ADD、owned item/IP/pagination、hash衝突・保守移行、実provider write無効化。未確認: testの全assert詳細、51T/24F割当の内容、実Cloudflare/D1、実負荷、IPv4-mapped IPv6の実API表記、D1のPRAGMA扱い。これは第三者監査・実環境受入ではない。

修正候補 `evidence/r0-candidate-2.json` の変更箇所を同じ独立担当へ再確認依頼する。初回レビューだけで変更後の受入を確定しない。
