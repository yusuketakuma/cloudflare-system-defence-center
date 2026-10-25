# ADR 0014: R4c-2 設定差分の中央ローカル実装

日付: 2026-10-24。状態: 中央ローカル実装の設計判断。実機・真正な pin の配布・製品 owner の登録・顧客での有効化は対象外。

[ADR-0003](0003-user-test-acceptance.md)（全仕様の実装継続）の範囲で、R4c-2（v2.1 §07、SUP-05/06、SUP-T11〜T14）を中央のローカル実装として進める。具体的な形は[設計](../design/r4c-configuration.md)に置く。R1、R4a/R4b/R4c-1 の wire・署名family・vector、provision v1 は変更しない。

## 判断

1. **対象は登録した1つの profile の1キーだけ。** `support-poll` の `poll_interval_seconds` を、30秒または60秒にする。期間は最長30分で、期間が終わったら戻す。認証・送信先・患者業務・R1・秘密値・実行path は対象外。全置換、任意の Patch・path・shell、伏字を含む抜粋による書き戻しは受け付けない。
2. **基準は R4c-1 の available な config_excerpt。** 全bytes の digest と version を照合したものだけを使う。`base_revision` か現在値が不明なら、提案を作らない。転送の同意や設定抜粋を、適用の許可に読み替えない。
3. **手順は R4b の順序をそのまま使う。** 個別承認 → 署名した preview → 端末が耐久保存した変更 receipt の申告 → DB 時刻での accept ACK → operation → 単一 admission → 最長30秒の grant。grant の CAS では、現在の全権限（案件同意と個別変更の承認者は同一人物でもよいが、権限は別々に検査する）、変更 receipt、全世代、絶対期限、admission と grant 要求で端末が申告した現在 revision と base_revision の一致を再検査する。base_revision が一致しなければ 409 として、再取得・再承認に戻す。
4. **効果の絶対期限は一度だけ固定する。** 提案の時点で、intent を hash する前に `effect_expires_at` を min(提案時刻＋期間、case・同意・監視契約の期限) と決め、intent の一部にする。承認はその hash を承認して期限前であることを検査するだけで、再計算しない。以後のすべての記録が同じ値を保持し、再送や再起動で数え直さない。画面にはこの絶対期限を表示する。期間の終了・取消の後に戻す動作は、元の承認に含めた条件付きの cleanup（固定した `from` へ戻すだけ、自分の世代が現在値の場合だけ）であり、新しい変更許可ではない。
5. **適用・確認・復帰は製品 owner が行う。** lock を取った後と、副作用の直前に再検査し、原子的に書き込む。実行中の設定を確認し、「自分の世代が現在値である場合だけ戻す」。中央はこれを代行しない。結果が不明なら receipt の照合だけを行い、無条件の再適用も、成功に見せかけることもしない。
6. **端末ごとの未解決操作枠は、R4a の診断・R4b の再起動と共有する。** 新しい migration で、3つの表の間の trigger を追加する。過去の migration は編集しない。枠を保持する状態と解放する状態は、設計書 §3.2 の表で固定する（SPENT・applying・unknown・restore_unknown は期限だけで解放しない。verified は元に戻った証拠ではない。restore_conflict は復帰の成功ではなく、製品 owner による writer 終端の固定 receipt が無ければ restore_unknown として保持する）。
7. **署名は新しい閉じた family と専用の鍵。** 旧 purpose・旧 family・provision v1 への黙った fallback はしない。端末への真正な pin の配布と、owner の登録（DB 外の policy と authority の CAS）は、未受入の gate として残す。
8. **期限・取消の後の報告は固定 metadata だけ。** grant 前の既知照会と、消費した後の receipt 照会を分ける。`report:null` を未実行とみなさない。期限・取消の後は、すでに grant を消費した operation の適用結果・復帰結果（revision と実行中設定 witness）だけを、現在の device・鍵・realm の認証で受け付ける。新しい収集や適用の権限は加えない。
9. **復元時は閉じたまま扱う。** DB 外の `REALM_EPOCH` と既存の quarantine を基線にし、旧 realm の承認・grant・receipt を再開しない。

## 結果と制約

実装は、CONTRACT（登録表、型付き payload、署名）→ CENTRAL（0017、API、Console、未解決枠、retention）の順に分け、それぞれ独立の review と VERIFY を必須とする。MCS 側の適用 owner は、製品 repo の所有者が実装・受入する。合成での成功は、製品側の lock・原子書込み・復帰、実機、顧客での有効化を証明しない。この判断は、配備・鍵の発行・追加費用・他repo の所有移譲を許可しない。
