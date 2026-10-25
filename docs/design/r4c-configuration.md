# R4c-2: 許可キーの設定差分を提案・承認・適用する

作成日: 2026-10-24。状態: **R4C2-CONTRACT（schema・vector・型付き検証・署名）は793件で受入済み。CENTRAL（0017・API・Console）も独立レビューと最終904件・有効化した合成画面の確認でローカル受入済み。製品owner・実環境・有効化は未受入**。[契約結果](../release/r4c-configuration-contract-results.json)、判断は [ADR-0014](../decisions/0014-r4c-configuration-local-integration.md)。

[v2.1](../specs/remote-support-v2.1.md)（[docs/README](../README.md) が入口とする版。見出しだけを Markdown 化した同内容の `bidirectional-support-v2.1.md` もある）§07（設定変更と修正資材の安全な適用）と §05（設定適用の状態）、SUP-05/06、受入 SUP-T11〜T14 を具体化する。契約層の schema・vector・検証・署名コードと合成試験を追加した。API、DDL、Consoleの中央ローカル結果は[中央受入票](../release/r4c-configuration-central-results.json)で別に記録する。実鍵発行・真正pin配布、製品owner、配備、実機受入は未実施。R1 heartbeat、R4a/R4b/R4c-1 の wire・署名family・vector、provision v1 の profile は変更しない。

## 1. 対象と除外

初期 profile は `support-poll` の1つだけ。キーは `poll_interval_seconds` の1つだけで、値は `30` または `60`。承認した期間の間だけ変更し、期間が終わったら元の値へ戻す。

| profile登録の項目 | support-poll の値 |
| --- | --- |
| `config_profile_id` | `support-poll` |
| キー・型・値域 | `poll_interval_seconds`：整数、`30` か `60` |
| 副作用 | 支援照会の周期だけ。患者処理・認証・送信先・MCS 取得方針・秘密鍵・実行path・LLM 指示には触れない |
| 再起動 | 不要。再起動が必要な設定は、この profile に登録しない（必要な場合は R4b の別承認に回す） |
| 適用担当 | 製品の設定 owner（MCS 所有）。中央は適用しない |
| 回復 | 「自分の変更世代が現在値である場合だけ戻す」。競合したら止めて、人が判断する |
| 最長期間 | 30分。提案時点で `effect_expires_at` = min(提案時刻＋期間、case の期限、案件同意の期限、監視契約の期限) と固定する（§3.1）。後続の承認・ACK・grant の期限はこの値を超えない |

対象外：認証・送信先・患者業務・R1 の設定、設定ファイル全体の置換、任意の JSON Patch・path・shell、伏字や省略を含む設定抜粋による書き戻し、コード・依存・辞書・動作ルール・実行可能 template（R5 の対象）。

## 2. 基準（base）の取り方

基準は、R4c-1 で端末から受け取った `config_excerpt`（`sdc.support.config-excerpt.v1`）のうち、同じ case の `available` な artifact だけとする。R2 から全bytes を取得して digest と version を照合し、`base_revision` と現在値を読む。`base_revision` か現在値が `null`（不明）の場合は、提案を作らない。excerpt は参照用の抜粋であり、書き戻しの材料にはしない。

## 3. 提案・承認・同意・実行の流れ

R4b（[ADR-0009](../decisions/0009-restart-central-integration.md)）の順序を、そのまま設定用に使う。

1. **提案**（管理画面、case.operate の要求者）：`proposal_id`、`case_id`、`device_id`、`excerpt_transfer_id`、`config_profile_id`、`changes`（`[{key, from, to}]`、1件だけ）、`duration_ms` を受け取る。中央は登録表と excerpt から `from` と `base_revision` を照合し、`to` が値域内で `from` と異なることを確認する。
2. **承認**（case.approve）：intent hash を束縛する。束縛する対象は、profile、changes、base_revision、期間、戻す方針、device/key/claim、realm・policy・device・case・local consent の各世代、期限。同一人物による提案・承認は、既存の R4 と同じく許すが、それぞれの役割の現在権限は別々に検査する。
3. **署名した preview**：端末が顧客に、変更前後・影響・対象・期間を表示する。preview の有効開始は、個別承認の有効開始より前にしない。顧客がローカルで同意し、その変更 receipt を端末が耐久保存したと申告する。中央は DB 時刻で accept の ACK を返す。
4. **operation → 単一 admission → grant**：grant の有効期間は最長30秒。grant の CAS では、現在の case、担当者、案件同意と個別変更の承認者（同一人物でもよいが、それぞれの役割の現在権限を別々に検査する）、受領済みの変更 receipt、鍵・claim・全世代、§3.1 の絶対期限を再検査する。base_revision は、admission のときと grant 要求のときに端末が申告する現在 revision の両方と一致しなければならない（§3.3）。
5. **適用**（製品 owner）：既存 owner の lock を取ってから、現在の revision とローカル許可を再確認し、副作用の直前にもう一度確認してから grant を消費する。原子的に書き込み、新しい世代を作り、実際に動いている設定を確認する。
6. **報告**：`applied`（新しい revision、確認した値）、`failed`（固定 code）、`unknown` のいずれか。受領・保存しただけでは applied にしない。値が存在することを確認しただけでは verified にしない。

状態は v2.1 §05 のとおり、`proposed → approved → granted → applying → applied → verified / failed / unknown` とする。期間が終わったときの復帰は、§3.2 の別の状態として記録する。

### 3.1 絶対期限（効果の期限）は一度だけ固定する

**提案の時点で**、提案の intent を hash する前に `effect_expires_at` = min(提案時刻 + `duration_ms`、case の `expires_at`、案件同意の期限、顧客の監視契約の期限) を決め、intent の一部として hash する。承認は、R4b と同じく、その intent hash を承認するだけで、期限を再計算したり intent を変えたりしない（承認時点でまだ期限前であることを検査する）。approval・preview・ローカルの変更 receipt・operation・grant は、すべて同じ値をそのまま保持する。2段階の hash は新設しない。管理画面と端末の preview には、この絶対期限を時刻として表示する。再送、遅れて届いた ACK、grant の再照合、プロセスの再起動、端末の再起動によって、30分を数え直すことはない。grant の期限と preview の期限は、これとは別の短い期限で、`effect_expires_at` を超えない。

期間の終了と、取消（case の close、同意の取消、変更の取消、realm の quarantine）は、どちらも「戻す」きっかけになる。戻す動作は、元の承認に最初から含めた**条件付きの cleanup** であり、新しい変更の許可ではない。
- 戻す先は、承認で固定した `from` の値だけ。
- 戻してよいのは、現在の revision が、自分の適用した世代（`applied_revision`）と一致する場合だけ。製品 owner は lock を取った後と、書き込む直前にこれを確認する。
- 一致しない（別の変更が入った）場合は、書き込まずに停止し、`restore_conflict` として記録して人の判断に回す。revision が違うことだけで、変更が止まった、または元の値に戻ったと証明したことにはしない（§3.2）。
- 戻す操作では、新しい grant や中央の現在権限を要求しない。そのかわり、§3.3 の固定 metadata 以外は報告できない。

### 3.2 適用・確認・復帰の状態と、端末の未解決枠

| 状態 | 意味 | 端末の未解決枠 |
| --- | --- | --- |
| proposed / approved / queued / locally_admitted | grant 前 | 保持。期限・取消で grant 前に終端（expired / canceled）になれば解放 |
| grant_consumed（SPENT）/ applying | grant を耐久的に消費した後 | 保持。期限だけでは解放しない |
| applied | 書込みに成功した申告（新しい revision 付き） | 保持（設定が変更された状態なので） |
| verified | 実行中の設定 witness が、承認した `to` と `applied_revision` に一致した | 保持。verified は「元に戻った」ことの証拠ではない |
| failed | 製品 owner が原子的な書込みをしなかったことを確定した | `apply_failed_prewrite` の固定 terminal writer receipt がある場合だけ解放（設定は変わっていない）。無ければ保持 |
| unknown | 書込みの結果が不明 | 保持。期限だけでは解放しない。同じ operation の receipt の照合だけを行い、再適用しない |
| restore_pending | 期限または取消の後、まだ戻していない | 保持 |
| restored | 自分の世代を `from` へ戻し、実行中の設定 witness で確認した | `restored` の固定 terminal writer receipt がある場合だけ解放。無ければ保持 |
| restore_conflict | 現在の revision が自分の世代ではないので、所有を失ったとみなして戻さなかった | 復帰の成功ではなく、元の値に戻ったとも主張しない。別キーの現地編集で revision だけ変わり、変更した値が残っている場合もあるので、人の判断に回す。枠を解放するのは、製品 owner が「元の復帰 writer は耐久的に終端し、今後書き込まない」ことを示す固定の receipt を出した場合だけ。その receipt が無ければ restore_unknown として保持する |
| restore_unknown | 戻した結果が不明 | 保持 |

verified と restored には、値が存在することではなく、固定の**実行中設定 witness**（profile、キー、観測値、revision、観測時刻、取得元が実行中のプロセスであること）が必要である。その形は CONTRACT で定める。

### 3.3 report / status の復旧境界

- **grant 前の照会**：grant が未消費で、保存した admission と一致する場合だけ、「grant 前の既知の状態」を返す。
- **消費した後の照会**：operation_id と receipt_id で、保存済みの report を返す。`report:null` は「まだ報告が無い」ことを示すだけで、未実行の証拠にはしない。
- **期限・取消の後**：新しい収集・新しい適用の権限は追加しない。ただし、すでに grant を消費した operation については、次の固定 metadata だけを受け付ける。照合に使うのは、現在の device・鍵・realm の認証と、operation・receipt への束縛だけである（case の現在権限は要求しない）。
  - 適用の結果：applied / failed / unknown、`applied_revision`、witness
  - 復帰の結果：restored / restore_conflict / restore_unknown、revision、witness、観測時刻（DB 時刻＋5分以内）

  状態の遷移は単調にし、受け付けた結果は上書きしない。
- **revision の照合**：admission の snapshot に加えて、grant 要求のときに中央で照合する。製品側では、lock の後と副作用の直前に照合する。同じ alive なプロセスでの継続、副作用の前の耐久的な SPENT 記録、unknown の後の再実行の禁止は、R4b と同じく維持する。

## 4. 競合・取消・不明（§3.1〜3.3 を前提とする）

| 事象 | 扱い |
| --- | --- |
| 提案の後に現地で設定が変わった（SUP-T11） | admission または grant の時点で base_revision が一致しなければ 409。再取得・再提案・再承認に戻す |
| 伏字の設定を完全な設定として適用しようとした（SUP-T12） | 登録した1キーの差分以外は、schema の段階で拒否する。適用 owner は、秘密値や未知キーを削除・上書きしない |
| lock 待ちの間に失効・期限切れが起きた（SUP-T13） | grant の CAS と、製品側での lock 後・副作用直前の再検査で拒否する |
| 適用したのに結果応答を失った（SUP-T14） | 同じ operation_id の receipt を status で照合する。無条件に再適用しない。成功に見せかけない。unknown のまま保持する |
| 期間の終了・取消 | §3.1 の条件付き cleanup。自分の世代だけを `from` へ戻し、競合したら restore_conflict。結果の報告は §3.3 の固定 metadata だけ |
| 端末ごとの未解決枠 | 既存の R4a 診断と R4b 再起動が共有している、端末単位の未解決操作（1件）に、設定操作も加える。新しい migration で、3つの表の間の trigger を追加する |
| 復元 | DB 外の `REALM_EPOCH` と quarantine により閉じる。旧 realm の承認・grant・receipt は再開しない。製品側の「自分の世代だけ戻す」で、古い writer の上書きを防ぐ |

## 5. 新しく必要な契約（中央）

- profile 登録表（静的、閉じた形）と、その Schema・vector。実際の owner の登録は、R4c-1 と同じく DB 外の policy を authority の CAS で有効化する方式とし、それまでは拒否する。
- 署名した型付き payload の新しい family（設定変更の preview / operation / execution-grant）。専用の鍵設定と、閉じた purpose 一覧を持つ。旧 family と provision v1 は拡張しない。端末への真正な pin の配布は、未受入の gate のまま残す。
- 管理API（propose / approve / revoke / read）と端末API（preview / accept / poll / admit / grant / report / status）の Schema と OpenAPI。
- migration 0017：提案、operation、要求 receipt、結果を保存する表と、未解決枠を共有する trigger。

## 6. 中央と製品 owner の分担

| 中央（CSDC） | 製品 owner（MCS） |
| --- | --- |
| 登録表、閉じた schema、purpose、現在権限の CAS、receipt、監査、Console 表示 | profile の正本、現在の設定と revision、ローカル許可、lock、原子書込み、実行中設定の確認、期間終了時の復帰、自分の世代だけを戻す回復 |

## 7. 最短の分割（提案）

1. **R4C2-CONTRACT**：profile 登録表と、閉じた型付き payload（intent / approval / preview / operation / grant / report）の Schema・vector、新しい署名 family。
2. **R4C2-CENTRAL**：0017、Broker と Console の接続、R4c-1 の excerpt との連結、未解決枠の trigger、retention。
3. **独立 REVIEW と VERIFY**：それぞれに必須。
4. **MCS 側**：適用 owner の実装と合成受入は、製品 repo 側で別に行う（中央は契約 packet を渡すだけ）。

## 8. 予算と期限

preview は最長5分。grant は最長30秒。変更期間は最長30分（case の30分と同じ上限）。受付の予算は既存の支援用の枠を使い、heartbeat・失効・解除とは分ける。1 case あたりの設定変更の件数上限は、試行の上限と合わせて CONTRACT で数値を固定する。

## 9. 証拠の限界

合成試験だけでは、製品側の lock、原子書込み、実行中設定の確認、復帰を証明しない。実機、真正な pin の配布、owner の登録、顧客での有効化は、それぞれ別の受入とする。
