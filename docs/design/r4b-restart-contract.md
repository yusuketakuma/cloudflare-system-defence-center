# R4b: 承認付き再起動の接続契約

2026-10-23。**契約部品のみ実装／API・owner接続は未実装**。R4aの中央344件・製品側相互接続の受入を保持し、再起動を診断機能へ混ぜない。根拠は[v2.0 第20・21章](../specs/implementation-v2.0.md)、[v2.1 第7・9章](../specs/remote-support-v2.1.md)、[現R4契約](r4-support-contract.md)。実機・配備・顧客への有効化を本書から追加しない。

## 目的と受入範囲

一つの登録済みserviceについて、現在の対象と副作用を顧客が個別承認し、既存service ownerが一度だけ再起動を開始して終了まで追跡する。任意label・pid・path・argv・shell・sudo・OS再起動・DB復元・投稿は受け付けない。

現時点の`mcs.standalone`は製品担当の調査で示された**候補**であり、許可済みservice IDではない。中央・製品双方の登録、owner接続、副作用の受入が揃うまで拒否する。

R4aの診断同意は、そのまま再起動を許可しない。既存caseのscopeと担当者を参照しても、変更操作のローカル個別承認を別に要求する。R1 heartbeatに命令や添付を混ぜず、支援の処理が通常監視・失効・WAF解除を妨げない。

## 製品所有者から受領したsource上の事実

中央担当は製品repoを並行編集しない。照会`338a958364fb477abae66dec054ad115`へ、製品所有者の回答`225f8138e3b54a048d041bffdb918f1a`を受領。非機密のsource-fact packet SHA-256は`061476485cab5edd05750c71d453c0c797140b519e6c34272acbacbf9786393b`。以下は所有者が現WTで確認した**静的事実**であり、実機・現在status・DB・ログ・サービス操作の結果ではない。

| 確認事項 | source上の事実 | 残る実装・受入 |
| --- | --- | --- |
| owner generation | `Runtime.__init__`の`uuid.uuid4().hex`。Runtimeごとに32桁小文字hex UUIDv4。`started_at/updated_at`はepoch秒（`runtime.py:194–200,285–311`） | wireへ明示的にepochミリ秒へ射影し、hex/v4・対象owner・鮮度を検査 |
| status鮮度 | 変更時または5秒ごとに0600 atomic保存。一般readerはage -2〜15秒、復旧readerは0〜15秒。両readerのgeneration検査は長さ32のみ | R4bは未来時刻を許さずage 0〜15000ms、generationのv4を検査。既存readerより弱くしない |
| restart受付 | `request_restart()`は呼出しごとに新request IDを保存。ownerの`_restart_requested()`→`restarting` latchが既存受理境界（`runtime.py:659–665,708–720`） | operation/hash/receipt/期待世代・現在許可に束縛した予約、永続一回消費、同継続の実開始、結果ACKを追加 |
| lockと再起動者 | `serve()`が非待機exclusiveの`standalone.lock`をlifetime保持。再起動はlaunchd KeepAlive/Throttle30秒またはsystemd Restart=always/RestartSec30秒 | adapterはlifetime lockを取得しない。既存supervisorの回復を維持し、新launcherは追加しない |
| drain | 新規background/command/scheduledを止める。抽出workerと設定済LINE WORKSは終了対象。scheduled coreは600秒待ち→TERM→10秒後KILL。update/command intakeはこのcapの対象外 | 個別承認に実副作用を表示。**現経路には更新中の受付拒否がない**ため、R4bの受付前・実開始前に更新/保護仕事の拒否を追加 |
| Connector | 新規起動停止。既存child/orphan/probe終了後にstopping、最大30秒待つ。task runningは配送/認証readyの証明ではない | 強制再送やunknown/holdの解除をしない。必要な稼働検証を別に定義 |
| 世代間の完了 | statusには旧generation、operation/hash/receipt、起動原因がない。service loadedや新generationだけでは原因を証明できない | 旧ownerの永続開始receiptから次世代へ渡る因果証拠・稼働検証・期限・unknown回復を追加 |

owner generationと、operation用のalive continuation token、同意receiptの永続CAS世代は別の値である。型が似ていても代用しない。未確認値の型・既定値を中央で推測して埋めない。

## 変更操作に必要な許可

再起動のintentは完全scope、固定type、登録service、期待owner世代、固定副作用profile、事前確認の証拠、全epoch、開始可能期限を束縛する。個別approvalはそのintent hashに固定し、変更時は再計画・再承認する。

最終のwire名・型・capability版は製品所有者の事実確認後にschema/vectorと同時に固定する。現在のdiagnostic requestへ未知fieldを足す互換処理や、署名済みoperation自身から期待scopeを作る処理は使わない。

## 対象計画と新鮮なowner観測の契約部品

[`restart-contracts.js`](../../fleet/support/restart-contracts.js)と[`restart-plan.schema.json`](../../contracts/support/restart-plan.schema.json)は、固定対象の計画とowner観測を検査する独立した部品。現Brokerの署名dispatcher・R4a route・case同意・service登録には接続しない。構造が正しいことは、真正なowner、顧客の個別承認、現在の権限、永続一回開始の証明ではない。

- `validateRestartPlan(value,{expected})`は独立した正本から渡した完全scopeと、`service.restart`、候補service `mcs.standalone`、32桁UUIDv4の`expected_runtime_generation`、固定`effects_profile=mcs.standalone.restart.v1`を検査する。任意path・label・pid・argvや診断同意は受け付けない。
- `validateRestartPreflight(value,{now,expected,plan})`は、計画と同じservice/世代の**現在の**owner観測を検査する。epochミリ秒の`started_at<=observed_at<=now`、age 15000ms以下、owner生存、更新・command intake・再起動がいずれも開始されていないことを必須にする。未知・省略・未来・古い値は拒否する。
- 個別承認は安定した対象世代と副作用を束縛する。最初の15秒snapshotを承認中ずっと有効と扱わず、grant前と実drain直前に正本ownerから取り直す。同じ世代の新鮮な観測は利用できるが、世代が変わったら再計画・再承認する。

scopeを要求bodyから複製した`expected`や、remote入力をowner観測へ流用するcallerは作らない。新しいpreflightの生成元、個別同意、開始CAS、因果receiptが揃うまでは候補profileをservice登録済みと扱わない。`owner_generation`というoperation用のalive tokenを`runtime_generation`へ代用しない。

中央のR3権限、case担当grant、現在の顧客承認に加え、端末側は次を確認する。

- 既知origin・承認済みpinと完全scope、claim/device/key、realm/policy/device/case/local consent世代。
- service登録と現在のmode/owner、期待generation、観測の鮮度。更新中・既に再起動中・保護対象の仕事等は固定codeで拒否または再計画。
- serviceと副作用を表示したローカル個別承認。診断用local receiptだけでは変更操作を許可しない。
- 同一operation ID/hashと永続receipt。新しいIDを発行して結果不明の再起動をやり直さない。

## 開始期限と完了期限

中央grantは最大30秒の**開始窓**であり、drainや復旧の完了時間ではない。旧ローカル要求の15秒窓も別契約で、数字だけを合わせて受入済みとしない。

既存ownerは、実際にdrainを始める直前にgrant期限・署名・scope・世代・現在のローカル許可を再検査する。grantが失効した後に新規開始しない。開始済みのdrainはownerが追跡し、開始窓が閉じたことだけを理由に保護対象を無条件killしない。

中央取消の確定点は現在許可を検査するgrant消費CAS。消費後はin-flightで、取消が送信済みbytesや開始済み処理を回収するとは表示しない。端末側の取消・期限検査も、実開始の境界まで必要になる。

## 受付・一回開始・世代の引継ぎ

順序はowner接続の確認後に確定するが、次の不変条件を弱めない。

1. operation/hash/receipt/期待generationの予約を永続化する。adapterがownerのlifetime lockを取得してからgrantを待つ構成にしない。
2. 同じalive continuationだけがgrantを取得し、一回開始の永続SPENTを獲得する。別processや次tickが保存済みgrantを再dispatchしない。
3. SPENTと実開始は別の観測である。SPENT保存後・実開始前のcrashを「未開始なので安全に再実行可能」と判定しない。
4. 旧ownerはdrain・子終了・自分の終了をreceiptへ結び、既存の終了追跡を維持する。要求ファイル保存や受付ACKを再起動成功にしない。
5. 次世代は、旧ownerのoperation束縛receiptに由来する引継ぎ証拠を確認する。単に新しいgenerationを見つけたことでは成功にしない。
6. 新ownerの存在と、対象serviceの稼働検証を分ける。因果証拠または稼働証拠が欠ければunknownとし、同じ再起動をやり直さない。

operation IDは引継ぎの相関に使えても、新しい実行予算にはならない。旧実行tokenを次世代へ渡してもう一度開始させない。具体的なfsync/lock/原子更新と復旧手順は製品側owner実装で受け入れる。

## 中央の変更面

現R4aは閉じた診断契約であり、再起動はまだ拒否される。現在欠陥があるという意味ではなく、拡張時に次の境界を同時に変える必要がある。

| 経路 | 拡張時の条件 |
| --- | --- |
| `contracts.js`・operation schema・署名dispatcher | 型別の閉じた検証、intent/approval/payload hashと公開署名vector。R4a schema/positive vectorを保持する。署名方式を変えない。 |
| `cases.js`・`operations.js`のguard | 診断ID未指定を汎用許可と扱わず、restartではservice・副作用の現在同意を必須照合する。 |
| preview/accept/local receipt | 診断receiptから変更許可へ昇格させない。変更操作の型付きbindingと個別承認を追加する。 |
| propose/approve/poll/admit/grant | 事前確認・期待generation・service・副作用を同じintentへ結び、現在許可の一回消費CASを維持する。 |
| report/status/保持 | 診断DTO保存と分けて、開始・drain・旧owner終了・次世代因果証拠・稼働確認を記録する。既知receiptの本文なしstatusと墓標を保持する。 |
| Console/API/schema/vector | 診断と再起動を区別して表示し、対象と副作用を個別承認する。旧exact requestへ黙ってfieldを追加しない。 |

特に現`operationGuard()`は`intent.params.diagnostic_id`を`caseGuard()`へ渡し、診断IDがnullなら項目の照合を省く。`type`だけを広げる変更は不十分である。現`localConsentGuard()`も診断用bindingのdevice/key/case/epoch/requester確認であり、serviceの変更許可ではない。

## 必須の反証試験

以下は新たな実行済み試験ではなく、R4bの実装受入へ接続する項目。既存51+18シナリオを置換しない。

| 試験 | 拒否・保持する結果 |
| --- | --- |
| 診断同意だけ／未登録service／任意label・pid・path・argv | 再起動の受付・署名grant・実開始なし |
| service・期待generation・副作用profileの差替え | hash不一致または再承認要求。旧承認を流用しない |
| lock/予約待ち中の取消・世代変更・期限到達 | 実開始前に拒否し、古いgrantを再発行しない |
| grant消費後・SPENT前後・drain前後のcrash | 消費済みの状態を照合。保存済みgrantを別継続で再dispatchしない |
| 長いdrain中のgrant失効 | 新規開始なし。既存ownerは終了まで追跡し、保護された仕事を無条件killしない |
| 受付/開始/完了ACKの喪失 | 同じreceiptとmetadata statusで収束。新しいrestart UUIDを発行しない |
| 次世代の存在だけ／因果証拠なし／稼働証拠なし | succeeded/verifiedへ補完せずunknown |
| case終了・鍵交換・realm復元・旧receipt再利用 | 現在許可と世代で拒否。消費済みunknownを自動解放しない |

## 実装の区切り

まず製品所有者のsource factsとR4a相互接続を確認し、service登録・閉じたwire・副作用profile・世代/証拠の意味を固定する。その後、中央の型付き承認/CASと製品ownerの受付/終了追跡を別repoで実装し、同じvectorと異常回復の試験で接続する。最後に実機受入と有効化を別判定する。

未確定のserviceや型を雛形のまま許可しない。後続R4c/R5に必要な再起動も、この受入を省略せず別操作として扱う。

## 一般設計の助言との照合

Oracle session `general-systems-design-question-only`（browser / GPT-6-pro / Pro、2026-10-23 09:49 UTC完了）へ、私有source・実データを付けず一般化した状態設計を相談した。[回答の保存](../../test-results/r4b-oracle-design.txt)は実装・試験・製品受入の証拠ではない。

採用する設計条件は、owner予約とlifetime lockを分けること、SPENTの耐久化後にも開始期限を検査すること、SPENTを開始証拠にしないこと、drain/子終了/次世代因果証拠/稼働確認を別にすること。不明なcrash窓を安全に再実行できる窓へ変えない。

助言の「grant取得→cloud消費」は、現中央の`operations/grant`が一回消費CASと署名grant保存を同時に行う事実へ合わせる。別の消費API・追加の一回予算は作らない。同じIDの保存済みgrant照合を、新しい開始許可の発行と取り違えない。

新しい起動者や`LAUNCH_CLAIMED`を本書だけで実装することは採用しない。既存supervisor/起動ownerの責務、保護子の終了証拠、どの段階がoperationに因果的に結び付くかを製品所有者と確認する。singletonによる同時owner最大1件と、OSのprocess生成が通算1回である保証は別である。既存の障害回復を、未確認の一般案で無効化しない。

開始窓の計測も別受入とする。中央grantの時刻は秒境界へ丸められ、R1の5分のHMAC許容差はgrantの猶予ではない。再送・sleep/resume・時刻変更で開始予算を延ばさず、同じ元要求/同じalive continuationの時計根拠を維持する。必要な時計の妥当性が確認できなければ開始しない。
