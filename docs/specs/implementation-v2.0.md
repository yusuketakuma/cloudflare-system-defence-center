システム防御センター 実装着手仕様書 最終版 v2.0

基線日：2026-10-22。R0修正に着手可／R1はR0受入後／現MVPの本番自動防御は未受入。

> 本文の仕様反映はコード修正・実機受入を意味しない。

01　結論・着手範囲・文書の効力

R0を安全に閉じ、R1「自社Mac 1台の見える化」だけを次に実装する。

本書は「システム防御センター 全体構想・段階開発計画 v1.1」を置き換える実装着手仕様 v2.0である。製品リリース番号ではない。Cloudflare共通管理基盤、hermes-mcs同梱Connector、脆弱性・攻撃指標更新、承認付き保守、自社Web監視、限定防御、直接遠隔支援という全体範囲を維持する。

|区分     |確定する内容                                                        |
|-------|--------------------------------------------------------------|
|実装開始可  |ローカル・合成データによるR0修正と、その受入後のR1実装。既存コードを拡張し、独立した更新エンジンや汎用RMMは作らない。|
|R1で作る  |自社1テナント・1台、登録／承認／失効、稼働・版情報、管理画面、最小監査、端末別認証、接続停止。              |
|R1で作らない|脆弱性判定、命令取得API、再起動・更新、SSH、画面共有、AI、WAF書込、有料情報フィード。              |
|後続の扱い  |R2〜R8の機能・権限境界と受入ゲートを固定する。各段階の実環境証拠が揃うまで有効化しない。                |
|別途承認   |クラウド資源の作成・本番配備・顧客端末変更・通知送信・権限付与・購入・削除。本書だけで許可されたと解釈しない。       |

規範と変更管理

「必須」「禁止」はMUST／MUST NOT、「初期値」はこの設計基線で採用する値を意味する。初期値は実測前の性能保証ではない。変更はADRに理由・脅威・互換性・代替案・試験を記載し、受入条件を弱める変更を無断で行わない。最終版とは着手契約の確定であり、本番安全性の認証ではない。

> 出荷判断：現在のMVPは自動防御を有効化できない。今回、既存11テスト成功に対し、安全性の回帰6件が失敗した。修正は未実施。

02　検証基線と今回の確認範囲

実装・仕様・模擬試験・本番受入を混同しない。

|対象        |固定した基線／確認内容                                                                                          |
|----------|-----------------------------------------------------------------------------------------------------|
|既存計画書     |2026-10-22版 v1.1 DOCX全文。R0→R1先行、R3監視MVP、R5保守MVPを継承。［L01］                                             |
|既存MVP     |cf-autodefense-mvp.zip。SHA-256は付属evidence/baseline.json。src 4ファイル、SQL、設定、既存テストを確認。［L02］              |
|前回レビュー    |cf-ad-review.zipを確認し、3回帰試験を今回再実行。［L03］                                                               |
|hermes-mcs|commit 6940d135f0e642b932b7164869f199e7cef89503。CLI、更新所有者、サービス管理、AGENTSの指定範囲を読取り。全コード監査ではない。［G01〜G04］|
|実行環境      |Node v22.16.0、node:sqlite、Cloudflare APIはすべてモック。実ネットワーク変更なし。                                         |

|実施試験                    |結果      |解釈                          |
|------------------------|--------|----------------------------|
|既存security / integration|11成功・0失敗|既存契約の模擬回帰は通過。               |
|既存npm run check         |成功      |JavaScript構文確認。型検査や実機受入ではない。|
|前回回帰3件                  |0成功・3失敗 |停止・source取消・期限切れの不具合を再現。    |
|今回追加3件                  |0成功・3失敗 |結果不明再送・解除連鎖停止・ID衝突を再現。      |

テストは元ZIPを別作業領域へ展開して実行した。新しい試験は安全な期待値をassertするため、未修正版では失敗する。添付evidenceに試験コード・標準出力・再現手順を収録する。原本ZIP、既存文書、GitHub、Cloudflare、顧客Macは変更していない。

> 未実施：Mac実機、Cloudflare実API、配備、実負荷、Keychain、署名のMac互換性、顧客同意、医療情報取扱いの適合性審査。これらを「検証済み」と表示してはならない。

03　脅威モデルと守る資産

攻撃者は外部だけでなく、盗まれた端末鍵・管理者権限・配布経路にも存在する。

|攻撃者／失敗主体  |想定する行動                      |設計上の防御                                     |
|----------|----------------------------|-------------------------------------------|
|未認証の第三者   |登録コード探索、大量送信、JSON爆弾、Access迂回|高エントロピー登録、制限付き受信、JWT検証、公開経路の列挙試験。          |
|顧客A／盗難端末鍵 |BのID指定、偽報告、再送、コスト消費         |資格情報から所属を解決、複合キー、厳格スキーマ、顧客別制限。             |
|侵害された顧客Mac|正常を偽装、秘密盗取、患者情報を偽装して送る      |端末報告はattestationでない。収集元最小化、暗号化、失効、EDRと責任分離。|
|運用者／中央侵害  |無承認操作、全顧客変更、監査改ざん           |独立鍵、局所許可、段階配布、二者承認、別管理の復旧資料。               |
|外部フィード／配布元|悪性URL、偽修正版、巻戻し、更新凍結         |固定取得先、内容を命令扱いしない、署名・世代・鮮度・ハッシュ。            |
|障害・時間・並行処理|ACK消失、遅延反映、時計ずれ、DB復元        |永続receipt、結果不明、期限、主DBの条件付き更新、復元隔離。         |

安全不変条件 INV-01〜INV-08

INV-01：患者データを収集元で読まない。INV-02：送信元資格情報を顧客・端末・環境に束縛する。INV-03：監視障害を通常の医療業務の失敗に連鎖させない。INV-04：現在の許可が確認できない新規副作用は拒否する。

INV-05：同じIDの同じ要求は同じ結果へ収束し、違う内容は衝突とする。INV-06：外部受付、反映、解除、結果不明を区別する。INV-07：AI／フィードに実行権限を与えない。INV-08：未受入の後続機能を同梱しただけで有効化しない。

> 同じCloudflareアカウントの全権管理者、Macのroot／同一OSユーザーの侵害を、この製品だけで封じ切る保証はしない。プロセスやWorkerの分割を完全な隔離と説明しない。

04　敵対的レビュー：再現できた6件

既存の安全機能を信頼せず、停止・通信断・復旧の経路を攻めた。

|ID／優先度   |再現と原因                                                         |必須の訂正                                   |
|---------|--------------------------------------------------------------|----------------------------------------|
|F01／P0   |observeへ戻してもplannedが保守処理からPOSTされる。入口のMODE判定を迂回。               |現在の永続許可を送信確定境界で再確認。                     |
|F02／P0   |許可sourceを除去してもplannedがPOSTされる。                                |sourceと対象資産の現在の許可を再確認。                  |
|F03／P0   |事前GETの待機中に期限が過ぎてもPOSTされる。                                     |すべての事前await後、送信確定時に期限を検証。               |
|F04／P0・新規|外部がADDを受理した後に応答を失うと、次の保守でADDを再送。試験のPOST回数は2回。                 |送信意図を先に永続化。応答消失は結果不明にし、無条件再送しない。        |
|F05／P0・新規|pending telemetryのQueue再投入が失敗すると、期限切れリース解除まで到達しない。DELETEは0回。  |解除を再投入・分析・通知から独立させ、先に試行する。              |
|F06／P1・新規|同じイベントIDでauth_failure→auth_successへ変えた署名済み要求もduplicate 202になる。|payload hashを保持。完全一致だけ重複、差異は409。既存内容は不変。|

P0は本書における「該当する書込機能の有効化を止める問題」、P1は「該当段階の受入までに解決する問題」であり、CVSS評価ではない。F01〜F06は合成試験で再現。外部攻撃の実発生や顧客被害を示すものではない。

単なるif追加で終えない

事前確認と外部送信の間に並行取消が起こり得る。送信許可の確定点を明示し、それ以後はin-flightとして追跡する。エラーをすべて「未実行」に戻す修正、状態行を削除する修正、解除用の鍵まで先に失効する修正を禁止する。

> R0完了条件を「前回の3件が成功」から「今回の6件＋結果不明・解除・停止競合を含む受入試験が成功」へ更新する。

05　敵対的レビュー：設計上の抜けを閉じる

多角的レビューは別人による監査の代替ではない。観点と検証状態を残す。

|観点／ID       |見つかった仕様上の不足                        |最終仕様への反映                            |
|------------|-----------------------------------|------------------------------------|
|認証・F07〜F09  |登録乗っ取り、鍵の複製、失効済み鍵が古いキャッシュで通る       |二段階登録、指紋照合、主DBの現在状態、端末交換時の再登録。      |
|権限・F10〜F11  |Accessだけを信頼、preview経路、顧客IDをbodyから採用|JWT iss/aud/署名/期限、経路閉鎖、サーバー側所属解決。   |
|プライバシー・F12  |生ログ、例外、端末名、依存URLから患者／秘密が混入         |固定DTO、収集元禁止、hostname禁止、出力許可リスト、ログ方針。|
|SRE・F13〜F14 |DB復元で失効が復活、停止した中央を正常と表示            |復元時は全接続を隔離して再承認、鮮度・接続・稼働を別軸表示。      |
|端末運用・F15    |launchd登録だけでログアウト／FileVault前も動くと誤認 |ログイン中の専用ユーザーをR1前提に明示。起動前復旧は対象外。     |
|遠隔操作・F16〜F17|ローカルCLI信頼を遠隔へ持込み、Task取消後thread継続   |既存receiptの正規拡張、同期仕事の所有者と終了待ち。       |
|更新・F18      |検知鍵でコード更新、タグ移動、DB巻戻し               |用途別署名鍵、digest固定、更新とデータ復元の承認分離。      |
|情報品質・F19〜F20|途中ページを該当なしに変換、IOCの再利用IPを恒久遮断       |完全性・鮮度・撤回、観測一致と承認を別軸にする。            |
|業務・F21      |共用IP／Webhook／認証APIへ一律Challenge     |対象経路別の受入。顧客横断IP遮断は禁止。               |
|支援・F22      |Accessの期限をSSH切断保証と誤認               |方式を区別し端末側でも終了、画面共有は別契約。             |
|経済性・F23     |大量heartbeat、無限retry、全フィード複製        |上限・差分・最新値集約、段階ごとの負荷試験。              |
|保守性・F24     |R0〜R8一括実装で権限面積が膨張                  |R0/R1限定PR、後続の命令口・秘密・bindingを作らない。   |

F07〜F24は設計リスクの評価であり、未実装機能の侵入成功を実証したものではない。全24件の対応段階と試験IDを付属review-findings.jsonで追跡する。ここで「仕様反映済み」は「コード修正済み」を意味しない。実装後は変更作成者と異なる担当によるレビューを出荷ゲートにする。

06　R0／R1の最小アーキテクチャ

監視用の2 WorkerとメタデータDBから始める。WAF試作と権限を混ぜない。

|要素              |責務                                   |保持してよい権限                            |
|----------------|-------------------------------------|------------------------------------|
|既存cf-autodefense|R0の修正と合成試験。v1互換維持。                   |本番書込なし。旧リースがある環境だけ、承認済み解除担当が追跡。     |
|sdc-fleet-ingest|登録claim、status、heartbeat、端末自身の停止、鍵交換。|専用fleet D1、必要な資格情報復号鍵。WAF／配布／操作鍵はなし。|
|sdc-console     |Accessで保護したUI、登録発行・承認・停止・失効・監査閲覧。    |同じfleet D1。端末秘密を表示・exportしない。       |
|sdc_fleet D1    |顧客・導入先・端末・資格情報・最新状態・監査。              |業務DBではない。患者DBとbindingを共有しない。        |
|Mac Connector   |固定状態の採取・署名・外向き送信。独立した短時間ジョブ。         |専用接続秘密と自分のスプール。WAFやGitHub管理鍵なし。     |

Worker名・DB名は新規資源の論理名であり、既存の作成済みIDを意味しない。R1は新規Queues、R2 bucket、Durable Objects、Workflows、AIを必須にしない。既存Web試作のQueue／R2は保持してよいが、Fleetの正常通信に依存させない。

顧客Mac（R1は自社1台）
  → HTTPS + 端末別HMAC
  → Fleet Ingest → 専用D1 ← Console ← Access + MFA
R1ではCloud → Macの操作命令経路を持たない。

ステージングは本番とDB・Queue・R2・Secrets・Service Binding・Access audienceを分離する。プレビューで本番bindingを使わない。管理Workerはworkers.devとpreview/version URLを閉じ、指定ホスト以外も拒否する。公開受信口には管理画面を同居させない。［S03・S04］

> 同じD1へのbindingは行単位の強制分離ではない。SQLのtenant制約とテストが必要。顧客に物理隔離を約束する場合は別DB／アカウント構成を採用する。

07　R0：送信・停止・結果不明の契約

送信許可の確定と外部反映は、別の事実として記録する。

R0-01：受付経路と保守再開経路は同じauthorize-and-claim処理を通す。現在mode、source許可、対象account/list、lease期限、action期限、policy_epoch、上限を主DBで検証する。MODE環境変数は追加のdeny条件とし、再配備だけで即時停止できるという契約にしない。

R0-02：事前GET、コメントhash計算等のawaitを終えた後、条件付きUPDATE/CASと監査insertを原子的に行い、planned→dispatchingを確定する。このcommitを送信許可の線形化点とする。確定前に取消commitが先行すれば送信不可。確定後の取消はin-flight照合・解除対象になる。

planned → dispatching → submitted → confirmed_present
             └→ outcome_unknown → reconcile_only
planned → canceled / expired
submitted / confirmed_present / outcome_unknown
   → revoke_requested → remove_submitted → confirmed_absent
どの段階でも：ownership不一致 → manual_conflict

R0-03：dispatchingを保存してから外部POSTを開始する。開始前の同期期限確認に失敗した場合だけ未送信として終了できる。POSTのtimeout、応答不正、receipt欠落、直後のDB保存失敗は結果不明にする。dispatchingのままworkerが落ちても再開時にPOSTし直さない。

R0-04：同一operation_idに対する確定境界は1回。送信済みか証明できない場合にat-most-onceの可用性を選び、照合・人の解決を待つ。提供者側の冪等保証なしにexactly-onceと呼ばない。Cloudflare Listsは非同期なのでAPI受付を反映完了と表示しない。［S02］

> 「停止確認後はすでに出たパケットも取り消せる」「取消から0秒で全変更が止まる」は保証しない。停止画面には、未送信停止・in-flight件数・解除待ち・結果不明を別表示する。

08　R0：解除・再送・移行の実装範囲

防御の追加より、解除と証拠保全を優先する。

R0-05：scheduledの解除処理をtelemetry Queue再投入とは別のtry/catchで先に実行する。Queueそのものに障害があっても、予定済み解除を直接進められる経路を既存Cronに設ける。並行CronとQueueはDBのclaimで調停する。新しい汎用schedulerは作らない。

R0-06：ADDとDELETEを別のmutation receiptで保存し、operation_idを上書きして履歴を失わない。GETで不在でもADDがpending/running／結果不明なら終了しない。遅延ADDのowner commentを追跡する。確定的な不存在を証明できない場合は期限超過を警告し、人による確認まで保持する。

R0-07：外部itemのowner comment、list/account、期待IPを照合し、他者が編集したitemは自動削除しない。IPの正規化、検索のページング・打切りを明示する。IPv6表記差や一覧の不完全取得を「存在しない」と判定しない。

R0-08：既存イベントにraw payload hashを追加する。同じsource/event_idと同じhashだけduplicate。違うhashは409、元行不変、固定コード監査。移行前のhashがない行は原本を捏造せず、衝突判定不能として409を返す保守的移行とする。

|既存ファイル               |R0の変更責務                                                  |
|---------------------|---------------------------------------------------------|
|src/edge.js          |共通実行許可、永続送信意図、結果不明、ADD/DELETE receipt、現在許可の再確認。          |
|src/index.js         |解除の独立実行、衝突検査、例外を固定コード化。                                  |
|migrations/0002_*（新規）|安全policy、mutation receipt、payload hash。既存migrationの書換え禁止。|
|test/*               |旧11試験を保持、追加6件を修正後greenへ。停止競合、重複、移行も追加。                   |

> R0では旧リースを複数顧客へ転用しない。旧IP単独主キーの限界はR7で対象資産付きへ移行するまで残る。R0完了後も本番enforceはOFF。観測構成へ戻す際に未解除行・監査を削除しない。

09　R1：端末登録を3操作にする

顧客体験は簡単にし、接続の裏側では顧客・端末・承認を取り違えない。

|利用者操作            |内部契約                                                                                       |
|-----------------|-------------------------------------------------------------------------------------------|
|① 管理画面で登録コードを発行  |tenant/installation/environmentに固定。tokenはCSPRNG 32 bytes、base64url、15分有効、1回限り。DBはSHA-256のみ。|
|② Macでmcs connect|getpassでtoken入力。endpointは署名済み配布設定／ローカル承認allowlistのみ。Macで32-byte鍵Kとclaim_idを生成・安全保存後にclaim。 |
|③ 双方の表示を確認して承認   |顧客名・環境・端末の管理用別名・送信範囲・鍵のSHA-256先頭16hexを双方で比較。管理者の承認とMac側の明示確認後にactive。                      |

登録tokenはコマンド引数・URL・環境変数・logへ置かない。claimは固定HTTPSのJSON bodyだけで送信し、redirect/proxy環境自動継承は禁止。受信bodyをログへ記録しない。KはTLS上で受領し、保存前にサーバーKEKで暗号化する。pending中はstatusと承認済み登録のconfirmだけを許可し、heartbeatは拒否する。

claimの202応答はclaim_id・device_id・key_id・audience・stateを返す。Kを返さない。pending以降の署名headerには、このdevice_id／key_idを使う。同一claim_id・同一fingerprintの再送は同じpending結果へ収束する。別のKによるtoken再使用は拒否する。tokenを消費したが応答を失った場合でも、新しい端末を増殖させない。pendingは24時間で失効。登録画面を閉じても自動承認しない。

issued → claimed → admin_approved → device_confirmed → active
issued / pending → expired / rejected
active → suspended（R1の再開は新登録）
active / suspended → revoked → retired（同じIDで復活させない）

R1は許可済み自社アカウントの1 installation／1 active deviceに上限を固定する。自己署名のtenant_idを受け付けない。追加台数・顧客への開放はR3で権限と契約を確認する。端末名はMacのhostnameを自動収集せず、管理画面で患者情報を含めない別名を入力する。

> mcs connect / connection / disconnect / rotate-keyは追加予定のCLIであり、現行コマンドではない。登録コードをMacへ入力する操作だけで遠隔操作を許可したことにはしない。

10　R1：通信認証と鍵の保管

HMACは接続者の識別であり、端末が侵害されていない証明ではない。

AUTH-01：HTTPSのみ。送信先のscheme・host・port・pathを固定し、クエリ文字列、redirect、環境proxyの自動利用を禁止する。TLS証明書検証を無効化しない。クラウド応答から新たな送信先・実行ファイル・取得URLを受け取らない。

HMAC-SHA256(K, UTF8(
  "SDC-HMAC-v1\n" + audience + "\n" + "POST" + "\n"
  + exact_path + "\n" + device_id + "\n" + key_id + "\n"
  + unix_seconds + "\n" + nonce + "\n" + sha256(raw_body)
))

固定header：X-SDC-Device、X-SDC-Key-ID、X-SDC-Time、X-SDC-Nonce（128bit乱数32hex）、X-SDC-Signature（64hex）。audienceは環境固有の固定文字列。時刻許容差は±300秒。長さ・文字種を先に検証し、署名はWeb Crypto／hmac.compare_digest等の検証機構で判定する。

AUTH-02：R1の鍵Kは標準ライブラリのみで扱う。自己検証機に限り、FileVault有効・専用OSユーザー・0700ディレクトリ内0600の独立資格情報ファイルを採用する。symlink、所有者不一致、過大ファイル、権限緩和を拒否する。設定JSON・患者DB・repo・argvには入れない。

AUTH-03：R3の顧客公開前にKeychain経路へ移し、ロック時・ユーザー切替・再起動・移行を実機受入する。未受入なら顧客公開を止め、平文ファイルへ自動fallbackしない。R1のファイル方式を顧客標準と宣伝しない。

AUTH-04：中央はAES-256-GCMでKを暗号化。96bit乱数nonceを鍵ごとに生成し、tenant/device/key_id/environmentをAADへ含める。KEKはWorker Secret、ciphertextはD1。復号に失敗したら拒否。監査・管理API・exportにKを出さない。

> 主DBの資格情報・device状態を毎回検証する。失効判定をKVや古いreplicaで行わない。D1のread replicaは非同期であり、R1の安全判定は通常のprimary経路に固定する。［S01］

11　R1：API契約とエラー

v1を破壊せず、Fleet用のv2契約を別Workerへ追加する。

|API／認証                                             |契約                                                  |成功                            |
|---------------------------------------------------|----------------------------------------------------|------------------------------|
|POST /v2/enrollments/claim<br>登録token              |claim_id・token・K・Connector版。16KiB以内。tokenとKはlog保存禁止。|202 pending                   |
|POST /v2/enrollments/status<br>pending専用HMAC       |claim_idのみ。結果は自身の登録状態と表示用所属。                        |200                           |
|POST /v2/enrollments/confirm<br>HMAC               |claim_id、consent_revision。admin_approvedをactiveへCAS。|200                           |
|POST /v2/heartbeats<br>active HMAC                 |固定heartbeat。重複照合と最新状態の原子的更新。                        |200<br>accepted /<br>duplicate|
|POST /v2/device/suspend<br>HMAC                    |自端末の送信・接続許可縮小のみ。管理者権限を付けない。                         |200                           |
|POST /v2/keys/prepare, /commit, /status<br>現／新鍵HMAC|鍵交換2段階。操作契約は12章。                                    |200                           |
|/admin/v1/*<br>Access JWT＋app role                 |enrollment発行・承認、端末一覧、停止・失効、監査。                      |200/201                       |
|GET /health<br>公開                                  |プロセス応答のみ。DB内容や版・顧客数は返さない。                           |200                           |

共通：Content-Type application/json、UTF-8、Content-Encodingはidentityのみ、body上限16KiBをstream読取中に強制し、Content-Lengthを信頼しない。深さ8、未知field／重複JSON key／不正UTF-8／NaN／Infinityを拒否する。JavaScript標準JSON.parseだけで重複key検出はできないため、schema前段の厳格parserまたは検証済み小規模parserを採用し、共通fixtureでPythonと一致させる。

400=形式、401=署名・時刻等の認証不成立、403=検証済みだが停止・失効、409=ID内容衝突／順序巻戻し／状態競合、413=容量、415=media、429=上限、503=安全に保存・検証できない。応答は固定codeとrequest_idのみ、内部例外を返さない。

> ACKはD1保存commit後だけ返す。Queue送信成功を保存完了の代用にしない。R1にはcommand/poll、execute、download arbitrary URL、upload arbitrary fileのAPIを作らない。

12　R1：再送・失効・鍵交換

「また届く」「順序が逆転する」「更新の途中で切れる」を正常な入力条件として扱う。

IDEMP-01：event_idとbody SHA-256を端末ごとに24時間保持し、同じID・違うbodyは409。nonceは10分保持し、同一nonceの異なる要求を拒否する。再送時はevent_id／bodyを保持し、時刻・nonce・署名だけ作り直せる。

IDEMP-02：端末のsequenceは永続的単調増加整数（1〜2^53−1）。同じsequenceの同じeventは重複、違うeventまたは過去sequenceは409。最新sequenceを重複テーブルより長く保持し、古い署名データで正常表示を更新させない。再インストール・復元でsequenceが巻き戻ったら新端末登録を要求し、サーバー値へ勝手に追従しない。

AUTH-05：失効後の新規要求は主DBで拒否する。受付トランザクションと失効トランザクションのcommit順を境界にする。失効より前に確定した監視行は残すが、失効後の要求で状態をactiveへ戻さない。Macが失効を知るのは次の通信時であり、オフラインへの即時通知は保証しない。

鍵交換の具体契約

通常交換は30日ごとを初期値とし、R1ではローカル操作mcs rotate-keyで実施する。旧鍵でprepareし、Macで生成・保存した新Kとrotation_idを登録する。新鍵のcommit署名を確認して新鍵をactive、旧鍵をretiringへ移す。旧鍵の猶予は最大24時間、用途は既存状態送信・結果照会のみ。二重active期間を延長し続けない。

応答を失った場合もrotation_idで同じ結果を取得する。紛失・侵害時は旧鍵を即時失効し、猶予やprepare経路ではなく管理者承認の再登録へ進む。端末交換は新device_idとし、旧端末の資格情報をバックアップからコピーしない。

> ローカルdisconnectは、まず送信ジョブを停止し、オンラインなら自端末をsuspendする。オフラインでもローカル停止は完了できるが、中央失効は未確認と表示する。秘密削除は確認付きとし、業務データを削除しない。

13　R1：heartbeatと状態表示

接続できること、アプリが動くこと、監視対象が安全であることを分ける。

{
  "schema_version": "sdc.heartbeat.v1",
  "event_id": "<UUID>", "sequence": 1,
  "observed_at": "2026-10-22T10:00:00Z",
  "connector_version": "0.1.0",
  "installed": {"mcs_commit": "<40hex>",
    "python_version": "3.14.0", "macos_version": "26.0"},
  "runtime": {"mode": "standalone",
    "mcs_process": "running", "loaded_commit": null},
  "clock_status": "unknown", "dropped_events": 0
}

bodyにtenant_id、IP、hostname、ユーザー名、患者件数、MCS本文、path、URL、環境変数、自由入力エラーは含めない。device_idは署名headerと資格情報から解決する。versionは限定された形式、commitは40hexまたはnull。収集不能はnull／unknownとし、空文字や0へ置換しない。

|表示軸    |確定ルール                                                                |
|-------|---------------------------------------------------------------------|
|登録状態   |pending / active / suspended / revoked。revokedは接続時刻より優先。             |
|通信の鮮度  |最後の認証済み接続から15分以内=online、15分超〜24時間=stale、24時間超=offline。未接続=never_seen。|
|観測の鮮度  |observed_atの新しさとclock_statusを別表示。遅配・時計異常のsnapshotは最新正常状態を置換しない。      |
|プロセス状態 |running / stopped / unknown。runningでも健康・侵害なしとは表示しない。                 |
|配備版と実行版|installedのcommitとloaded_commitを分離。実行版の証拠がないならnullで表示。                |

同じheartbeatの再送は保存済みreceiptを返し、last_observed_atを現在時刻へ更新しない。received_at／last_contact_atは中央時刻、observed_atは端末の主張として記録する。将来5分超または24時間超の古い観測は過去／不正時刻扱いとし、正常判定へ使わない。

> 正規Connectorが業務内容を収集しないことを保証対象とする。侵害端末が許可済み文字列へ秘密を符号化するcovert channelまで、schemaだけで排除できるとは主張しない。

14　R1：永続化と権限モデル

顧客キーを付けるだけでは分離にならない。queryと制約を一緒に固定する。

|論理テーブル                  |最小キー／用途                                                                                   |
|------------------------|------------------------------------------------------------------------------------------|
|tenants / installations |tenant_id、(tenant_id,installation_id)。R1はself固定。                                          |
|devices                 |(tenant_id,device_id)、installation/environment、状態、最高sequence、最新snapshot、最終接続、policy_epoch。|
|device_credentials      |key_id、tenant/device、世代、status、ciphertext、KEK id、作成・失効・猶予期限。                              |
|enrollments             |enrollment_id、token_hash、所属、期限、claim/fingerprint、admin/device確認状態。                        |
|ingest_receipts / nonces|(tenant,device,event_id)とbody_hash／保存結果、nonceの再利用検査。                                      |
|admin_memberships       |Access iss＋sub、tenant、role、状態。メール文字列だけで認可しない。                                             |
|audit_events            |tenant、actor種別、固定action、resource_id、epoch、結果、server時刻。秘密・自由文なし。                           |

実際のmigrationでは複合外部キーと索引を指定し、所属違いのdevice/installationをinsertできないようにする。任意SQLを公開しない。受信・管理のrepository関数は必須tenant引数を持ち、グローバルIDだけでrowを読む関数を禁止する。管理者の全件表示は明示roleと監査を要求する。

認証状態確認、重複insert、sequence更新、最新snapshot更新は1つの主DBトランザクション内で条件付き書込とする。先にSELECTし、別のawait後に無条件UPDATEする実装を禁止する。D1 Workers bindingのbatchはトランザクションを提供するが、個別runの列は同じ原子性を持たない。［S01］

R1 UIは登録／一覧／詳細／監査の4画面で十分。全応答no-store、HTMLエスケープ、CSP、same-origin、CSRF token＋Origin照合、GETで変更しない。Access JWTの署名・issuer・audience・exp/nbfを検証し、D1のcurrent membershipも確認する。［S03］

> role初期値：operator_ownerのみselfを管理。R3でtenant_admin・support_operator・auditorへ分離し、cross-tenant操作をdefault denyにする。患者への代理ログイン権限は作らない。

15　Mac側の組込み・標準ライブラリ境界

既存の責務を保ち、Connectorだけを停止・撤去できる。

|配置／既存所有者                                                          |追加・再利用する責務                                                                  |
|------------------------------------------------------------------|----------------------------------------------------------------------------|
|adapters/sdc/（新設候補）                                               |HTTPS transport・署名・登録・固定DTO・専用スプール・tick。全ファイル標準ライブラリのみで開始。                  |
|mcs/ops/mcs_cli.py                                                |connect / connection / disconnect / rotate-keyのローカル入口。argvにsecretを置かない。［G01］|
|mcs/ops/service_management.py<br>service_contract / scheduled_jobs|Connectorの単独launchd定義・導入・停止を既存管理へ登録。新しい汎用schedulerなし。［G03］                  |
|mcs_runtime / runtime_inspection                                  |実際のruntime modeと対象Pythonを識別。任意PATH上のpythonを使わない。                            |
|mcs_update / update_journal                                       |R5で再利用。R1はimportして副作用処理を呼ばない。［G02］                                          |
|tests・ci/gates・文書                                                 |新adapterの許可範囲、socket遮断、README生成・lint・回帰。既存gateを弱めない。［G04］                   |

R1 tickは同期の短時間処理とし、asyncio/to_thread、並行daemon、LLM、ブラウザ操作を追加しない。launchdは既存実行Pythonと絶対pathで起動する。単独lockを非blocking取得し、重複tickは固定結果で終了する。患者DB・Chrome profile・通知本文は開かない。

状態採取は固定の既存情報源だけに限定する。汎用doctorのstdout/stderr全体をクラウドへ転送しない。必要な読み取り関数の副作用を点検し、DTOを直接組み立てる。プロセス数やpidの存在だけで更新反映済みと認定しない。

設定・資格情報・sequence・スプールはrepo外の専用私有ディレクトリ ~/.mcs-security/ に分離する。カスタムrootはローカル導入時のみ指定できる。0700/0600、所有者・symlink検査、atomic write＋fsync。患者バックアップへ自動同梱しない。

> AGENTSはコア標準ライブラリ、完全合成テスト、実MCS・Keychain・原本DBへテスト接続禁止を要求している。R1で外部SDKや本番診断をテスト代替にしない。［G04］

16　Mac接続の負荷・オフライン・障害

低負荷で止められることを、機能と同じ完成条件にする。

|項目        |R1の設計初期値／挙動                                                                                                                 |
|----------|----------------------------------------------------------------------------------------------------------------------------|
|送信周期      |5分、起動ジッター0〜30秒。1 tickにHTTP最大1回（登録・鍵交換は別の対話処理）。                                                                              |
|timeout／再送|HTTP 10秒、tick 60秒上限。失敗後5→10→20→30分、±20% jitter。Retry-After尊重。4xxは固定分類し無限retryしない。                                           |
|保存        |heartbeatは最新1件へ集約。送信中1件はACKまたは明示失敗までID/bodyを固定し、未送信は最新1件へ集約する。ローカル状態遷移記録は1,000件または8MiB、最大7日。古い記録から破棄し欠落数を送る。R1は遷移ログを一括送信しない。|
|CPU／メモリー  |暫定受入予算：tickのCPU p95≤2秒、RSS≤64MiB、24時間でRSS／FD単調増加なし。保証値ではなく実測gate。                                                           |
|通信        |通常時、1台あたりpayload合計5MiB/日以下を初期予算とする。TLS overhead・更新配布は別計測。                                                                   |
|障害隔離      |Connector失敗で収集・通知・LLM・業務DBを停止しない。timeout後の子プロセスは所有者が終了を回収。                                                                  |
|ログイン状態    |R1は専用ユーザーのログインsessionが前提。ログアウト・FileVault前は通信できない場合がある。自動ログインは要求しない。                                                         |

中央が429／503の場合に新しいkeyや登録を繰り返さない。時計異常はTIME_SKEWとしてローカル表示し、認証成功後のserver_timeで差を診断する。未認証応答を使ってOS時刻や証明書検証を勝手に変更しない。

負荷試験は自社Macで接続前／接続後を同じ条件で比較する。既存MCS処理の完了時間・通知遅延・失敗率を記録する。業務側p95が10%以上悪化した場合は受入保留として原因を確認し、性能budgetを無断で緩めない。

> オンライン5分周期は24時間365日の有人監視や即時復旧のSLAではない。停電・OS未起動・ネットワーク断には現地対応を残す。

17　R2：脆弱性情報の自動更新

最初はOSV＋KEVだけ。照合の完全性と実際の導入構成を優先する。

|情報源／周期初期値    |取得・照合契約                                                                                                               |
|-------------|----------------------------------------------------------------------------------------------------------------------|
|OSV／構成変更時＋6時間|公開package ecosystem/name/version、またはcommitをquery。querybatchの各queryのnext_page_tokenを終端まで処理し、ID・modifiedだけでなく詳細を取得。［S05］|
|CISA KEV／1時間 |catalog全体の構造・count・CVEを検証。実悪用の優先度補助。未掲載を安全と扱わない。公式サイト取得不可時は事前承認した公式mirrorのみ。［S06］                                     |
|ベンダー情報／後続    |macOS／ブラウザなどは製品・build・修正版を明示したadapterを1つずつ追加。文字列の大小だけで判定しない。                                                          |
|EPSS／後続・日次   |30日以内の悪用可能性の補助指標。顧客侵害確率ではなく、KEV該当を低いEPSSで打ち消さない。［S07］                                                                 |

INVNT-01：実際の採用Python環境をmcs_runtimeで確定し、その環境のdistribution metadataを読む。依存moduleをimportしてversionを採らない。公開packageだけ外部照会対象。private package、direct_url、認証付きGit URL、ローカルpathは送らない。lockfileとインストール実態の差は別のfindingにする。

INTEL-01：固定allowlistの取得先だけに接続する。タイムアウト15秒、応答展開後16MiB、1回のbatch最大100件を設計初期値とし、超過・ページ打切りはpartialとする。応答から指示された任意URLへ自動アクセスしない。外部HTML／説明は不信データとして表示時にescapeする。

入力snapshotのcompleteフラグ、hash、取得時刻、対象runtime、source revisionを保持する。取得失敗・不完全応答・異常な全件消失で前回のfindingを解決済みにしない。OSV照会成功24時間以内、KEV取得成功24時間以内、inventory取得24時間以内を鮮度初期基準とする。

> 本書作成時、CISAサイト直読は403だった。公式検索結果と公式mirrorの存在は確認したが、実フィードの通信受入はR2で行う。今回「最新脆弱性DBを取得済み」とはしていない。

18　R2：影響判定・攻撃指標・優先順位

攻撃者の人物特定ではなく、出典・鮮度を持つ技術的指標を扱う。

|軸            |記録する状態                                                                                |
|-------------|--------------------------------------------------------------------------------------|
|version_match|affected / candidate / not_affected / unknown。根拠のpackage、version、advisory revisionを保持。|
|exposure     |reachable / not_reachable / unknown。端末自己申告と外部検証を区別。                                   |
|intel_health |fresh / stale / partial / unavailable。findingのseverityと独立。                            |
|resolution   |open / mitigated / fixed_verified / accepted_risk / withdrawn。単なる通知既読を修正済みにしない。       |

version範囲はecosystemに対応する検証済み規則を利用する。R2はOSVの正確なname＋version照会を基本にし、全言語の自作version parserは作らない。CVE/GHSA/OSV aliasesを正規化しても元source IDと撤回履歴を保持し、過剰な推移的統合で別事象を消さない。

優先順位は「該当が確認された実悪用」「外部到達性」「権限・データへの影響」「修正版の有無」「業務への変更影響」で判断する。CVSSやAIの単一scoreだけでパッチ・遮断を自動承認しない。更新後、実行版と完全な構成snapshotを照合して初めてfixed_verifiedへ進める。

ThreatFox／URLhaus／ATT&CKは後続adapter

IOCはtype/value、first_seen/last_seen、valid_until、source、confidence、withdrawnを持つ。商用利用・再配布・取得頻度の条件を確認するまでOFF。外部IOCだけで全顧客へ遮断を行わない。ThreatFoxはIP再割当等の誤検知対策で古いIOCを失効するため、失効済み指標を独自に復活させない。［S08］

端末のネットワークsensorを実装していない段階では「悪性通信の有無」はunknown。フィードを取得しただけで、Macの全通信を照合したと表示しない。ATT&CKは分類・手順整理に限り、個人・国・組織の断定としない。

> 脅威情報更新、検知ルール変更、ソフト更新、実行権限変更は別の操作。LLMは任意の説明補助であり、キー・コマンド・raw logへアクセスさせない。

19　R3：顧客公開・データ保持・分離

1社1台から開始し、2社目の前に越境テストを再度通す。

顧客公開の前提は、同意した取得項目、管理者、保守窓、通知先、停止／撤去、データ返却／削除、事故連絡、料金上限の確定である。医療機関全体の防御・法令適合を自動保証するサービスと説明しない。MCS本体の既存転送許諾は本契約とは別に維持する。

|データ       |保持初期案／契約確定時の扱い                                              |
|----------|------------------------------------------------------------|
|heartbeat |最新1件＋状態遷移30日。重複hash 24時間、nonce10分。                          |
|構成snapshot|最新＋変更履歴30日。古い履歴は削除し、現在値の鮮度は残す。                              |
|認証／操作監査   |180日を初期案。R1自社は90日。法定期間を意味せず契約で変更する。                         |
|脆弱性finding|未解決は現状態、解決履歴180日。source利用条件を超えて再配布しない。                      |
|診断出力      |固定DTOのみ、原則7日。任意ファイルの自動取得はしない。                               |
|失効墓標      |device/keyの無効を復活させない最小識別子・epochはdevice lifecycle中保持。秘密は別途破棄。|
|バックアップ    |保持上限と鍵破棄を定義し、削除後に復元されても再公開しない。                              |

顧客分離はAPI、SQL、cache、notification、download、search、export、R2 key、操作承認の全経路で検証する。サポート担当は担当顧客の明示grantだけを参照し、他顧客の存在をエラーで漏らさない。契約に物理隔離が必要なら別DB等を用意し、共有D1のまま約束しない。

申込・撤去・顧客名の入力は監査するが、患者名をラベルや理由欄に入力しない案内を設ける。不要なCloudflare request body/headerログ、tail、console dumpを無効化する。IP等のプラットフォーム運用ログの保持は契約・設定を確認し、アプリの非保存方針と区別する。

> 同意を撤回した顧客は、接続停止→資格情報失効→保留操作無効化→専用制限の解除確認→保持／返却／削除の順。単にkeyを消して未解除操作を放置しない。

20　R4：承認付き定型サポート

診断を先に完成させ、再起動は別の受入後に追加する。

|操作                   |範囲／権限                                                     |
|---------------------|----------------------------------------------------------|
|diagnostics.read（R4a）|許可された固定項目だけ。汎用doctor全出力、ログtail、ファイル読取は不可。                 |
|service.restart（R4b） |検証済みservice_idの列挙だけ。任意label・pid・path・argvは禁止。通知再送等の副作用を明示。|
|禁止                   |任意shell、任意URL取得、sudo、OS再起動、DB復元、MCS投稿、患者閲覧、任意ファイル転送。      |

操作契約：operation_id、tenant/device/environment、固定type、列挙params、purpose_code、requested_by、approved_by、policy_epoch、local_consent_epoch、payload_hash、issued_at、not_before、expires_at。顧客tenant_adminの同意または範囲限定事前policyと、担当support_operatorの許可の両方が必要。

端末は永続receiptへ登録し、ローカル許可を確認、既存操作lockを取得した後、中央へ短寿命execution grantを取得する。grantは最大30秒・operationに一回限り・payload hashとpolicy epochに束縛する。commit後の取消はin-flightとなる旨を明記し、期限内かを副作用直前に再検証する。オフライン新規実行は不可。

proposed → approved → queued → locally_admitted
  → grant_consumed → running → succeeded / failed / unknown
未消費：canceled / expired / denied
消費済み：同じoperationでreceiptを照合。自動再実行しない。

Task取消やネットワーク切断で同期threadが止まると仮定しない。操作所有者が同期仕事・subprocessの開始から終了まで保持し、closeは新規受付停止と終了待ちを分ける。既存lifecycle ownerを拡張し、別の隠れthread管理を作らない。

> mcs_update.pyのローカルapply -command-idはshell userを信頼する経路であり、遠隔承認の正本にはできない。正規receipt経路へ接続し、CLIに文字列を渡すだけの実装は禁止する。［G02］

21　R4／R5：署名・鍵分離・復元後の信頼

端末接続鍵を盗まれても、ソフトウェアを自由に配布できない構成にする。

SIGN-01：R1のtransport HMAC、R4の操作署名、R5のリリース署名、root keyring更新署名を別鍵とする。R4/R5はRSA-PSS 3072bit、SHA-256、saltLength=32を採用する設計基線とする。中央はWeb Crypto、Macは限定adapterから監査済みOpenSSL署名検証を呼び、Pythonコアへ独自暗号実装を追加しない。［S10・S11］

署名envelopeは固定alg・kid・purposeとbase64url payload、signatureからなる。署名対象はバージョンprefix＋purpose＋kid＋payloadの正確なASCII bytes。復号したJSONは厳格schemaで検証し、別用途key、未知alg、未知kid、期限切れ、巨大payload、重複keyを拒否する。Macの使用binaryは実path・所有者・対応版を検査し、PATH探索・shell=Trueは禁止。

R4開始前にMacとWorkersの共通test vector／不正signatureを実機受入し、既存ci/gatesにadapter限定の許可を追加する。署名verifyをコアへ広げない。対応OpenSSLを検証できなければR4を停止し、HMACや検証省略へ降格しない。R1にはこの依存を加えない。

操作signerは認証・現在のpolicy・承認・署名対象を自ら確認し、任意bytesを署名する汎用APIにしない。release署名秘密はFleet/Admin Workerからアクセス不能な独立したリリース経路へ置く。R5のroot keyring更新は別保管3鍵のうち2鍵の署名を必須とする。通常の配備credentialからroot鍵を利用できない構成にし、未構築なら顧客への更新機能を有効化しない。同一担当者が2鍵を扱う運用を独立した二者レビューとは呼ばない。

DB復元で過去の許可を復活させない

RESTORE-01：D1復元・snapshot移行はmaintenance quarantineで実施し、通常通信と新規操作を停止する。外部運用基線にあるrealm_epochを新しく発行し、復元した全device credentialをsuspended、未完了operationをreconcile-onlyへ移す。失効履歴を正本で確認し、再承認するまで再開しない。運用者が無断で復元しても自動安全になるとは保証しない。

> TUFの巻戻し・凍結・鍵侵害モデルを参照するが、独自manifest署名をTUF準拠とは呼ばない。完全TUF採用は後続ADRとし、現在の受入条件を省略する理由にしない。［S12］

22　R5：更新・復旧の契約

最新版の自動取得ではなく、固定した検証済みリリースを既存所有者が適用する。

R5aは更新計画と事前検証だけ、R5bで適用する。manifestはproduct、release_id、immutable commit、artifact SHA-256／size、依存lock hash、対応OS／CPU／Python、minimum updater、schema互換性、issued/expiry、release sequence、復旧方針を含む。URLやtagの名前だけで更新対象を確定しない。

DOWNLOAD-01：承認済み配布host・pathとdigestに束縛し、取得bytes上限・timeoutを設ける。署名とhash検証前に展開・実行しない。archiveの絶対path、..、symlink/hardlink逸脱、展開爆弾、実行hookを拒否する。Git取得を使う場合も到達先とcommitを固定し、submodule／hook／credential継承を無断で有効化しない。

|段階|完了証拠                                                                     |
|--|-------------------------------------------------------------------------|
|計画|現在版、対象digest、手編集の有無、空き容量、runtime、schema、実施窓、バックアップ確認。                    |
|承認|顧客・端末・対象版・precondition hash・保守窓を固定。計画後の変化は再計画・再承認。                       |
|適用|既存update.lock→run.lock、journal、quiesce、復旧watchdogを利用。別のgit pull実行経路を作らない。|
|検証|installer exitだけで成功にしない。新runtimeの起動証拠、版、health、再接続、未処理receiptを照合。        |
|復旧|コードのrollbackとDB復元を分離。互換性がない場合は停止し、損失見込み付き別承認へ。                           |

canaryは自社検証機→同意済み試験1台→顧客ごとの少数batch。段階間に業務代表処理と24時間の状態確認を初期gateとする。failureまたはunknownが1台でも出たbatchは次batchへ進めない。全顧客一括更新は初期提供しない。

> 通信断・支援期限切れ後も、開始済み更新は既存所有者が安全な完了／復旧まで管理する。killして自動rollbackする仕様にはしない。リリース署名と当該顧客への適用承認は別条件。

23　R6／R7：自社Web監視と限定防御

Macの接続とWeb WAFの実行を、同じ機能として扱わない。

R6は実配置を確定した在宅カレンダー等の1アプリ・1認証境界から始める。Access側の認証観測と、アプリ内membership／permission拒否を別のkindにする。サンプリングWAFログを完全な試行件数へ換算しない。送信は業務認証に同期依存させず、既存outboxへ最小追加する。

R7で初めてWAF Executorを分離する。leaseの主キーはtenant/asset/environment/list/IPとし、対象ホスト・route classを登録済みassetから解決する。全顧客共通の自動IPリストを禁止する。認証前に顧客を識別できない共有hostでは顧客限定の自動制限を有効化しない。

APIの非同期更新はaccount単位で調停し、解除を追加より優先する。counterは成功分だけでなくreserved/unknownも上限へ含める。list edit tokenは単一listだけに権限限定できる前提にせず、account-level blast radiusを管理する。リスト数とプランは実装前に再確認する。［S02］

|項目    |有効化条件                                                                      |
|------|---------------------------------------------------------------------------|
|対象    |合意したブラウザ経路のみ。API／Webhook／mobile／health／医療callbackをinteractive challengeしない。|
|値     |旧閾値100失敗／20主体／5分、60分leaseは未校正。初回pilotは1 asset、同時5IP、1日5追加、lease10分以下から測定。  |
|観測gate|7日以上と、正常ログイン100件以上のreviewを初期目安にする。少数なら延長し、期間だけで合格にしない。                     |
|解除    |R0のreceipt・unknown契約、反映確認、独立Cron、残留通知、手動解除を実機試験。                           |
|適用の表示 |API accepted、list observed、edge behavior verifiedを別表示。反映伝播の即時性を保証しない。      |

> login画面へのChallengeだけでは認証API直接試行を防げない。APIには認証設計・固有rate limitを別に持たせる。既存WAFや認証を緩めて対応してはならない。［S09］

24　R8：直接遠隔支援の境界

SSHを常設万能口にせず、定型支援で解決できない場合に限る。

R8aは期限付きSSH、R8bは別受入の画面共有。顧客、端末、担当者、ticket、目的、開始／終了時刻を固定し、MFAと顧客承認を要求する。顧客LAN全体のrouting、任意root、無制限port forwarding、agent forwarding、file transferを既定拒否する。

専用非管理者アカウントを使い、患者データへのread権限を付けない。必要な業務変更はR4/R5の限定操作経路を使う。顧客Macへの新しい公開port開放を要求しない。Tunnel採用時は外向き7844 TCP/UDPの条件を確認し、R1のHTTPS接続とは導入条件を分ける。［S13］

通常のAccess HTTP applicationの期限は既存SSH/VNC接続の終了保証ではない。Access for Infrastructureには接続期限機能があるため方式を区別するが、端末側でも期限・取消・独立watchdogを管理し、中央が止まっても支援を延長しない。［S14・S15］

切断は端末側セッション・専用子プロセス群を対象に行う。既存MCSサービスや別の正当なsessionを巻き込まない。恒久authorized_keys・鍵・tunnel tokenを残さず、終了証跡を照合する。期限は初期30分、延長は再承認とする。

画面共有は患者情報取扱いの別経路

macOS側の権限・VNC互換性・ロック時挙動は実機受入する。画面に患者情報が出る可能性を説明し、録画・clipboard・任意転送はOFF。閲覧が必要な場合は閲覧範囲・担当・保持を別合意する。監視DTOが非PHIでも、画面共有まで非PHIとは説明しない。

> 停電、OS未起動、FileVault解除前、Connector自体の破損には現地対応を残す。常時root helperや自動ログインでその穴を埋める変更は本仕様外。

25　自社システム・顧客配置への接続

一つのConnectorで、無関係な院内システムまで管理できるようにしない。

|対象          |後続接続点                   |保持する境界                              |
|------------|------------------------|------------------------------------|
|hermes-mcs  |R1の最初の実対象。版・固定診断・既存保守経路。|患者DB・本文・添付・Cookieを中央へ送らない。          |
|在宅カレンダー     |R6候補。Access／アプリ認可の観測。   |認証失敗と権限拒否を分離。現在のrepoと配置を接続時に再調査。    |
|PH-OS       |制御面・tenant境界・配備版。       |過去AWS/Cloudflare記述に差がある。現配置を決め打ちしない。|
|LINE harness|スタッフ認証・管理認証・Webhook署名。  |LIFF/API/Webhookへ一律Challengeをかけない。  |
|yrese       |認証・配布・管理操作のみ。           |純粋算定エンジンへ通信・暗黙時刻を追加しない。             |
|レセミル        |開発・ビルド・配布・更新経路。         |端末内レセプト解析データの外部送信ゼロを維持。             |

|導入形態          |接続方式                                                                              |
|--------------|----------------------------------------------------------------------------------|
|自社運営SaaS      |管理側Cloudflare内で接続し、顧客ごとのasset/environmentへ束縛。顧客へ別Cloudflare契約を要求しない。              |
|顧客所有Cloudflare|顧客側Executorにwrite tokenを保持。中央は固定action要求だけ送り、顧客側が再認可。アカウント横断Service Bindingを仮定しない。|
|顧客Mac mini    |同梱Connectorの外向きHTTPS。標準は監視のみ。TunnelはR8の追加選択。                                      |

接続台帳に、所有者、契約顧客、稼働host、環境、認証境界、許可操作、責任者、停止方法を記載する。IPだけをasset identityにしない。接続変更は対象製品ごとのPRと受入に分割し、全repoへ一括注入しない。

> hermes-mcs以外の現コード・実配備は今回の監査対象外。表は採用方針であり、既に接続済み・対象製品の本番状態確認済みという意味ではない。

26　積み上げるリリースと判断ゲート

R1、R3、R5の各区切りで単独の実用価値を成立させる。

|段階     |最小の価値           |出荷gate／除外                                |
|-------|----------------|-----------------------------------------|
|R0     |安全修正と再現基線       |旧11＋回帰6＋停止/結果不明試験。enforceは引続きOFF。        |
|R1     |自社Mac1台の状態・版が見える|登録／失効／offline／停止／ログ漏えい／Mac実機。命令口なし。      |
|R2     |自社構成の脆弱性照合      |OSV全page、KEV、unknown／鮮度／構成差。自動patchなし。   |
|R3     |顧客監視MVP         |顧客A/B分離、Keychain、同意・保持・撤去、1社1台受入。        |
|R4a→R4b|定型診断→限定restart  |署名、権限、取消、lock、receipt、終了所有者。任意shellなし。   |
|R5a→R5b|更新計画→承認適用       |固定artifact、復旧、runtime証拠、canary。無承認DB復元なし。|
|R6→R7  |Web観測→限定防御      |1asset、誤検知、API分離、非同期反映、独立解除。             |
|R8a→R8b|SSH→必要時の画面支援    |顧客承認、端末側期限、Mac互換性、情報取扱い。                 |

主系列はR0→R1→R2→R3→R4→R5。R6はR3後に独立開始できるが、同時に進行するrelease段階は原則1つ。R7はR0とR6、R8はR4の受入を必要とする。独立したテスト・文書・小変更は同一段階内で並行できるが、共有ファイルの所有者を1つにする。

各releaseはimplementation complete、synthetic tested、real-environment accepted、customer enabledの4状態を別に持つ。PR mergeやversion tagを顧客有効化と同義にしない。R2以降はflagだけでなく未使用secret／binding／API自体も作らず、最小能力で運用する。

> 追加要求が来た場合、今の段階のgateを変えるのか次段階に入れるのかを記録する。「全体完成まで運用価値ゼロ」になる巨大改修は採用しない。

27　運用・障害・費用と復旧

警告を出すだけでなく、誰が何を止め、何を残すかを決める。

|障害           |必須動作                                                 |
|-------------|-----------------------------------------------------|
|中央／D1停止      |通常MCS業務継続。保存ACKを返さない。新規操作停止。管理画面に監視不能。               |
|Queue／分析／通知停止|状態受信と解除を巻き込まない。DLQ・backlog・解除待ちを独立監視。                |
|端末鍵侵害        |対象deviceを失効、新規操作停止、他社影響を確認。再登録は別device。              |
|配布鍵侵害        |新規配布停止、独立root信頼で交換。通常consoleだけで自分を再承認しない。            |
|監査保存失敗       |新規高影響操作を拒否。解除は許可済み安全処理としてretryし、最小receiptも保存不能なら人へ通知。|
|通知先不達        |送信を成功とせず、管理画面の未達状態と合意済み代替連絡へ。無限通知しない。                |
|誤検知          |対象asset新規制限停止、既存制限解除、業務確認、根拠と再有効化条件を記録。              |

R1自社の運用目標：最終接続から15分でstale。R3以降の通知は同一finding＋状態世代で重複排除し、同じ未解決事象の再通知は6時間を初期値とする。24時間有人監視や確定復旧時間は契約で別途決める。自社metadataのRPO24時間／RTO1営業日を暫定目標とし、復旧演習で測る。

Cloudflare内のbackupは同一account侵害の独立バックアップではない。設定・鍵復旧手順・最低限の監査保全を別管理へ置く。D1 Time Travelの保持・復元挙動は契約planで確認し、復元後は21章の隔離を行う。［S16］

定期通信は5分×30日で1台8,640回、100台864,000回/月。これはrequest数だけでDB write・retry・通知を含まない。端末別・顧客別・全体の上限を設け、月額上限は契約承認値を設定する。上限超過時はAI／情報源追加など任意処理から止め、解除・失効・監査を先に維持する。

> R1で無料枠だけを前提にしない。有料契約・フィード契約・権限変更は承認後。具体的な価格は本書で固定せず、配備時点の公式単価を見積書へ記録する。

28　受入試験の体系と必須証拠

成功例だけでなく、拒否・競合・中断・復元を受入対象にする。

|試験群            |必須oracle                                                                 |
|---------------|-------------------------------------------------------------------------|
|T00〜T08／R0     |既存11成功、F01〜F06が安全値へ改善、取消前後の線形化、重複dispatch、late ADDの解除。                   |
|T09〜T17／R1登録認証 |期限切れ／再使用／別鍵claim拒否、二重確認、scope違い、時刻、nonce、body衝突、失効競合、鍵交換中断。              |
|T18〜T25／R1状態・運用|古いsequence拒否、状態鮮度、患者データ非読取、ログ漏えい、symlink、負荷、offline、Connector撤去。         |
|T26〜T30／R2     |querybatch各pagination、別名／withdrawn、partial／stale、ecosystem、実行環境採取失敗。     |
|T31〜T35／R3     |API/SQL/cache/export/notification越境拒否、Keychain、復元隔離、契約と撤去、noisy neighbor。|
|T36〜T41／R4     |signature purpose、承認と現在許可、lock後失効、重複／ACK喪失、thread teardown、出力漏えい。        |
|T42〜T46／R5     |manifest／hash／署名、タグ移動、archive逸脱、plan変化、更新中断／DB互換性／runtime確認。             |
|T47〜T50／R6〜R8  |trusted IPと遅配、API/共有NAT、解除独立・drift、SSH期限／画面権限。                           |

合成試験は外部通信を禁止する。fixtureは完全合成とし、実投稿の匿名化や本番DBのコピーを使わない。Mac／Cloudflareの実機受入は別の明示承認済み環境とdummy deviceで行う。既存テスト数を減らしたり、timeout増加・skip・catch-allでgateを通したりしない。

証拠にはcommit、依存lock、OS／runtime、実行コマンド、成功/失敗数、ログ、known issues、未実施項目、承認者を残す。仕様のtest ID→実テスト関数／CI job→結果artifactをtraceする。acceptedとenabledの記録は分ける。

> 添付acceptance-tests.jsonは全51件のシナリオ・期待値・対象段階を記載する。今回実行したのは既存11件と安全回帰6件のみであり、他の受入試験を実行済みとはしていない。

29　最初のPRと実装担当への指示

次に実装するものを、R0→R1の小さな変更単位に分ける。

|PR   |内容                                    |完了証拠                            |
|-----|--------------------------------------|--------------------------------|
|PR-00|基線・hash・テストコマンド固定。今回の失敗6件をtestへ追加。    |原本同等の旧11pass＋回帰6fail。実ネットワークなし。 |
|PR-01|R0の許可/CAS・送信意図・結果不明・衝突検査。             |回帰6件の該当分pass、race／DB失敗試験。       |
|PR-02|R0解除の独立経路、receipt移行、停止runbook。        |全R0 gate pass。独立レビュー。ここでR0を閉じる。 |
|PR-03|R1契約fixture、Fleet schema、登録・失効・鍵交換API。|body／scope／state／cryptoの拒否試験。   |
|PR-04|Macの送信専用adapterとCLI、専用lock／spool。     |stdlib/ci gate、秘密・PHI非送信、既存動作回帰。|
|PR-05|Access管理画面、JWT＋role、登録承認・監査・状態。       |Access迂回/CSRF/XSS／IDOR否定試験。     |
|PR-06|承認済み検証Cloudflare＋自社Mac1台で受入。          |疎通・失効・offline・鍵交換・負荷・撤去。R1完了。   |

実装担当へそのまま渡す開始条件

本書と付属evidence／contractsを読み、最初はPR-00〜PR-02だけを実装する。作業tree・branch・既存変更を確認し、原本を上書きしない。製品名は表示だけ変更し、CFAD-v1署名prefix／旧API／既存資源IDは無断変更しない。R0完了前にR1命令口や後続機能を追加しない。

hermes-mcs変更前は実checkoutのAGENTSとSECURITYを読み、今回参照commitとの差分を確認する。医療core・抽出世代・通知仕様・MCS操作を変更しない。必要な新adapterと既存導入責務の最小拡張に限定する。対象commitが変わった場合は差分と影響を記録する。

> 成果報告：変更ファイル、解消したF-ID、対応T-ID、実行結果、未実施、承認が必要な次操作を示す。「動くはず」「テスト済みの予定」で完了を宣言しない。

30　凍結した決定・残るゲート・受入署名

未確認事項は、仕様を曖昧にするのではなく、有効化を止める条件として扱う。

|ADR   |確定した判断                                            |
|------|--------------------------------------------------|
|ADR-01|最初はR0→R1。Mac1台の送信専用監視。Web自動防御は後段。                 |
|ADR-02|R1は2 active Workers＋専用D1。患者DBとWAF writeを分離。       |
|ADR-03|R1 transportはHMAC＋主DB失効、登録二段階、厳格body・冪等性。         |
|ADR-04|R1自社だけ専用0600 secret file、R3顧客公開はKeychain受入が必須。    |
|ADR-05|操作と配布は用途別RSA-PSS署名、OpenSSL限定adapter。実機互換性なしで有効化不可。|
|ADR-06|送信確定点後の取消は照合・解除。外部副作用exactly-onceを約束しない。          |
|ADR-07|R2はOSV/KEV、全量SIEM・IOC自動全社遮断・独自EDRは作らない。           |

|有効化前に必要な確認                                              |止める段階                     |
|--------------------------------------------------------|--------------------------|
|検証account/domain、Access audience、担当者、費用上限、Mac OS/runtime|PR-06の実配備・実機受入。合成実装は進められる。|
|顧客合意、Keychain、保持、連絡体制、tenant分離                          |R3顧客公開。                   |
|署名vector、gate改訂、receipt接続、独立承認、復旧                       |R4／R5書込。                  |
|対象経路、WAF plan、誤検知評価、実解除・残留試験                            |R7 enforce。               |
|SSH方式、OS権限、端末側終了、情報取扱い                                  |R8直接支援。                   |

最終受入票：段階／対象commit／設定hash／実装済／合成試験済／実機受入済／顧客有効化済／未解決F-ID／rollback／承認者／日時を記入する。作成者以外の確認がない場合は「独立レビュー未実施」を残す。今回の文書レビューは1つの実行主体による複数観点の再点検であり、第三者監査ではない。

> 現在の判断：R0のローカル修正に着手可。R1はR0受入後。現MVPの自動防御・顧客展開・遠隔操作は未許可／未受入。

31　根拠資料・確認範囲 1/3

原著・公式文書・実ソースと、設計判断を分けて追跡する。

参照確認日：2026年10月22日（日本時間）。設計上の閾値・構成・gateは本書の判断であり、提供元による製品保証ではない。

［L01］既存計画書 v1.1

会話添付：システム防御センター_全体構想・段階開発計画_v1.1_2026-10-22.docx

全文確認。元ファイルは不変。

［L02］既存MVP

会話添付：cf-autodefense-mvp.zip

src/index.js・edge.js・security.js・poller.js、SQL、設定、既存試験。

［L03］前回レビュー

会話添付：cf-ad-review.zip

README・回帰試験・記録を確認し今回再実行。

［G01］hermes-mcs CLI

https://github.com/yusuketakuma/hermes-mcs/blob/6940d135f0e642b932b7164869f199e7cef89503/mcs/ops/mcs_cli.py

1〜170行。blob 371cee64acf6858829c908218002b82811b16367。

［G02］hermes-mcs 更新所有者

https://github.com/yusuketakuma/hermes-mcs/blob/6940d135f0e642b932b7164869f199e7cef89503/mcs/ops/mcs_update.py

1〜95行。blob 3cf33a4e831da7f24dc6ae43f65ab3494c7b443c。

［G03］hermes-mcs サービス管理

https://github.com/yusuketakuma/hermes-mcs/blob/6940d135f0e642b932b7164869f199e7cef89503/mcs/ops/service_management.py

1〜110行。blob 2f46a87bbe20505382047ddb14403428e78b16d4。

［G04］hermes-mcs AGENTS

https://github.com/yusuketakuma/hermes-mcs/blob/6940d135f0e642b932b7164869f199e7cef89503/AGENTS.md

1〜130行の返却範囲。stdlib・合成試験・既存gateを確認。

［S01］D1 batch／read replication

https://developers.cloudflare.com/d1/worker-api/d1-database/

通常queryのprimary経路、batch原子性。replicaの鮮度は別資料も確認。

［S02］Cloudflare Lists API

https://developers.cloudflare.com/waf/tools/lists/lists-api/

非同期write・429等。実アカウント受入は未実施。

32　根拠資料・確認範囲 2/3

原著・公式文書・実ソースと、設計判断を分けて追跡する。

参照確認日：2026年10月22日（日本時間）。設計上の閾値・構成・gateは本書の判断であり、提供元による製品保証ではない。

［S03］Cloudflare Access JWT validation

https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/

Worker内JWT検証。Access通過だけでapp認可は完結しない。

［S04］Workers公開経路／Preview

https://developers.cloudflare.com/workers/configuration/routing/workers-dev/

preview/version URLも別確認。本文の設定は提案。

［S05］OSV querybatch

https://google.github.io/osv.dev/post-v1-querybatch/

ID/modifiedとqueryごとのpagination。詳細取得が必要。

［S06］CISA KEV

https://www.cisa.gov/known-exploited-vulnerabilities-catalog

公式検索結果で確認。直読403。公式mirror: github.com/cisagov/kev-data。

［S07］FIRST EPSS FAQ

https://www.first.org/epss/faq

今後30日の悪用可能性という意味と補助的利用。

［S08］ThreatFox／URLhaus

https://threatfox.abuse.ch/api/

商用条件とIOC失効。URLhaus: https://urlhaus.abuse.ch/api/

［S09］Challenge Pages

https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/

R7のAPI/Webhook互換性は実経路で受入する。

［S10］Workers Web Crypto

https://developers.cloudflare.com/workers/runtime-apis/web-crypto/

RSA-PSS/HMAC/AES-GCMの提供仕様。Mac互換性は未検証。

［S11］OpenSSL署名検証

https://docs.openssl.org/3.0/man1/openssl-dgst/

RSA-PSS optionはopenssl-pkeyutlも参照。対応Mac binaryは実装時確認。

33　根拠資料・確認範囲 3/3

原著・公式文書・実ソースと、設計判断を分けて追跡する。

参照確認日：2026年10月22日（日本時間）。設計上の閾値・構成・gateは本書の判断であり、提供元による製品保証ではない。

［S12］TUF Security

https://theupdateframework.io/docs/security/

rollback/freeze/鍵侵害等の脅威モデル。TUF準拠を宣言しない。

［S13］Tunnel firewall

https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/

外向き7844条件。通常FleetはHTTPSのみ。

［S14］Access session management

https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/

通常Accessと既存SSH/VNC接続期限の区別。

［S15］Access for Infrastructure SSH

https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/use-cases/ssh/ssh-infrastructure-access/

InfrastructureのSSH期限機能は別方式。

［S16］D1 Time Travel

https://developers.cloudflare.com/d1/reference/time-travel/

backup/PITRの提供機能。保持はplanと現設定を確認。

［S17］Queues delivery guarantees

https://developers.cloudflare.com/queues/reference/delivery-guarantees/

at-least-once。外部副作用のexactly-onceを保証するものではない。

［S18］D1 read replication

https://developers.cloudflare.com/d1/best-practices/read-replication/

replicaは非同期。安全判断に古いreadを使わない。

［S19］Workers Previews

https://developers.cloudflare.com/workers/previews/configuration/

bindingの本番参照に注意。検証環境を明示分離。