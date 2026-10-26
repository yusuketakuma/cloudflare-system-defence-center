# R5b 製品updater接続の設計

2026-10-25。`CSDC-R5B-PRODUCT-DESIGN-20261025`。状態は設計・実装候補。実装状況は分割ごとに扱い、P2全体の受入と実機の有効化は未完了。各実装では独立レビューと、MCSとのexact path・現在hash・claim/tool終了の照合を行う。

## 1. 目的と今回の境界

同タブユーザーが選択した「製品 updater との接続」を具体化する。中央の閉じたR5a/R5b契約をPython側で検証し、端末の計画・個別同意・受付・grantの一回消費を、既存Git updaterの排他・journal・復旧へ接続する。中央契約を製品の都合で弱めない。

今回は開発ソースと合成fixtureでの実装・検証まで。実鍵、真正な初期root配布、実機の有効化、device registrationの投入、顧客更新ON、配備・公開、実データの移行・復元は含めない。中央の登録は空、`verified_result_supported=false`を維持する。Consoleのブラウザ確認は今回のユーザー選択に含まれない。

独立受入は、契約移植、ownerの保存と副作用境界、製品接続、実機・鍵・運用を分ける。「Pythonで検証した」「Git HEADが変わった」「中央がgrantを出した」のどれも、残りの成功を意味しない。

## 2. 根拠と既存実装との差

製品の参照候補は固定commit `ff2725232f296f615896d2b3e10b5f3d2b22c64f`。稼働installationの認定ではない。`/Users/yusuke/.mcs-wt/v1.1.0` の作業HEADは参照時点で祖先の `6b3a7560658f30a089831ab93199a7117c515828` であり、実装の書込み先としてこのHEADをそのまま使わない。設計はgit showによる固定commitを根拠にし、実装登録前にMCS rootが返す正本checkout・current hash・未返却差分を照合する。候補manifest内でもUPGRADE_AGENT.md/test_mcs_update.pyにはHEADとの差がある。MCS rootのsource-facts packet SHA-256は `5631aad4f339743f2f6522986023ff0adb9e8517faaa33a18fdd06574b4f7d9e`。記載9pathのhashを固定commitへ照合済み。

| 既存コードの事実 | 接続設計への帰結 |
| --- | --- |
| `mcs_update.apply`はupdate.lock取得後、journal・候補検査・backupを行い、その後にrun.lockを取る（1979〜2043付近） | grantをmergeの直前に置く案では、先行する副作用を覆えない |
| `_apply_runtime_gate_errors`は`repair_recovery=True`を渡す | これを「読取り専用preflight」と呼んでgrant前に流用しない |
| `precheck_tag`は候補の`mcs_setup`を子Pythonで実行する（657付近） | 単なるファイル検査ではない。未認証artifactから呼ばず、新しいrelease経路では実行許可の後に置く |
| `update_journal` v1にはstages/applied/attempts/executed/applyingがあり、原子的に保存する | 形式を破棄・初期化しない。stageは副作用前にも記録され、完了の証明ではない |
| `command_id`のexecutedは成功後の重複防止 | grantの耐久SPENTの代わりにしない |
| post-merge子へrun.lock FDを渡し、親が両lockを保持する | 新しいwrapperも親のlock所有とFD引渡し・timeout kill/reapを保つ |
| applied/doneの保存後、gateway restartはfire-and-forget | 版・health・Slack/CSDC再接続・実配送の検証済み成功を返さない |
| 既存のowner_id/revision、R5aのT/R/H/I/F/J、grant消費は未定義 | 新しい責務として実装・試験し、既存機能があると説明しない |

ここでH/I/Fは`highest_seen`・`installed`・`highest_installed`（code_seq/release_id）である。updaterコメントの事故・試験IDのH/Fとは別物。`base_sha`やsemverだけから署名済みrelease identity、過去の最高値を作らない。

中央正本は `fleet/releases/{contracts,signatures,apply-wire,apply-signatures}.js`、`contracts/releases/{release,apply,apply-api}.schema.json` とvectors。本書は新しい製品側設計であり、既存中央設計の「製品未接続」という観測を実装済みへ読み替えない。

## 3. 最小構成と入口

既存の`mcs support`を入口にし、`mcs support release plan CASE_ID`、`consent OPERATION_ID`、`run OPERATION_ID`、`status`を専用CLIへ転送する。素のpython3、任意repo、任意URL、grant本文や鍵をargvへ渡す入口は作らない。既存のconnect/stop/restartとrelease同意は別に保持する。

`plan`は何を取得・検査するかを番号付きで確認し、`consent`は検証したpreviewの対象版・端末・実施窓・実行内容を示し、既定は中止。中央の承認と端末の変更同意を別々に確認する。`run`は同じ生存ownerの予約を作り、必要な受付・grantを要求する。再起動後は保存されたgrantを実行せず、status/reportだけを収束させる。

`status`は「中央で許可を発行」「端末で一回消費済み」「適用開始境界を通過」「導入commit/lockを観測」「再接続未確認」を区別する。内部IDを通常案内へ羅列しない。異常時は固定コードと次の手順だけを出す。

既存`Store`の私有ディレクトリ・nofollow/regular-file・原子的保存・期限付きlockを再利用する。患者ledgerやrepo内にCSDCのgrant、同意、Trustを混ぜない。取得は固定HTTPS origin/path、redirect/proxy/任意認証継承なし、既存transportと匿名pipe carrierの期限/子reapを継承する。

## 4. 機械契約と公開鍵

Python側へR5aのstrict JSON/CJSON・prefix付きhash・Trust/Attestation/State/Planと、R5bのpreview/operation/grant/receipt/control/resultを移植する。欠落・追加field、boolをintと扱う値、duplicate JSON key、非ASCII canonical、上限超過を拒否する。JSON Schemaだけの一致を意味検証の代替にしない。JSと同一の正負vectorsとhashを照合する。

署名検証は既存固定`/usr/bin/openssl`のRSA-3072/PSS/MGF1-SHA256/salt32・SPKI検査・期限・子process管理を再利用する。新しい3 purpose `release-apply-consent-preview` / `release-apply-operation` / `release-apply-execution-grant`を閉じて追加し、旧support/restart purposeとの交差受理を試験する。release署名・root署名とoperation認可鍵を共用しない。

初期rootの期待digest、配布origin、operation公開pinsは、真正な導入設定として独立確認した公開値だけを受け取る。ネットワーク応答の鍵を初期の信頼根拠にしない。既存support profileに新purposeを黙って混ぜず、release専用のローカルbootstrapを現在のendpoint・root fingerprint・device/claim/key/realmへ束縛する。実pinsやregistrationは今回投入しない。provision supportの現在性確認をすべての新規操作で行い、取消後は既知receiptのreport/statusだけを許す。

### 4.1. 端末登録の現在証明（2026-10-26追加）

ユーザーの「既存の正本はないので構築する」という指示に基づき、`POST /v2/releases/apply/registration/current` を追加する。端末のHMAC認証、active enrollment、現在のdevice/key/realm、support provision、停止状態、登録ポリシーのCASと通常の要求quotaを照合する。応答は中央の現在登録台帳から取得した公開情報に限り、operation、admission、grant、実行slotを作らない。

要求は `sdc.release.registration-request.v1`、端末が毎回生成するUUIDv4の `request_id`、既知の登録IDまたはnullの `expected_registration_id` の3項目に固定する。このIDは照合用の値であり、実行receiptや再送用のidempotency IDではない。外側のHTTP応答の `request_id` はサーバーの追跡IDで、照合用のIDとは別である。

署名payloadは `sdc.release.registration-current.v1`。対象scope、要求の2 ID、登録台帳のrevision/hash、ownerとregistration、発行・有効時刻を含む。状態は `registered`、`not_registered`、`revoked`、`expired`、`changed`。既知IDがあるのに現在の対象登録が無ければ `revoked`、既知IDと現在の登録IDが異なれば `changed` を返す。`expired` は期限切れと未発効の両方を含む。認証済みenrollment自体が失効している場合は証明を返さず拒否する。登録IDはrelease用の `registration_id` で、初回端末登録の `enrollment_id` とは区別する。

署名は既存のPS256検証を使い、purposeを `release-apply-registration-current` に限定する。中央の `RELEASE_REGISTRATION_SIGNING_KID`、`RELEASE_REGISTRATION_PRIVATE_KEY`、`RELEASE_REGISTRATION_PINNED_KEYS` は既存operation用の設定と分ける。製品の真正なローカルbootstrapにも専用の `registration_pins` を保持し、応答から鍵を採用しない。旧3種類のapply purposeと旧6契約ファイルは変更しない。追加の `contracts/releases/registration.schema.json` と `registration-vectors.json` を中央の正本とする。

証明の有効期間は発行から最大30秒で、公開pinと端末credentialの期限でも制限し、`registered` と `changed` では現在登録の期限も超えない。製品の時計の許容差は未来側1000msまでとし、受信時刻で期限を延長しない。登録の不存在・失効・期限切れ・変更は更新開始を許可しない。正常な証明も実行許可にはならず、製品は現在状態の再照合と別のgrantを必要とする。発行直後の中央失効を瞬時に検知できるとは扱わない。

製品ownerは固定endpoint/path、本文、HMAC header、全体期限を作り、通信担当には固定した要求を渡す。応答は未信頼bytesとして検証する。scopeと毎回生成した照合IDに加え、初回に独立受入したowner source manifestのhash `H_root`、端末側の登録証拠hashをローカル値と比較する。現在sourceのhash `H_current` は別に検証し、登録証明が現在の導入コードを直接証明するとは扱わない。端末側の証拠は `mcs.release.registration-evidence.v1`、bootstrap hash、monitor binding、support/monitor snapshot hash、owner evidence hash、device epochのcanonical JSONのSHA-256とする。monitor profileの世代更新でsnapshot hashが変われば端末側の登録証拠hashも変わるため、中央登録との再照合・再投入を必要とする。中央への実登録は別の有効化工程であり、この実装では投入しない。

ローカルbootstrapのサイズ上限は、既存operation pinsの16384 bytes、新しいregistration pinsの16384 bytes、固定metadataの4096 bytesを合わせて36864 bytesとする。bootstrapの読取りはrelease authority lockとmonitor lockを同じthreadで保持し、通常のcredential読取りを終えてから短いowner lockを取得する。これらの検査から実行capabilityは発行しない。P2の私有factoryへの接続は、合成試験705件と独立レビューで確認した。P3のCLI・実HTTP接続と、実機への初期基線・鍵・登録の投入は別工程として残る。

## 5. ownerの正本と初期化

新しい`release-owner.json`に、schema revision、固定installation/repo identity、owner revision、Trust T、realm R、sequence→release_idの全binding、H/I/F、未解決J、消費済みoperation/grantの証跡と報告outboxを保存する。既存`update_state.json`とは役割を分ける。両方の保存が必要な場合は後述の順序と突合せを使い、二つのファイルが原子的に変わるとは主張しない。

製品ownerの候補IDを`mcs.updater`、新しく定義するadapter revisionを1とする。これは既存コードの版を発見した結果ではない。実装と独立受入のsource manifest digestがowner_evidenceになり、registrationは別の有効化工程で作る。runtime generation、semver、Git commitをowner revisionへ代入しない。

初期値は、独立確認したTrust/realmと、現在の導入物に対する署名済みCore/Attestation・実測commit/lock/schema・外部の履歴floor/J照合で確定する。既存installed/historyが不明なら`UNKNOWN_BASELINE`で止める。履歴を失った端末をH/F=0/1にしたり、既存導入物があるのにnullを「未導入」として扱ったりしない。真正な空installationの確認以外、nullの導入基線を作らない。実環境の基線認定は今回未受入、合成試験では明示のsynthetic基線を注入する。

H/bindingは認証した高いAttestationを観測した時点で耐久保存し、互換性・空き容量・artifactの失敗でも戻さない。Trust更新は旧・新thresholdを逐次検証し、Rやbindingを消さない。I/Fは実測した署名対象commit/lock/schemaとの一致が確認できた場合だけ進め、下位へ戻さない。起動・再接続の検証成功とは分離する。

保存は既存Storeの上限8MiB以内。bindingやSPENT履歴を自動truncateして巻戻し防止を失わず、上限前に固定コードで停止する。肥大化時の世代移行は別設計とし、今回可変上限や自動cleanupを追加しない。破損・欠落・所有root不一致・復元で基線が不明ならquarantineし、stateファイルを消して復旧しない。制御ストアは製品code/ledgerのrollback・backup復元の対象外とし、ディスク全体の古いsnapshotまでatomic JSONだけで防げるとは主張しない。復元後は外部realm/基線照合が必要。

### 5.1. provider profileと後継sourceの初回受入規範

以下はP2で合成検証した初回profileであり、実機へ初期基線や登録を投入する受入とは分ける。既存の導入や登録を受入済みへ変更するものではない。`Preconditions.updater` と `Core.minimum_updater` は、現在の `mcs.updater` / adapter revision 1 が履行する互換性profileの整数3要素として扱う。初回候補は `[1,0,0]`。MCS semver、Git tag、runtime generationから推測しない。現在の実装全体と独立受入資料が一致し、G/U/R・一回消費・期限・native child・因果的完了・後継検証の契約を履行できる場合だけ、通常のpreconditionとしてこのprofileを返す。ファイル内の宣言やmanifestの自己生成だけでは資格を認めない。

`deployment/sdc-release-owner.json` をproduct内のsource manifestとする。版名は `mcs.release-owner-source.v1`、固定source policyは `mcs-release-owner-source-v1`。owner ID/revision、provider profileと、相対path・Git mode・全bytesのSHA-256の一覧を保持する。manifest自身、Core digest、commitを内部に含めず、循環hashを作らない。factory、borrowed core、native parent/childとその実行依存を含むsource closureを独立受入側が確認する。targetが一覧を狭めてよいとは扱わない。

中央登録の `owner_evidence_sha256` は、初回に独立受入したmanifest `H_root` の固定参照とする。現在の親のmanifest `H_current`、署名対象artifact内のtarget manifest `H_target` は区別する。初回は `H_root == H_current`。同じ受入根拠を使う間は `H_root` を追従更新しない。中央でevidenceを変更した場合、既存の後継資格を無効とし、独立した再受入を必要とする。

この初回profileでは、既存の独立したrelease受入・署名主体が、同revisionで互換性を保つowner manifestとprofileの組合せを受け入れ、そのmanifestを含む固定artifactをCore署名で承認することを後継の権限源とする。Coreのwire fieldは追加しない。`H_target` はCoreのcommit/artifact署名が拘束するtree内ファイルとして検証する。現在のproviderでminimum条件を満たしてからtargetを扱い、targetの高い数値を使って現在の不足を埋めない。target sourceとmanifestの一致を隔離検証し、merge後も実target sourceを照合してからnative childを起動する。

親は最後まで `H_current` の実装として動作し、merge後のdiskをhashし直して親が `H_target` へ変わったとは扱わない。親が後で使うcurrent側の遅延importは、変更前に読み込み済みの依存へ固定する。target codeは同operationのnative childへだけ渡す。

後継証拠は署名済みCore、manifest、同operationのnative完了証拠、I/F/Jと実観測へ結び付ける。ローカルの受入boolや保存済みJだけを資格にしない。unknown・rollback中はtarget資格をactiveへ昇格しない。`verified_result_supported=false` の制約や未解決Jを自動解除しない既存規範は維持し、必要な接続証拠が足りない場合はpending証拠だけを保持する。次回の新規実行には、後継の署名・完了・実sourceとの一致に加えて、未解決操作が無いことと通常の新鮮な認可を必要とする。成功判定やhold解除は別の受入である。

## 6. artifactとpreflight

配布形式は既存Coreどおりgit-bundle-v2/sha1だけ。署名済みCoreのsize/SHA256をstreamで確認し、登録済みoriginのdigest由来pathからのみ取得する。downloadはroot済み候補の私有stagingへ置き、実repo・ref・working treeへはまだ取り込まない。Git bundleは自動的に安全な媒体とは扱わない。

独立した一時object storeでbundle header/prerequisiteを検査し、欠けたprerequisiteを任意originから補わない。advertised refの名前を実行対象に使わず、Core.commitが存在し固定treeを指すこと、全treeのpath/entry種別/重複正規化/展開サイズ・件数を有界に調べる。symlink/hardlink/gitlink/submodule、絶対path/`..`、保護pathへの衝突、未登録object format、hook/外部filter/replace/graft/credential継承を拒否する。既存Git ownerの`_safe_relpath`/entry検査・protected/untracked衝突・ff-onlyを維持し、成功までcandidateコードを実行しない。

grant前のpreflightは、現在codeの読取り専用検査だけで作る。current_commit、手編集、導入lock hash、容量、platform、Python/updater、schemaとCoreの静的な互換性を確認する。`_apply_runtime_gate_errors(repair_recovery=True)`や候補Pythonの実行を呼ばない。必要な修復があるなら計画不能として、独立した通常修復へ戻す。

`backup_verified`は、ローカルで独立に検証済みの既存backupがあり、そのregular-file identity/内容hashが不変なときだけtrue。backupのパス・中身・患者情報はDTOへ出さずhashだけを使う。未検証ならfalseを正常に直さず計画を拒否する。必要なbackupを作ることはgrant発行待ちの裏で行わず、既存backup手順の明示したローカル準備として分ける。適用時には既存`maintenance.preupdate_backup`による最新のrollback用backupも、grant消費後に既存規則どおり作る。この二つのbackupの役割を同一だと説明しない。

planは中央exact型で作り、`modes=[]`/`canary_stage=self_test`/blocker0を要求する。署名済みrelease identityとCore.commit/lockの対応を保存し、tag/latest/candidate_shaだけを更新対象にしない。

## 7. 排他と一回消費の順序

旧`apply()`を外から両lockを持ってそのまま呼ぶと再取得で詰まるため採用しない。`--locks-held`、環境変数、caller supplied FD/booleanだけで実行許可を渡す公開入口も追加しない。

既存applyの共通pipelineに、**同じprocessの検証済みrelease ownerだけ**が使う私有接点を設ける。公開`apply`の引数・人確認・通常tag/candidateの規則は保持する。release経路は次の順序を固定する。

1. 署名済みoperation、中央approval、ローカルchange receipt/ACK、artifactの固定bytesを照合する。RAMにランダムowner_generationを持つownerを1つ作り、同じoperation/admissionに束縛する。鍵・endpoint・claimの現在性を読み直す。
2. `update.lock`を取得し、旧journalとrelease ownerを再読取りする。古いunfinished journalやJがあれば、新規実行へ進まずreconcile-onlyにする。
3. `run.lock`を次に取得する。待機中はgrantを要求せず、期限内に取れなければ副作用pipelineへ入らない。drainerからrun.lockを持ってupdate.lockを待つ新経路は作らない。
4. 両lock下でT/R/H/I/F/J、repo identity、HEAD/clean/lock/schema、公開鍵・ローカル許可・現在provisionを再検査し、新しいStateとpreconditionsをスナップショットする。admit/grant requestのIDとbytesを固定する。HTTPは既存carrierの短い期限と全体budget内で1回ずつ送る。
5. 署名済みgrantのoperation/payload/approval/receipt/admission/owner_generation、scope/全世代、plan、preflight_sha256/state_sha256、現在時刻/実施窓を照合する。直後に実状態を再検査する。署名検証中の失効やepoch変更も拒否する。ローカルが後から見た取消を無視しないが、中央のin-flight grantを瞬時に回収できるとも説明しない。
6. publish直前に開始窓・現在性・残budgetを確認し、RAM continuationを先に消費済みにする。その後、同じgrant/operationのSPENT、自分のJ unknown、`start_receipt_id`/`started_at`を、既存`release_state._consume_and_start`の**一つのatomic publish**で耐久保存する。Sを外側で保持したまま同関数へ入らない。保存成否が不明なら実行せず、次回はreconcile-onlyとし、保存済みgrantを再起動後に再生しない。
7. 正常publish後にも期限・HEAD/鍵・許可と、元のState witnessから変わってはいけないT/R/H/I/Fを照合する。消費前のstate hashは`J=null`のexact snapshotに固定されるため、自分のJを含む全Stateを再hashして比較しない。代わりに、J/SPENT/STARTEDが同じ生存owner・operation・grantに一致することを確認する。fsync中の期限越えや不確定な保存ではcoreへ入らず、保存済みSTARTEDを削除して未開始failedへ戻さない。
8. 同一RAM capabilityのcore-entryを一回だけ消費し、同一`release_ref`を最初の旧journalから束縛して既存pipelineの実行部分へ入る。ここ以降は「更新適用を試みた」扱いで、backup・候補precheck・quiesce・Git objectの実repo取込み・mergeなどを行う。startedはmerge完了やprocess起動完了の証明ではなく、control storeと旧journalの二つの保存をatomicとも説明しない。
9. 親は両lockを維持し、既存post-merge子へのrun.lock FD引渡し、セッション生成/timeout kill/reap、rollback・復元同意holdを保持する。新しい子がgrantをもう一度消費することはない。
10. 副作用の後は実測結果を保存し、report outboxを固定する。HTTP送信のためにupdate/run lockを保持し続けず、保存してから解放する。status/reportの失敗は更新の再実行へ戻さない。

接続は既存`_apply_pipeline`内の非公開capability接点から行い、`bail`/rollback/consent_hold/delegated/finallyを同じスコープに保つ。認可拒否はgeneric except→bailの外で完結させ、他操作のjournalへ触れない。借用時も実際のrun/update FDを保持し、そのframeで取得したFDだけをfinallyでcloseする。release経路のtarget_kindは新しい内部値とし、`local_candidate`のconfirm_human/reason制約やcommand_id重複防止を偽装して流用しない。tagの再解決やoriginへの別fetchで署名対象を置き換えない。

私有capabilityは、ownerが発行した同じRAM object、固定引数、今回のdurable SPENT、消費済みcore-entry状態を照合する。FDのfstatや数値だけを認可証明にしない。借用coreはFDを再open/再lock/close/unlockせず、外側ownerだけが子の終了・reap後にrun→updateの順で一度解放する。別journalを検出して`recover_interrupted()`へ委譲する旧分岐はrelease経路に入れない。任意Pythonと同じOS権限で私有領域を改変できる相手まで、Pythonのprivate性で隔離できたとは呼ばない。

admission以降を所有するprocessとupdater親の寿命を同じにする。gatewayのRAM tokenを文字列でdetached子へ渡して復元しない。launcherが必要なら子自身が新しいalive ownerとしてadmit/grantを行う。thread/taskのcancelだけで実worker停止と判断せず、まだ開始できるworkerやpost-merge子がいる間にFD解放・開始前failed報告をしない。

grantのpreflight hashは要求で送ったexact bytesへ固定する。消費直前の再観測でobserved_at/free_bytesを更新して、発行済みgrantのhashを書き換えない。planからgrant要求への差分許可と、発行済みgrantの固定を区別する。実際の容量・鮮度は別途再検査する。

30秒は開始期限であり、開始済みの移行を30秒で強制停止する期限ではない。開始前にtimeout/残予算不足なら開始しない。既存の子timeoutと不完全復旧のholdは保持する。

STARTEDの耐久保存完了後にも期限を再確認する。fsync等の間に期限を越えたらpipelineに入らず、保存済み開始factを消して未開始に戻さない。started_atはgrantのnot_before以上・expires_at未満で固定し、開始の確実性が失われた場合はunknownを保持する。

### run.lockの前倒しが可用性へ与える影響

既存applyのdocstringが説明する「長いprecheck/backupの後にrun.lock」という順序は、release経路では変わる。grant消費を両lock下かつ副作用前に置くため、backupと候補precheckの間も通常のledger writerが待つ。単に「既存順を維持した」とは説明しない。通常の非release経路は従来の取得位置を保ち、test_mcs_updateの順序期待値はrelease経路を分けて追加する。

`mcs/core/writer_lock.py`の`unlocked_transport`は既定150秒（またはcaller deadlineの早い方）で再取得を打ち切る。期限内にlockを得てもmarker/code_stampが変われば`RunLockLost(held=True)`、得られなければ`held=False`（更新を観測した場合はupdatedも付く）で止まる。semantic drainは対象jobの試行回数を増やさずpendingを保持し、後続jobへ進まない。run_checkはheldならpartialを記録して終了、held=FalseならDBへ書かず、running行は次のbegin_runでcrashed扱いになる。従ってquiesce前の処理が150秒を超えてもwriterが無制限に待つのではなく、そのtick/処理が中断される。

150秒は全writer共通ではない。semantic backlogは専用660秒、extract_llmのresult-write lockは既定60秒であり、後者には既存のfence付きlockless bookkeepingもある。run.lockだけで全DB書込みが止まった、あるいはdrainerが終了したとは主張せず、quiesceの既存責務を残す。

release経路はrun.lock取得からquiesce開始までを固定120秒以内のmonotonic budgetで打ち切る設計とする。余裕30秒は150秒defaultに対するもので、短いcaller期限や60秒のresult-write待機を保証する値ではない。grantの30秒開始期限とは別。候補precheckの子timeoutも残budget以下にし、`maintenance.preupdate_backup`には任意deadlineを既存`_publish_backup`まで渡す最小変更を行う（通常callerの既定Noneは変更しない）。backupの途中も既存page-steppingで期限を確認する。時間切れはworker/子の終了を確認してから解放し、STARTED後なら開始前失敗へ変換しない。writer側150秒/660秒/60秒や既存watchdogを延ばしてgreenにしない。

この120秒を満たせない大きなledgerではrelease適用を停止し、unknown/既知開始factを保持する。可用性の限界を成功としない。合成大ledgerでrun.lock取得→grant/SPENT/STARTED→backup/precheck→quiesce/解放までを実測し、writerの150秒直前・直後（caller期限が早い場合を含む）、60秒/660秒の異なるcaller、期限後のjob/attempt/running行の扱いを既存規則と照合する。正常系の実時間測定と、境界のclock/障害注入を区別して記録する。

## 8. 旧更新経路・post-merge・復旧の整合

release stateが未導入の環境では通常の手動/auto/candidate/rollbackの挙動を変えない。release stateを導入する環境では、初期化時に「署名履歴と未解決操作を迂回する通常更新は止まる」ことを明示する。新しいrelease floor/Jを知らないtargetへ更新して保護を失うことを許さない。Core.minimum_updaterに加えて、署名済みtargetに同じowner adapter revisionが存在することを固定treeから静的に確認する。

すべてのcurrent updaterのapply/rollback/recover入口は、update.lock下でrelease stateの存在/破損/J/floorを確認する。登録済みrelease環境で非releaseの変更がI/FやJを追跡できない場合は拒否する。既存コマンドを黙って署名済み操作へ変換せず、正規のrelease計画/同意手順を案内する。古いbinaryが直接起動される脅威まで防げたとは主張しない。対応ownerへの導入・旧自動jobの整合は実機有効化の必須条件。

`update_state.json`はv1のまま、applying/appliedに因果関係を特定する固定release_refを追加する場合だけ、その保持と検証を同じ実装で行う。旧フィールドを消さず、root/operation/plan/target commitが不一致なら通常のrecoverへ投げ直さない。旧stageだけでSTARTED/I/Fを補わない。親死亡後もrun.lock継承子がjournalを書き得るため、update.lockが空いたことだけでwriter終了とせず、両lock取得後に再読取りする。

| 再開時の証拠 | 動作 |
| --- | --- |
| 受付またはgrant要求だけ、RAM ownerは失われた | 同じ要求bytesのstatusを照合。旧grantから新実行を作らない |
| SPENT、開始の確定証拠なし | J unknown・実行禁止・unknown report。未開始だったと推定して枠を解かない |
| STARTED、HEADが旧版/新版/不明 | 両lock下の実測と旧journalを突合せ。再実行や新grantは禁止。副作用の有無が不確実ならunknown |
| HEAD/lock/schemaが署名対象と一致 | I/Fの観測を保存できるが、再接続の証明にはならない。verified=falseの中央結果はunknown |
| 復元同意hold、journal破損、realm変更、floor不明 | 保持/quarantine。既存DB復元の承認を更新grantで代用しない |
| reportのACK喪失 | 固定report_id/sequence/hash/bytesの再送かstatusで収束。別の「成功」reportを作らない |

code rollbackとDB復元は別承認。今回v1の`modes=[]`では例外code rollbackを新規追加しない。失敗後の既存rollbackが必要な場合でも、JとFを消して正常終了を名乗らず、その事実をunknown/holdとして残す。

## 9. 結果と収束

結果は中央exact DTO以外を送らない。start_receipt_id/started_at、installed_release_id/code_seq、verified_atを、確認できた事実だけで埋める。ログ本文、backup path、投稿内容、例外文字列、環境変数を出さない。

開始前のPRECHECK_FAILED/START_WINDOW_EXPIREDは5factがすべてnullかつ同じlive ownerが一度も開始境界を通っていないと確認できる場合だけ。開始境界後の候補precheck/backup/merge/postcheck失敗はAPPLY_FAILED等で開始事実を保持する。導入factが先に記録されていれば、その後のnullで消さない。rollback後にI/Fを虚偽に巻き戻さない。

`verified_result_supported=false`の間は`verified_at=null`、readinessはunknown。ローカル成功コードしかないときはunknownを返す。架空の完全success DTOを作って中央に正規化させない。sequenceは端末のdurable outboxで単調増加し、同ID/sequenceで別bytesを生成しない。outboxの再送は新しい実行権限ではない。

STARTED時のrunningを送る場合はそのsequence/本文を先に固定する。unknown採用後に新sequenceのrunningへ戻さず、遅着した低sequenceのrunningはhistoryとしてだけ扱う。まだ旧worker/子が完了し得るならterminal failedを確定しない。ローカルdone確定後のoutbox保存エラーを既存の一般`bail()`に流し、完了済み更新を不用意にrollbackさせない。適用中の失敗と、完了後の報告障害は別の状態で保持する。

未解決Jを自動解除して次の更新へ進む手順は今回定義しない。導入済み事実があっても接続証拠が足りないときはunknown/slot保持の制約をそのまま表示する。成功判定とhold解除の追加は別の受入とし、便宜上trueにしない。

## 10. 実装候補manifestと分割

以下は**設計上の候補**。新claim/編集許可ではなく、MCS rootへexact manifest/current claimsを照会してから段階別に登録する。製品側はcsdcタブ担当、クロスタブ連絡はrootが集約する。MCS側の他のrefactorや既存差分をreset/restoreしない。

| 段 | 新規source | 既存sourceの最小変更 |
| --- | --- | --- |
| P1 契約/署名 | `adapters/sdc/release_contract.py`, `adapters/sdc/release_apply_contract.py` | `mcs/ops/sdc_support_signatures.py` の閉じたpurpose/検証入口、`adapters/sdc/contracts/sources.json` / `README.md` の受領記録とfamily追加 |
| P2 owner/artifact | `adapters/sdc/release_state.py`, `adapters/sdc/release_artifact.py`, `mcs/ops/release_apply_owner.py` | `adapters/sdc/storage.py` の名前/上限/lock、`mcs/ops/mcs_update.py` の私有排他接点/target/guard、`mcs/ops/update_journal.py` の必要なrelease_ref検証、`mcs/core/maintenance.py` のbackup deadline受渡しのみ。`tests/ops/test_mcs_update.py` の順序試験もこの段で更新 |
| P3 接続/案内 | `adapters/sdc/release_apply_client.py`, `mcs/ops/sdc_release_cli.py`, `mcs/ops/sdc_release_transport.py` | `adapters/sdc/protocol.py`, `adapters/sdc/transport.py`, `mcs/ops/sdc_support_cli.py` の固定route/署名/転送のみ |

新規試験は既存adapter規約に合わせ、`tests/adapters/sdc/test_sdc_release_contract.py`, `test_sdc_release_apply_contract.py`, `test_sdc_release_state.py`, `test_sdc_release_artifact.py`, `test_sdc_release_apply_client.py`、`tests/ops/test_release_apply_owner.py`, `test_sdc_release_cli.py`, `test_sdc_release_transport.py`。`tests/sdc/`は作らない。既存回帰入口は `tests/ops/test_mcs_update.py`, `test_update_candidate.py`, `test_update_receipt_boundary.py`, `test_update_recovery_classification.py`, `test_update_child_reaping.py`。追加の実行対象として既存 `tests/core/test_writer_lock.py` と `tests/core/test_maintenance_root.py` の関連ケースを使うが、writerの規則を変える編集は予定しない。既存fixture/oracleを弱めず、必要な差分だけを同じ段に含める。

固定fixtureは中央 `contracts/releases/` の実在6ファイル `release.schema.json`, `release-vectors.json`, `signature-vectors.json`, `apply.schema.json`, `apply-api.schema.json`, `apply-vectors.json`を、製品 `adapters/sdc/contracts/releases/` の同名6pathへ同一bytesで置く。`signature-vectors.json`にroot chainのgoldが含まれる。コピー前後hashと受領message/statusは既存 `adapters/sdc/contracts/sources.json`（`mcs.sdc-contract-sources.v1`、相対path→SHA-256）の手順へ記録し、`README.md`へreleases familyと受入境界を追記する。重複する別の出典manifestを作らず、署名fixtureに秘密鍵を残さない。

文書候補は実在する製品 `docs/guides/SDC_SELF_MONITORING.md` と `docs/guides/UPGRADE_AGENT.md`の2path。所有を照合して、R5bの使い方/失敗の再操作禁止/unknown未受入だけを追記する。変更履歴の新規候補は `changes/sdc-release-apply.json`の1path（既存同名がないことを実装登録前に確認）。`install.sh`、runtime再起動、setup optional既定、B1診断/B2自動caseはこのmanifestに含めない。

P1→独立レビュー→P2→独立レビュー→P3統合→独立レビュー→外部レビュー（最大2回）→固定一括検証→独立証跡レビュー。個々のコミットごとに全suiteを繰返さず、開発中はstaticと失敗再現の最小試験を使う。各段の独立性は利用枠と現在の書込み所有を優先して割り当てる。

## 11. 必須検証

1. JS/Pythonの同一vectors、CJSON/hash、purpose/署名/閾値/期限/未知field/各上限の拒否。R4a/R4bとの交差鍵/purpose拒否。
2. T/R/H/I/F/Jの初期化拒否・高い候補観測の耐久H・同sequence別release拒否・chain欠落/復元/破損/floor喪失のquarantine。全binding/SPENTの上限で削除せず停止。
3. bundle hash/size/format/prerequisite/commit/tree/lock、危険path/entry/展開上限/timeout、hook/filter/credential/任意originを使わないこと。未認証候補コードを一度も起動しないこと。
4. update→runの実process競合、自己再lockなし、所有者以外のFD/flag/serialized token拒否、両lock前はgrantなし。grant前にbackup/journal/repair/候補Python/mergeが呼ばれないこと。release経路のrun.lock保持時間を合成大ledgerで実測し、120秒pre-quiesce budgetとwriter再取得の150秒境界、caller deadlineの早い側を検証する。
5. grant発行後・消費前のState/Trust/realm/鍵/provision/同意/HEAD/schema/backup変化と期限境界。観測時刻/free_bytes以外のprecondition変更は再計画。RAM予約の再生成/二重consume/起動し直しは拒否。
6. SPENT原子的保存のwrite/fsync/replace/dir-fsync各境界、開始記録と旧journal前後、backup/quiesce/merge/子timeout/kill/reap/復元同意holdの障害注入。確定しない保存やcrashから未開始成功を推測しないこと。長いbackup/候補precheck中の150秒前後でRunLockLostのheld/updated、job試行数不変・後続停止、run_checkのpartial/無書込みと次回crashed分類を検証し、60秒/660秒callerとの違いも確認する。
7. 同operationの複数process、旧手動apply/auto/candidate/rollback/recoverとの競合。release未導入の旧動作維持、導入済みの迂回拒否、postmerge子FD保持と未対応target拒否。
8. report/status/ACK喪失・同bytes再送・sequence衝突・古いhistory・既知fact不変・prestart後の遅着開始によるhold。失効後は新規操作拒否、既知receiptのmetadata継続。
9. 実装版Python/OpenSSLと固定Node側契約の結合試験、既存updater回帰一括、合成git repo/ledger/processによる接続E2E。環境上限を測り、OOM/timeoutをskipで隠さない。

合成のledgerは空の固定schemaだけを使い、実投稿/患者データ/認証情報を複製しない。真正なroot・実backup/復元・実キー・実機の起動/接続・配備は未実施のまま別gateに残す。

## 12. Oracleと未確定点

Oracle `csdc-r5b-product-lock-design` を `engine=browser`, `model=gpt-6-pro`, `browserThinkingTime=pro`, `browserModelStrategy=select` で相談し完了。dry-runで送信3ファイル（中央設計・既存journal・匿名化した固定updater抜粋）を確認し、開発資料のみを送った。回答のprivate借用core、最初の旧journal前のSTARTED、SPENT+Jの同時保存、消費前snapshotと自分のJの区別、拒否tombstone、FD/worker寿命、完了後報告エラーの分離を採用した。

採用はコード根拠を読んだうえでの設計判断であり、実装検証ではない。`mcs_update.apply`のfinallyが両FDをcloseすること、別journalでupdate FDをcloseしてrecoverへ委譲すること、`_apply_record_success`のjournal再読取り、`_run_post_merge`のpass_fds、`safe_io.atomic_write`のfile fsync→replace→dir fsyncとエラー伝播を照合した。`maintenance.preupdate_backup`はledgerのSQLite backup検証・公開で、認可制御ストアの復元手順ではないことも確認した。外部マニュアルの助言は今回の動作確認に数えず、実process/障害注入を必須検証に残す。

独立レビューでは特に、共通pipelineへの排他接点の最小性、SPENT/開始/旧journalの保存順序、導入履歴基線、既存backupの意味、legacy経路の迂回防止、実装候補manifestの過不足を確認する。未定義の真正基線や再接続証拠をfixtureで埋めて実環境受入とはしない。
