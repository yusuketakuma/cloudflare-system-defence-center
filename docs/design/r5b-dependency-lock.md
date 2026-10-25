# R5b 製品依存lockの追加設計

2026-10-25。独立レビューDL-1〜4の修正候補。ユーザーの追加設計・実装選択は同タブ共有 `073d95d59b30498f80bf582a4ff775e7`。独立レビューおよびMCS追加path所有照合前に製品の追加pathを編集しない。

## 1. 解決する不足と境界

中央Coreの`lock_sha256`は依存lockのidentityを要求するが、固定製品base `ff2725232f296f615896d2b3e10b5f3d2b22c64f`に対応する正式なlockはない。MCSの事実回答 `388448c934d0416d927ba245b3993392` とsourceを照合済み。コアはstdlibのみ、standaloneの`requirements-standalone.txt`は版固定だけ、Hermesは外部hostのeditable導入を使う。これらのfile hashを依存lockとして代用しない。

今回追加するのは、正本lockの閉じた形式、公開artifactからのoffline生成、導入経路がhash固定入力を消費する接点、導入状態の照合と合成試験。実機の基線認定、実鍵、真正なrelease用lock生成、SDK実導入、登録、有効化、配備、公開、mergeは含めない。実入力がない正本lockを、合成値で埋めて製品へ同梱しない。

`release.apply` v1はcodeの更新に限定し、依存環境の変更を自動実行しない。targetとcurrentの選択profileが異なる場合や、runtime移行が必要な場合はgrant前に停止する。依存変更は既存の人による導入手順と基線の再認定が別途必要であり、今回それをrelease consentへ暗黙に含めない。

## 2. 正本とidentity

正本pathは製品`deployment/sdc-release-lock.json`、schemaは`deployment/sdc-release-lock.schema.json`とする。Core.lock_sha256は**正本fileの正規CJSON ASCII bytesのSHA-256**。prefixは付けず、末尾LFも含めない。生成器は正規bytesで出力する。空白・BOM・duplicate key・float・unsafe integer・未知field・非ASCII・上限超過を拒否する。CJSONは各小recordの検査に既存support_contractを再利用し、全fieldを検査したplain JSON型だけをstdlib jsonのsort_keys/固定separator/ensure_ascii/allow_nan=Falseでencodeする。汎用encoderや既存8192/16384上限を拡張して他familyへ波及させない。

全体上限1MiB、profile最大16、各profileのpackage最大256、packageごとのwheel最大8。mode/platform/ID/名前/版/filename/sha/sizeに上限を設ける。依存lockは親の署名済みCoreを通じて認証する。自己申告のSHA一致だけで信頼を開始しない。

このidentityは、規定したMCS実行環境のpackage setと許可wheelを固定する。OS、CPython、native system libraries、model、Jev、credential、患者データまで固定したとの主張はしない。それらの既存gateを維持する。

## 3. 閉じたrecord

以下は追加する候補の全field。schemaは全objectを`additionalProperties=false`、全field必須とする。

| record | fieldsと条件 |
| --- | --- |
| Lock | `schema_version="mcs.release-dependency-lock.v1"`, `product="hermes-mcs"`, `core_kind="stdlib-only"`, `profiles`（profile_id順、重複なし） |
| Profile | `profile_id`（ASCII slug、1〜64）, `runtime_mode`（hermes/standalone）, `platform`（既存Coreと同じos/cpu/python）, `requirements_sha256`, `host`, `packages`（正規name順、重複なし）, `build_packages`（同じPackage型・正規name順・最大32） |
| Package | `name`（1〜128、PEP503式のASCII小文字・separatorをhyphenへ正規化済み）, `version`（1〜128のASCII、固定されたwheel METADATAとの完全一致）, `wheels`（filename順、重複なし） |
| Wheel | `filename`（basenameだけ、ASCII最大255、.whl、slash/backslash/..なし）, `sha256`（64小文字hex）, `size`（正のsafe整数、artifact policyの上限内） |
| Host | Hermesでは`commit`（40hex）, `pyproject_sha256`（64hex）, `extras=["messaging"]`, `project_name`（正規distribution name）。standaloneではnull |

build_packagesはeditable buildで使う固定集合。runtimeとの重複nameはPackage record全体が同一の場合だけ許す。standaloneは空。Hermesは固定hostのbuild-system.requiresを満たす全build依存をwheel/hashまで明示し、非固定のwheel指定もpublisherが選んだexact版へ固定する。別版のsetuptoolsや未宣言pipをbootstrap例外として黙認しない。

同じruntime_mode/os/cpu/pythonを複数profileで受け持たせない。自動優先順位や近いPython版へのfallbackはない。選択したprofileは導入記録・owner基線へ固定し、runtime_mode変更を同じ基線で通さない。

standaloneのrequirements_sha256は、既存の固定版一覧の**入力bytesの出典**を表す。そこにある全固定packageが同じ版でlockに含まれることを検査するが、このhash単独をlockと呼ばない。Hermesではhostの固定commitにあるpyproject bytesを出典とし、host.pyproject_sha256とrequirements_sha256を同値にする。runtime dependencyの固定はpackages/wheelsで行う。generator/current helperの双方で、同じ署名treeのinstall.shから一意なliteral HERMES_PINを読んでhost.commitと一致させる。不明なshell式は実行せず拒否する。locked導入では--keep-hermes-checkout相当で保持した異なるcommitを許さず、既存実体を変更せずUNKNOWN_BASELINEで停止する。lock無しの旧保持経路は維持する。

## 4. 生成器はresolverではない

`build_release_lock.py`は、publisherが解決・レビューした公開のprofile/package一覧、対応するwheel、Hermesなら固定host sourceを入力に取る。ネットワーク、鍵、実環境、設定、credentialを読まず、SDKや候補コードをimportしない。依存を自動解決・最新版へ変更する機能は作らない。

各wheelの実bytesのsize/SHA-256、ZIP内METADATAのname/versionが宣言と一致することを検査する。ZIPのpath escape、重複/正規化衝突、symlink、暗号化、展開量/件数/圧縮比の上限超過、不明な構成を拒否する。wheelはインストールせず、抽出実行もしない。name/versionは正規名と固定文字列として比較し、独自の汎用PEP440/508 resolverを実装しない。

解決済み一覧の完全性は、後述のoffline installer planでも検査する。generatorがhashを計算しただけで、dependency closureや実導入を検証済みにしない。

Hermesのuv.lockは、この新形式の直接の入力正本には使わない。universal lockは複数環境・extras・sourceを含み、今回の単一platform/選択extrasの閉じたwheel集合とは同一でなく、その全形式を独自に再解釈する実装を足さないため。代わりに固定commitのpyprojectからproject.dependencies、optional-dependencies.messaging、tool.uv.override-dependencies、tool.uv.environments、build-systemを読み、offlineのuv resolverへ明示入力する。--no-configで暗黙のproject設定継承を止めたうえでoverride一覧を明示--overrides入力へ渡し、override適用後の解決済みname/version/hash集合が宣言packagesと一致することを検査する。指定environment/Requires-Pythonも選択profileに適合すること。direct URL/path/VCSや今回扱えないproject/source設定はnetwork等で補完せず不支持として停止する。固定pinのpyproject/uv.lock実物は現時点未提供であり、手元の別commitの内容をpinの契約へ転記しない。

実releaseのwheelをGitへ取り込む際は固定`deployment/sdc-wheels/`に置き、Coreが認証するgit-bundleのtreeに含める。別URLへの未認証downloadやcredential継承は追加しない。schema/lock/wheelhouseの所有範囲と実release配布物・ライセンス確認は別gate。今回作るfixtureは一時領域の完全合成wheelのみ。正本生成物・実wheelは未提供のまま欠落を停止条件にできる。

## 5. artifactの静的照合

P2の隔離Git object storeから、固定commitのlock bytesとwheel blobsを読み、Core.lock_sha256および全選択profile wheelのhash/sizeへ照合する。Git filter、hook、submodule、checkout後の候補Python、任意originを使わない。必要なwheelが欠ける/異なる場合は拒否。artifact/展開量・entry数の既存上限にwheelも含める。

lockはtargetが宣言する値なので、それだけを初期host信頼や真正な導入基線の根拠にしない。Core署名、Trust、scope、H/I/F、owner基線と現在のruntime観測が別に必要。未知のHermes commitや導入済み依存を、現在のファイルをhashして受入済みへ変換しない。

## 6. 導入経路の消費

`install.sh`は正本lockが無い従来の導入では旧動作を維持する。その結果をlocked導入と表示・記録しない。lockが存在するのに不正/未対応/必要wheel無しの場合、SDKを変更する前に停止し、従来resolverへfallbackしない。

lock導入時は、既存の明示した導入操作の中で以下を行う。追加のremote有効化や、バックグラウンドでの依存修復を開始しない。

1. currentの信頼済み導入helperでlockを検査し、選択済みruntime_mode/platform/Pythonに一意に合うprofileを固定する。
2. 同じ認証済みlockから固定版・全hash付きrequirementsを私有一時領域へ生成する。wheelhouseは検査済みの指定wheelだけを含む私有snapshotとし、未宣言wheelや別indexを探索しない。
3. 現環境を変更しないoffline resolver planで、全runtime dependencyと要求extrasがlock内で満たされることを検査する。未列挙のtransitive dependency、未固定の版、別artifact、ネットワーク要求、editable host以外のsource buildを拒否する。locked導入のmanagerはuvに固定し、python -m pip fallbackを使わない。uv自体の追加導入もこの経路では行わない。対応できるmanager機能が無ければ固定エラーで停止する。具体的なCLI引数は実装時に導入済みhelpと既存runnerへ照合し、出力の自由文を成功判定へ使わない。
4. runtime/build集合とhost extrasについて、上記の明示override適用を含むoffline compile出力を閉じた固定requirementsとして構文検査し、期待集合との完全一致を確認する。人向けdry-runログだけをplan根拠にしない。package変更前に、下記receiptをpendingへ耐久更新する。保存不確定ならpackage managerを開始しない。
5. offline・no-indexのhash検証を有効にして、固定requirementsと固定wheelhouseを実際の導入入力に使う。runtimeとbuildの両集合を検証済みwheelhouseからhash固定で先に導入する。hermes hostは固定commit/clean/pyprojectおよびHERMES_PIN一致を再確認し、editable project自身だけを依存解決とbuild isolation無しで導入する。backend/build toolが不足ならネットワークで補わず停止する。
6. manager正常終了に加え、実際に選択したPythonからimportlib.metadataでmanaged package名・版・重複・host source identityを再観測し、欠落/余剰/不明な版を拒否する。runtime SDKをimportしない。観測用子Pythonはisolated/no-siteで起動し、対象site-packagesをimportlib.metadataの明示pathへ渡す。site/.pthやeditable helperを実行せず、hostのeditable metadataは私有値を出力せず固定host実体へ照合する。runtime集合とbuild集合の和集合、および固定host自身だけを許可し、余剰distributionを黙って無視しない。pip/setuptools/wheelも例外ではなく、必要ならbuild集合へexact版・hash付きで含める。runtime dependencyとして要求される場合はruntime集合にも同じPackage recordを含める。
7. 同じruntime bindingと同じinstall attemptについてだけcompleted receiptを耐久更新する。途中失敗/timeout/結果不明ではpendingを残し、成功印を作らない。

Hermesの自由なeditable resolverをそのまま走らせて、後からrequirements bytesのhashを記録する実装は不可。hash固定導入後に別の非固定resolverが依存を上書きする経路も不可。既存のサービス停止・人同意・設定保持・所有/権限・unknown/復旧条件は維持する。

## 7. 導入receiptと現在の観測

receiptの固定候補pathは選択したvenv直下`.mcs-release-dependencies.json`。mode0600、所有者、regular/no-follow/nlink1、サイズ上限131072（runtime256個とbuild32個の最大name/version/hashと固定wrapperを収容）、file fsync→atomic replace→dir fsyncを確認する。既存壊れたreceiptを削除・初期化して進めない。本文へcredential、direct_url、絶対私有path、環境変数を入れない。

閉じたfieldsは`schema_version="mcs.release-dependency-receipt.v1"`, `attempt_id`（UUID）, `phase`（pending/completed）, `runtime_fingerprint`, `profile_id`, `profile_sha256`, `lock_sha256`, `host_commit`（hermesは40hex/standaloneはnull）, `packages`（runtime集合のname/version/採用wheel sha256の正規順）, `build_packages`（build集合の同形式・最大32）, `issued_at`, `completed_at`（pendingはnull）。fingerprintは選択interpreter/venvの実体・uid/device/inodeに束縛した私有情報のhash。安定したencodingと対象をhelperで固定する。

profile_sha256はprofileの正規CJSON bytesのSHA-256。profileの同一性、現在のmetadata、host commit/clean/pyproject、runtime bindingを照合し、receiptがcompletedでも現在が一致しなければ拒否する。receipt自身は署名済みCoreや人同意の代わりではない。

同じpackage版で別wheelへの途中入替えが起きても、先行pendingが旧completed receiptの再利用を防ぐ。外部の同一uid任意コードやディスク全体の巻戻しまで、このJSONだけで防げるとは主張しない。実機の導入基線は独立確認が必要。

## 8. R5a/R5bへの接続

preconditions.installed_lock_sha256は**current導入物の正本lock bytesのhash**。current lockが認証済みの基線へ束縛され、選択profileのreceiptと現在の観測が一致した場合だけ採用する。ファイルが無い旧導入には値を捏造せず、releaseの初期化・計画を停止する。公開DTOに新fieldを追加しない。

target Core.lock_sha256はtargetの正本lockへ照合する。v1で適用できるのは、target選択profileの内容がcurrent選択profileと同一で、runtime/host基線も同じ場合だけ。別modeのprofile追加等でlock全体hashが変わっても、選択profileが同じなら既存receiptを根拠に現在の依存を再観測できる。receiptを書き換えるためにgrant前の副作用を追加しない。

選択profileが変わる、receipt pending/欠落/破損、metadata/host不一致、runtime migration必要ならlocal planningを固定エラーで停止する。閉じた中央blocker enumや中央契約を勝手に拡張せず、型付きplan/reportが成立しない旨をlocal CLIへ出す。grant取得後に気付いた場合も開始せず、既存の拒否/unknown/tombstone契約を守る。

SDK導入の成功はrelease code更新、再接続、真正baseline、verified resultの証明ではない。現在の`verified_result_supported=false`と登録空を維持する。

## 9. 保存・差分・旧動作

正本lockとwheelはsigned code artifactの一部、導入receiptは選択venvの観測記録、release-ownerのT/R/H/I/F/J/SPENTは別の私有制御ストア。code/backup/venvの復元でowner状態を戻さない。receiptやlockが巻き戻りowner基線と合わなければholdする。

locked install.shを初めて導入する版は既存install_sh_changed gateで通常updaterから適用できず、人によるreinstallが必要。以後も通常tag updaterはdeployment/sdc-release-lock.jsonとdeployment/sdc-wheels/の変更を追加gateで拒否する。release専用の私有経路だけは§8の署名/同一profile照合をすべて満たす範囲で判断し、この通常tag gateを無条件に迂回する入口を作らない。lock/wheelsの依存profile変更には人によるreinstallと基線再認定が必要。

lock無しの旧導入・通常更新は、この追加だけでopt-in/登録/資格情報やruntime設定を変更しない。lock存在時のfail-closed分岐は合成installer試験で確認する。untrusted candidateのlock helperやinstallerをgrant前に実行しない。publisher generator、current installer、適用後のtarget installerを区別する。

`repair_recovery=True`は現service_management.runtime_gate_errorsでは修復の実行ではない。P2の通常runtime gateをlock前に維持できることは実sourceを根拠とし、誤ったOracle質問前提に合わせて旧試験や動作を変えない。

## 10. 候補pathとゲート

追加候補は`deployment/sdc-release-lock.schema.json`, `deployment/sdc-release-lock.json`（実生成物は未提供なら作らない）, `deployment/sdc-wheels/`（実wheelは今回未提供）, `mcs/ops/release_dependency_lock.py`, `scripts/development/build_release_lock.py`, `tests/ops/test_release_dependency_lock.py`, `install.sh`。既存P2のchanges/生成DEVELOPMENTを追随。実生成物・配布物の取込みは別のfixed manifest/所有照合で扱う。実データを同梱しない。

設計独立受入→追加path所有回答→実装/必須独立review登録→offline契約/helper/generator→導入接点→P2 owner/artifact統合→独立review→P3統合後のCodeRabbit最大2回・固定一括・独立証跡確認。実装ごとに全suiteを繰り返さない。

最低の検証は、CJSON/hash固定・未知field/上限/重複/不正wheel拒否、選択profileの一意性、完全合成wheelのmetadata/hash/closure、offline resolver planの不一致、hash固定入力の実消費、package変更前pending・保存不確定/timeout/再試行、同版異wheelで旧receipt拒否、manager後のmetadata不一致、host commit/clean/pyproject/HERMES_PIN差、override適用忘れ/範囲外版/unsupported source設定、build固定版欠落/異版bootstrap拒否、keep-hermes-checkout差の無変更停止、uv無しでpip非fallback、通常tagでlock/wheel変更拒否、current/target profile差・runtime移行拒否、receiptとowner別復元、legacy lock無し不変、grant前candidate実行0。実サービス・実SDK・Keychain・原本DB・実導入は使わない。

本書の受入は契約設計だけで、真正なlockや実環境が完成したという意味ではない。
