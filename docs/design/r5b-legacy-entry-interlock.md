# R5b legacy入口とactivationの排他補足

状態: 初回レビュー所見LX-1〜3の修正候補。既存R5b製品設計の、全callerとactivation競合に関する不足を補うローカル実装案。実環境の基線認定・鍵・顧客ON・配備は引き続き対象外。新しい更新権限や外部契約は追加しない。

## 1. 確認した不足

- `mcs/ops/mcs_update.py` の apply/rollback/recover/reinstall_done/check は update.lock 内のrelease holdを必要とする。checkのfetchも実object DBを変えるので、その後へ置く。
- `deployment/recovery/mcs_recover.py:recover` は独立実装であり、上記recoverを通らない。既存の副作用/報告/cleanupより前に停止できる入口が要る。
- `scripts/mcs_upgrade.py:main` は対象tagのmcs/を抽出して対象版のupdaterを起動する。live updaterだけにguardを追加しても、対象が旧版ならguardがない。対象コードの起動前に、現wrapperの生存期間全体を覆う排他が要る。
- markerを一回読んでから旧targetを起動するだけでは、読取り後のactivationを止められない。run.lockをwrapper全体で持つ案は、ネットワーク取得/案内中も通常writerを停止するため採用しない。

## 2. 固定した私有control root

release制御は一般の`cfg.sdc.state_root`から分離した、固定規則のStoreを使う。

```
base = HOME/.mcs-release-control
namespace = sha256(os.fsencode(realpath(canonical runtime HOME)))
root = base/namespace
```

canonical runtime HOMEは既存と同じ `abspath(expanduser(MCS_ROOT or "~/.mcs"))` を先に作り、その後このnamespaceの計算だけに `realpath` を適用する。`--repo`や候補checkoutで置き換えない。既存のHOME/DATA/REPOそのものの解決規則をrealpathへ変更しない。HOMEは現在のユーザー用プロセス環境で固定する。テストは既存runnerの隔離HOME/MCS_ROOTを使い、実HOMEへ書かない。これは新しい設定項目ではなく、公開CLIから任意rootを指定する入口も作らない。

この固定rootには既存Storeのowner/activation/Trust/H/I/F/J/SPENT/outboxを置く。親support/provision profileとその資格情報は既存の私有Storeのままで、release ownerは毎回その現在性を照合する。configのstate_root欠落/変更やcode/ledgerのrestoreから、releaseのactivation fenceを見失って通常経路へ戻らないための分離である。固定rootの作成やlockの存在は、真正な空installationや新しい基線の証明にしない。

base/rootは所有uidのprivate directoryとして作成・検査する。各pathをnofollow/dirfdで扱い、group/other permission、symlink、別owner、不正なfile種別を拒否する。既存の不正pathを削除/修復しない。固定root自体が失われた履歴はローカルのabsenceだけでは検出できないため、真正baselineの外部floor/realm確認を省略しない。ディスク全体の古いsnapshotや、管理者が古いPythonコードを直接実行する行為まで防げるとは主張しない。

## 3. interlockと順序

固定root内に、zero-byte/0600/regular/nlink1/uid一致の `release-entry.lock` を追加する。これは生存期間のmutexであり、grant・同意・秘密を保存しない。unlink/truncate/世代cleanupしない。既存 `release-owner.lock` はatomic state変更の短い排他として残す。二つは別inodeで、同じprocessが同じflockを再取得して自己deadlockしない。

順序はすべて次に統一する。

1. release-entry.lock (G)
2. update.lock (U)
3. run.lock (R)
4. release-owner.lock (S)

legacy入口はGをsharedで取り、release owner/fence/referenceの存在または不明を確認してholdする。非導入の通常処理だけが、そのshared Gを保持して既存 U→R の経路へ進む。releaseのactivation/実行はGをexclusiveで取り、U→Rを得てから基線/現在性/Sを確認する。Gを得られなければ既存のbusy/holdに収束し、retry/forceで迂回しない。writerはGを使わず、既存150秒/660秒/60秒の規則を変更しない。

初回activationはexclusive G→U→Rを得て、先行するlegacy updater/継承run-lock子が終了したことと独立baselineを確認してから、immutable activation fence→owner recordを保存する。片方の保存が不確かなら、fence/unknownを残して実行しない。固定root/entry-lock fingerprintをownerとactivationに束縛する。Gのinode差し替えやroot移動を既存導入と解釈しない。実baselineの導入手順/実サービスとの完全な認定は今回実行しない。

release実行もexclusive Gを保持するので、legacyとのlock inversionを条件分岐に頼って避けない。両更新lockの取得前にgrantを要求しない。保存されたreference/FD/booleanから生存capabilityを再構成しない。private effect coreへは同processの単回ownerだけが入る。

## 4. 入口と子の寿命

- live updaterのapply/rollback/recover/reinstall_done/checkなどlegacy mutating entryにshared Gの外側scopeを設ける。release用post-merge子は次節の専用handoffであり、このshared再取得の対象にしない。applyの不正引数は引き続きstate/lock操作前に拒否する。readonly runtime gateは既存の意味を保持する。
- standalone recoveryのG取得/fence holdはrecover関数の先頭に置き、現在lock前にあるcorrupt_stateやrestore_reconcile_pendingの_report/_report_alertより前に判定する。hold中にはjournal/cleanupだけでなく報告/alertも更新しない。Python3.9/stdlibの自己完結を維持する。repo moduleをimportせず、同じ固定namespace/安全なG open/owner-fence presence holdを小さく複製する。共通化のために破損repoを実行しない。
- target-tag wrapperはPython3.10/stdlibの自己完結を維持する。fetch/target抽出/target Python起動の前にshared Gを取得し、wrapperが終わるまで保持する。guide/planも候補コードを起動するため対象。lock metadata以外のsemantic control/journalをplanで更新しない。
- wrapperはGのFDを起動したtarget childへ、native `pass_fds`で寿命保持のために継承する。実行権限として解釈させる引数/環境flagは追加しない。live updater/post-mergeは、既存run-lock handoffにGの寿命保持を加える。親が死亡しても子が終了するまでG/Rを保持する。子のgroupへsignalし、所有する直接の子をreapしてからscopeを解放する。任意の孫をreapできるとは書かない。
- release ownerのscopeは未終了子/cleanupが残る限りretireしない。J/SPENT/STARTEDはstatus/reportの失敗で解除しない。Gが空いたことも完了/再接続/成功の証明ではない。
- 旧helperを明示的に取得して新しい入口を経ずに実行する管理者の操作は、自動release経路の安全保証に含めない。真正activationの前提として、受入済みの現行入口・source evidenceと旧owner/process終了の外部確認が必要で、PID名推定で認定しない。

### release post-merge子の専用handoff（LX-1）

親release ownerがexclusive Gを持つ間に、子が別openでshared Gを取ると自己deadlockする。release_ref付きのpost-mergeは継承したG/U/Rを保持し、新規shared Gを取得しない。無印legacy post-mergeは通常のshared Gを取得でき、既存legacy互換性を維持する。

ただし、envのFD番号やfstat一致だけでは、同inodeを開いた未lock FDを偽装できる。これをauthorityにせず、次の一回限りのnative continuationを採用する。

1. 親が同processの消費済みRAM ownerから一度だけpost-merge子を起動する直前、256-bit乱数を含むclosed ticketをRAMに作る。release_ref digestと目的revisionを束縛し、ticket全bytesのSHA256だけをold journalのclosed additive `release_child` receiptへphase=issuedでatomic保存する。raw ticket/乱数はファイル、argv、env、ログへ保存しない。
2. 親はticketを一方向のanonymous pipeへ書き、write端を閉じる。子にはread端とG/U/RのFDだけをnative pass_fdsで継承する。FD番号のenvは探索用で、許可ではない。pipeはFIFO type、最大1024bytes、strict canonical JSON、exact EOF、短い絶対期限で検査する。
3. 子はticket hashとreceipt/release_refのexact一致、phase=issued、固定root/ownerのfingerprint、G/U/Rのregular/uid/mode/dev/inodeを検査する。G/U/Rについて、独立openしたprobeで既存exclusive保持を確認し、継承FDへのnonblocking LOCK_EXが同じopen-file-description上で成功することも確認する。未lock FDを開いてenvへ入れたものを採用せず、所有lockをunlock/downgradeしない。
4. 子は継承Uの排他下でreceiptをconsumedへatomic更新してから、既存のpost-merge bodyを一度だけ実行する。親死亡後も実際に継承済みの子は同じ開始済み処理を終えられるが、保存hash/FD番号/Jだけから新しいticketやrelease ownerを再作成しない。既知ticketを再構成したpipeでも、consumed receiptは拒否する。
5. ticketなし・FD違い・hash違い・phase違い・uncertain saveのrelease子はholdして終了し、legacy post-mergeやshared G取得へfallbackしない。このchild continuationはpost-mergeという既開始範囲だけであり、admit/grant/backup/merge/新しいrelease.applyを呼ぶcapabilityには使えない。

これは既存`_MCS_UPDATE_PM`のSHA envが親を証明する、というコメントをreleaseの権限根拠に流用しないための補足である。旧legacy env互換性を残しても、release_refがある場合には専用handoffを必須にする。新しいCLIの--locks-heldや--force、caller supplied boolean/FDによる一般更新許可は追加しない。

release v1はコード更新だけなので、親とrelease-aware子はreinstall/runtime_migration/SDK導入を許可せず、既存のselected profile/runtimeを再観測する。対象updaterがこのhandoffを理解しない場合は、grant前の静的な対象互換性検査で計画を拒否する。署名されたartifactであっても、未対応の旧post-mergeへfallbackして追加runtime変更を行わない。対象互換性をソース上の対応revision・必要entry/schemaから検査することは、実行権限や再接続の証明ではない。真正な署名済みpublisherの新コード自体を悪意のないコードだと一般証明するものでもない。

### namespace vectorと自己完結コピー（LX-3）

live updater / recovery / upgradeの3コピーには同一のnamespace vectorを与える。少なくとも絶対MCS_ROOT、相対MCS_ROOT（同じcwd）、末尾slash、`~`展開、`~/.mcs`がsymlinkである場合とその実体path、異なるruntime rootを含める。`os.fsencode(realpath(abspath(expanduser(...))))`のbytesとSHA256が3者で一致し、同じruntimeの別表記が同じGへ到達することを固定する。fixture以外の実HOMEへ書かず、copy間の差をallowlistで免除しない。

## 5. 参照と復旧

旧update journalはv1を維持し、closed `mcs.release-reference.v1` をadditiveに保存する。root/repo、operation/grant/plan、signed release/commit/artifact/lock/schema、STARTEDの因果関係だけを表す。authority/capabilityではない。top-levelから最初の旧journalを束縛し、applying/applied/rollback-shapedへ保持する。同operationの別bytesや、top-level/applyingの不一致はcorrupt/hold。異なる過去operationの履歴を同一referenceへ上書きしない。

全legacy入口はreference/fenceを見たら通常recoverへ投げ直さずholdし、state/marker/Gを消して復帰しない。rollbackとDB復元の同意は既存のまま別。releaseのI/F観測は全effects/子/rollback終了後の署名済みCoreと実commit/lock/schema/runtime一致だけから行う。verified_result_supported=false/readiness unknown/verified_at null、Jの自動解除なしを維持する。

## 6. 編集scopeと受入

既存P2のStore/state/owner/updater/journal/testsに加えて、必須callerとして次を追加する。

- deployment/recovery/mcs_recover.py / tests/meta/test_mcs_recover.py
- scripts/mcs_upgrade.py / tests/ops/test_mcs_upgrade.py

recovery2pathはMCS a4f28a14/f6eeb477で所有0/dirty0/tool0を照合済み。scriptはMCS cafd8811でreservation14053b63のblocked化/本人edittool0/今後編集待ちを正式照合。MCSのowner/予約を奪わず、別WTでの中央安全caller差分を調整し、MCS再開は中央固定差分との再照合後に限る。MCS WTは直接変更しない。既存別WTの差分を保護し、固定hash/私有call契約/所有終了をMCSへ返す。

必要な合成検証: 固定rootとconfig喪失、G inode/owner/permission/リンク拒否、legacy child生存中のactivation拒否と終了後の順序、exclusive owner中の全legacy停止、old-target codeの実行前停止、wrapper親死亡/子継承/kill/reap、release子のshared再取得0回・ticket/pipe/FD spoof/consumed再生拒否・保持中lock probe・recover hold時report0回・3コピーnamespace全vector一致、両lock前grant0回、最初の旧journal前SPENT/STARTED、crash/uncertain publish、writer予算不変、参照保持/異常hold、3.9/3.10閉包と既存guard全維持。正式heavy slot取得後に節目でまとめ、拒否時は起動しない。

現状: pack/tree/lock/Git strictの部品は開発中。旧56passは移動前、process helperをadapterからownerへ移して10/10 gatesへ修正した後の再試験と新journal試験はslot fullで未実行。P2全体・追加interlockの実装や受入を意味しない。
