# ADR-0015: MCS資格情報変更の回復境界

2026-10-24。状態: 実装方針を固定し、引継ぎ部品の実装・独立レビュー・合成検証をローカル受入済み（`test-results/mcs-csdc-handoff/root-local-signoff.json`）。実機・実Keychain・本番受入は未完。

## 対象と根拠

[MCS引継ぎ](../design/mcs-csdc-handoff.md)の39pathに限定する。Claudeが実装、Codexが判断と独立レビューを担当する。引継ぎ元の `keychain-mutation-integration-design.md` の追補（150–200行）を、旧本文のpending回復案より優先する。実Keychain・本番・commit・公開の権限は追加しない。

## 決定

- `pending` は値一致・NOT_FOUND・子のkill/reapだけで `verified` にしない。元ID・receipt・holdを保持し、新しい鍵・claim・rotationや自動修復を開始しない。
- `verified` は固定childが全native処理・readback・UI/CF cleanupを終えた後に同markerへ記録する。それ以降native呼出しは0。明示本人reconcileはlease取得、fresh actual値、元before/after・停止条件・marker CASの照合後、元purposeのmetadataだけをfsyncしてcompleteにする。
- complete公開のdirectory-fsync失敗は同Storeをpoisonする。別contextで可視completeを回収する場合、追補のexact actual current・after・marker再検証と現在の再fsync/readbackを要求する。過去のfsync成功やcaller成功を主張せず、自動reenableしない。通常運用で進むsequenceや後続の停止を過去snapshotへ戻さない。
- 通常readでも保存されたcompleteのnew全credential hashとactual値を照合し、不一致はhold。readだけでstateやmarkerを修復しない。delete完了の不存在を再登録許可へ転用しない。
- purpose別state反映は閉じたschemaで固定する。initial/reenrollは明示された形、他purposeは固定identityだけをpatchしnullは削除する。変化なしでも完了記録前のstate fsyncを省略しない。復旧時は停止・送信情報を保存snapshotで上書きしない。既存統合testは仕様と照合して使い、旧本文と衝突する期待値は追補へ合わせる。
- 人の番号確認・理由入力はlock外で行う。lock内ではRAM上の承認を現在のroot・identity・operationへ照合し、pendingにreceiptを耐久化してからnativeへ進む。通常CLIのflag適用はconnect・rotate-key・disconnectの資格情報変更／明示reconcileに限定する。metadata-only status/stopは鍵なしで可能にする。
- セットアップの新規／既存customerは登録を保留し、実際のstate rootと本人確認flag・理由を含む手動再開コマンドを表示する。用途選択から確認flagや固定理由を自動生成しない。self用途の既存動作は保持する。
- 入力完了後の絶対deadlineは一度だけ `min(親deadline, 現行の固定5秒上限)` とする。途中で延長しない。5秒は実機未校正で、OS処理の強制終了保証ではない。合成testに別値があれば根拠を確認し、無条件に採用しない。
- fixtureは現proxyの固定引数へ合わせる。本番proxyへ互換用の任意引数やfallbackを足さない。最大合法markerは回復receiptなし1748 bytes、あり2165 bytesを合成assertで確認し、上限は2165 bytesとする。旧「2KiB候補」は固定値として扱わない。
- 明示reconcileの承認は任意top-levelの閉じた `reconcile={intent_id, receipt_id, confirmed_at, reason}` 一件を同markerへCAS・file/dir fsyncしてからactual copyを行う。元intentのapprovalは保持する。pending/nullのmutationとv2には付与できず、新pendingを開始する際に前回のreconcileを除く。fieldがない既存の未配備v3も有効とし、無制限履歴や別の保存正本は増やさない。
- CLIの回復はconnect・rotate-key・disconnectに限定した `--reconcile-credential --confirm-human --reason ...` で明示選択する。verified／可視completeを一度照合して終了し、通常操作やservice操作へ続行しない。pendingはcopy前に拒否し、配布操作・`--customer`との併用も拒否する。通常の本人確認flagだけでは回復を開始しない。

## 完了条件と所有

Claudeは編集sliceごとに対象と前後hashを宣言する。送信guardのsupport/restart/provision/diagnostics接続は次のsliceとして宣言し、既存固定部品の成功と今回変更の成功を分ける。Codexは固定候補の独立レビューを担当し、必要な外部レビュー・合成対象試験の既存条件を維持する。全体suite、実鍵、live、別repo所有登録の迂回は行わない。
