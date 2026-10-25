# MCS内のCSDC部品の引継ぎ

2026-10-24。**引継ぎ部品のローカル技術受入済み。固定候補1340件と製品不変の補完2件の合成試験、独立レビュー、CodeRabbit 2巡を照合した。実機・実Keychain・本番受入は未完。** 固定40pathと制約は `test-results/mcs-csdc-handoff/root-local-signoff.json`。統合前に同hashを再照合し、HEADだけで候補を識別しない。

## 受領した範囲

MCS/Codexから、CSDC adapter・Keychain・provision・診断送信・遠隔支援の作業をcsdcタブへ集約する引継ぎが届いた。既存のCSDC実装目的・承認範囲と検証条件を維持する。連絡だけで本番・実鍵・公開等の権限を追加しない。

- 開発WT：`/Users/yusuke/.mcs-wt/v1.1.0`、`feat/v1.1.0`。
- HEAD：`e541b697550d0da52fef027094a841c1139aa3a0`。既存dirtyを含むためHEADだけを実装の識別に使わない。
- 引継ぎmanifest：`/Users/yusuke/.local/state/mcs-quality/v1.1.0/release-goal-wave1/csdc-tab-handoff/handoff.json`。
- manifest SHA-256：`63699c7b36b8269f51b03c88aa65fd201185b972a1ad3a808d87fc311e4bff04`。
- 詳細packet SHA-256：`9310f509f8ad6b12b1b5631a2a303424270de9fbd9e1fbdda8abf9fab2363ba8`。

manifestの39pathを照合した。現存36fileは全hash一致、移動済み旧2pathと未作成fragment1pathは指定どおり不存在。結果は `test-results/mcs-csdc-handoff/intake.json`。他の製品差分・実データ・設定・Keychainは読んでいない。

## 所有と再開点

同タブClaudeが受けたユーザー指定「Claude主体で実装」に合わせ、実装はcsdc/Claudeを主体とし、csdc/Codexが進行・台帳・独立レビュー・範囲整理を担当する。共有Store・CLI・統合・native部品も編集開始前に正確な所有fileを割り当てる。MCS側の本体開発と共有fileを同時編集しない。旧担当が終了を報告したtaskは `v110-native-keychain-mutation-owner`。他チームの台帳を代理編集しない。

受領時はStoreへのmutation owner接続の前半だけを含むWIPで、未定義helperがあった。その後の実装・修正を固定候補として上記のローカル技術受入まで進めた。旧部品の3942/4081成功票はこの候補の合格証拠に流用しない。

正式な製品編集のwork登録は未対応。現在のHerdr手順は `--checkout` を同一Git repositoryのworktreeに限定し、csdcとhermes-mcsは別repositoryである。別repoのパスを偽の相対パスで登録したり、actorのcwd・台帳・guardを書き換えたりしない。

同タブClaudeが受けた追加のユーザー指示「MCS側の引継ぎ実装も進めて」（連絡 `b20eccffdcfa4d5992690cfb6219cf2a`）に従い、この凍結handoffに限り、manifestに列挙された39pathを手動で明示追跡する。書込み主体はcsdc/Claude、進行・独立レビューはcsdc/Codex。Claudeが変更前に対象fileを宣言し、前後hashと必須レビュー・検証の結果を記録する。workへの登録済みという表示や成功を作らず、登録機能の不足は残す。共有fileの同時編集、他repo・liveへの対象拡大はしない。

追加例外（2026-10-24、同タブClaudeの連絡 `907d174dfeb44d4e997513242979c853`）: ユーザーが提示差分の適用を承認したとの報告に基づき、`tests/adapters/standalone/test_runtime_restart_planning.py` のfixture修正1箇所だけを追加する。customerでは既存fakeの鍵を使い、selfだけ従来のStore.writeを行う条件を加えた。Codexが提示差分以外の変更がないことと前後hashを照合した（`test-results/mcs-csdc-handoff/root-planning-fixture-check.json`）。原manifestは書き換えず、元39path＋この1fileとして追跡する。他の範囲外変更への承認にはしない。

入口の統合補足（2026-10-24）: MCS/Codexの指摘 `3b2616a181ed4036a7f2fb8448e6911c` を確認し、既存CSDC実装とCodexレビュー指摘の修正範囲で、別の3path（`scripts/mcs`、`tests/ops/test_mcs_cli.py`、新規`changes/sdc-diagnostics-launcher.json`）を一時借用した。MCSの所有引渡し `81a4b0c909924303933e48cd6fa8c64b` 後、Claudeがshellのdiagnostics受付・helpだけを修正した。対象28件成功・独立レビュー受入済み。元40pathとPython routerは不変。前後hash・検証は `test-results/mcs-csdc-handoff/root-launcher-signoff.json`。未終了toolなしとの報告を確認し、3pathの所有をMCSへ返却した。元40pathの受入票は改変せず、この入口補足を別に扱う。

## 維持する条件

- live `~/.mcs`と本番を変更せず、既存dirtyをreset/revert/削除しない。
- 全体suiteは実行しない。完全合成・私有一時領域・指定Python runner・共有heavy slotを使い、元の独立レビューと検証を維持する。
- 実Keychain・患者/秘密/実データ・実サービス・追加課金は使わない。commit/push/公開/配備・サービス再起動の権限は追加しない。
- unknownや未解決receiptを捨てず、真正なprovision・復元時基線・実機受入は別の未完条件として追跡する。
