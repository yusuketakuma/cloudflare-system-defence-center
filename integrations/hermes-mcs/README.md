# hermes-mcs integration

最新の固定候補は[R3最終結果](../../docs/release/r3-mcs-marker-binding-results.json)の416件合成成功版です。製品Connector・storage・CLI・tests・serviceは同じHerdrのMCS/Codexが `~/.mcs-wt/v1.1.0` で引継ぎ受領済みです。中央API・共通契約・vectorはCSDC/Codexが所有し、独立clone `hermes-mcs-sdc` は凍結して並行編集しません。

## R1 の履歴

`hermes-mcs-r1.patch` は標準ライブラリの送信専用Connector、runtime固定後のCLI4操作、既存管理内のopt-in launchd定義、合成回帰、生成文書と日本語変更記録を追加します。

この旧候補の対象は `base.json` のcommitです。適用前に実checkoutのAGENTS.md/SECURITY.md、HEADとdirty差分、patch hashを確認してください。新規の隔離worktreeで `git apply --check` を行ってから開発用に適用します。既定では送信しません。

環境固有のendpoint、secret、資格情報、実データは同梱しません。テストは完全合成で、固定Python vectorを使用します。実際の登録/配備/サービス操作/24時間負荷/撤去は [R1受入手順](../../docs/runbooks/r1-self-acceptance.md) の承認後だけ実施します。

2026-10-23の現況: ユーザーの明示指示でUser-Agent修正込みのliveパッチを適用済み。その後SDCはhermes-mcsのcommit `abb0f37b`に取り込まれ、確認時のlive HEADは `2464e310`、tracked cleanです。`base.json` と元patchは隔離候補の履歴として保持しています。現在の稼働状況・候補hashは [PR06結果](../../docs/release/r1-pr06-results.md) を参照し、旧patchの逆適用を現在のcheckoutへ行わないでください。

## 今後の開発先（リポジトリ分離）

ユーザー指示により、中央側は`/Users/yusuke/workspace/csdc`、R2/R3のMCS側は独立clone `/Users/yusuke/workspace/hermes-mcs-sdc`で開発しました。MCS側の固定baseは`e541b697550d0da52fef027094a841c1139aa3a0`、branchは`csdc/r1-acceptance-20261023`です。以後の製品側編集は上記MCS所有者が判断します。稼働中の`~/.mcs`と、旧候補の`test-results/hermes-mcs-r1`を本タスクの開発先へ切り替えません。

`integrations/`は既存patchの記録を保持します。秘密・実設定・患者データは新cloneへコピーしていません。所有範囲と検証方法は [ADR-0002](../../docs/decisions/0002-repository-separation.md) を参照してください。分離自体でR1の受入gateや配備権限は変更しません。

## R2・R3 の旧候補

[r3-customer-inventory.patch](r3-customer-inventory.patch) は上記 `e541b697` を基点とする未commitの開発差分です。R2の公開inventoryとR3のKeychain・顧客登録を含み、実環境のendpointや秘密を含みません。旧R1 patchへ重ねる前提ではありません。

24ファイルのtree SHA-256は `4f283bc1c5c41de7c19ce247ff75a58056e340ba0a27af82b281e2afedf4bc4f`、patch SHA-256は `ed088d40b8984f03c53d9902ea857f883f1617c2f3a5383203809dafe41f6c90`。[結果票](../../docs/release/r3-mcs-integration-results.json) に全path/hash、383件成功、静的検査、レビュー範囲とその後の修正を記録しています。

この383件候補とpatchは履歴として保持します。先方の開発WTは本タスクから編集せず、既存差分との整合・生成文書の再生成・取込み後の検証は所有者が判断します。

## R3 の最終候補と引継ぎ

- [最終差分patch](r3-marker-version-delta.patch): 旧候補tree `4f283bc1c5c41de7c19ce247ff75a58056e340ba0a27af82b281e2afedf4bc4f` への8path差分。SHA-256 `b0c937f15ddcfa969f3a1af9f168457cf7cc86640fa78741d456e5921837ee56`。基点の全hashを再構成してapply check済み。
- [最終全体patch](r3-customer-inventory-final.patch): base `e541b697550d0da52fef027094a841c1139aa3a0` への差分。SHA-256 `96f0299f90d7ead56025ccdbb0902c6277eb28a9cda169348fcf5953aab9f958`。
- 最終25pathのtree SHA-256は `0e612fa562e2dbc43db472a60ee2e04f98084a3e6eae9726e8408fe4b3ce9dc4`。[結果票](../../docs/release/r3-mcs-marker-binding-results.json)に416成功/0失敗/0skip、Python 3.14.9・pytest 9.1.1・10.08秒、隔離条件、全域ruff・10 gates・生成/差分検査と成功後hash不変を記録する。

最終差分はKeychain marker v2のroot/endpoint束縛と、private/local versionの採取・lock・cache拒否を含みます。顧客modeは専用rootとKeychainを使い、破損JSON・lock・利用不能時に平文へfallbackしません。共通JS/Python vectorと中央受信/表示/exportの修正は[統合結果](../../docs/release/r3-results.json)で追跡します。

MCS nativeの独立レビューで2所見を確認し、修正後416件成功を固定しました。CodeRabbit再レビュー0所見は後のnative修正より前の候補です。MCS所有者は固定deltaのレビュー受入可能と報告済みで、新deltaの独立green receiptは未着。旧所見を消したり、第三者securityaudit済みと記録したりしません。

実Keychainのlock/reboot/ユーザー切替/移行、実顧客登録・有効化、追加Cloudflare配備、MCS全体suite/実SDK CIは未実施です。R4aはローカル開発へ進み、製品側の接続実装と取込み判断はMCS所有者へ引き継ぎます。
