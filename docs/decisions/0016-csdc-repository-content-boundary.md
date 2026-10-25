# ADR-0016: CSDCに属する項目だけを版管理へ統合する

日付: 2026-10-25。状態: ユーザー指示「csdcリポジトリに含めるべき項目のみを抽出してマージ」に基づく採用。

## 決定

初回コミット前だったCSDCの`main`に、中央source・migration・契約・合成試験・例示設定・正式文書・非機密の受入証拠を選別して記録する。別リポジトリのGit履歴を結合したり、MCSのbranchをCSDCへmergeしたりしない。既存の[分離方針](0002-repository-separation.md)を維持する。

MCS側の固定候補41ファイルのうち、6つのrelease schema/vectorはCSDCの`contracts/releases/`とbyte一致した。中央の正本をそのまま収録し、製品側のvendor copyを二重に追加しない。残り35ファイルのupdater、adapter、Keychain接続、installer、CI、製品試験・生成文書もMCS側に保持する。

CSDCには[連携の概要](../../integrations/hermes-mcs/r5b-product/README.md)と中央契約のhash・各部品の検証範囲を記した非機密metadataだけを抽出する。P2の未受入を、収録やコミットによって受入済みに変更しない。

## 収録とローカル保管

- `.wrangler/`、環境別の`fleet/deploy/`・`fleet/self-test/`、秘密設定、ビルド・テスト出力は収録しない。
- 実アカウント・DB識別子やTime Travel復元点を含む3つのローカル観測JSONは`.gitignore`で除外する。対応する正式概要・運用手順は収録する。
- `integrations/hermes-mcs/r5b-product/`の開発patch、Oracle相談、実行ログ、作業manifestはローカル保管とし、上記2つの中央用資料だけを収録する。
- ADR-0002以前から正式文書が参照するR1〜R3の非機密patch・base記録は、履歴資料として保持する。製品sourceの正本として適用しない。

除外は削除・移動ではない。既存のhashや資料を保ち、運用記録・過去の結果票が示すローカル証拠への参照も書き換えない。fresh checkoutにはローカル保管資料が含まれず、それらを参照する過去の結果票だけから実環境受入を再認定できない。

## 制約

ユーザーの追加指示「mcsリポジトリ・csdcリポジトリのどちらかに変更ファイルが所属している状態にする」に従い、製品側41ファイルもMCSの作業branchへ未受入WIPとしてコミットする。所属と保存を明確にするもので、P2の受入・release branchへの取込みとは区別する。

CSDCのコード収録は、本番配備・公開・実機受入・顧客有効化を許可しない。MCSへ返却した4つのshared sourceの編集権・予約は維持する。
