# R5b製品連携の中央側記録

CSDCが所有する正本は[`contracts/releases/`](../../../contracts/releases/)と中央API・設計文書です。MCSのadapter、lock・updater・installer・CI・製品試験はMCS側の開発対象です。[収録境界](../../../docs/decisions/0016-csdc-repository-content-boundary.md)を参照してください。

初回収録の製品候補41ファイルを分類し、中央とbyte一致する6つのschema/vectorは正本を再利用しました。中央契約のSHA256と残る35ファイルの分類は[`central-provenance.json`](central-provenance.json)に記録しています。MCSのsourceやGit履歴は取り込んでいません。

P1の純契約・署名部品、固定依存の部品、restart修正は各時点の限定された検証結果を持ちます。過去のguard関連719件、artifact関連68件の結果も、その時点の部品試験として保持します。

2026-10-27に、P2の親live owner、現在資格情報/profileの再観測、個別同意・取消・受付、grantの一回消費、借用effect coreとnative更新子の経路を合成環境で確認しました。[MCS固定候補8934cf9f](https://github.com/yusuketakuma/hermes-mcs/commit/8934cf9fa5fcfe147f36ba9211c0ba2c5b2a851b)の関連13moduleは705/705件成功、fail/skip/errorは0件です。独立レビューはblocking 0で受入となりました。サービスとSDKを合成の境界に置き、署名・排他・開始記録・実際の更新子の終了確認を通しています。

導入commit・lock・schemaの一致を観測しても、接続が未確認なら結果はunknown、後継証拠はpendingのままです。未解決Jを自動解除せず、保存したgrantも再実行しません。P3のCLI・実HTTP接続、実鍵・実登録・実機での確認、有効化・配備は未実施です。MCS mainへ統合してsourceが変わる場合は、統合候補でmanifestを再生成し、独立に照合する必要があります。

既存の開発patch・作業manifest・Oracle相談・実行ログは、このcheckoutのローカル引継ぎ資料として保存し、Git管理から除外しています。過去の結果票がそれらを指す参照とhashは、その時点の記録として保持します。
