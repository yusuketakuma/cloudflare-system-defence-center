# R5b製品連携の中央側記録

CSDCが所有する正本は[`contracts/releases/`](../../../contracts/releases/)と中央API・設計文書です。MCSのadapter、lock・updater・installer・CI・製品試験はMCS側の開発対象です。[収録境界](../../../docs/decisions/0016-csdc-repository-content-boundary.md)を参照してください。

製品候補の41ファイルを分類し、中央とbyte一致する6つのschema/vectorは正本を再利用しました。中央契約のSHA256と残る35ファイルの分類は[`central-provenance.json`](central-provenance.json)に記録しています。MCSのsourceやGit履歴は取り込んでいません。

P1の純契約・署名部品、固定依存の部品、restart修正は各時点の限定された検証結果を持ちます。P2は未完了で、親live owner・現在資格情報/profileの観測・借用effect core・全体の独立レビューが残っています。guard関連719件、artifact関連68件の合成成功を、製品全体の受入や実機接続成功として扱いません。

既存の開発patch・作業manifest・Oracle相談・実行ログは、このcheckoutのローカル引継ぎ資料として保存し、Git管理から除外しています。過去の結果票がそれらを指す参照とhashは、その時点の記録として保持します。
