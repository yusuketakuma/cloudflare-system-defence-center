# R2: 公開構成の棚卸しと脆弱性照合

## 所有する場所

中央は`csdc/fleet/`、Connectorは独立した`hermes-mcs-sdc/adapters/sdc/`で実装する。稼働中のMCSへ開発差分を適用しない。R1のheartbeat DTO・16KiB・5分周期・送信sequenceは変更しない。

## 公開情報と同意

中央の`inventory_policies`とMacの個別許可リストの両方に登録された公開PyPI名だけを採取・送信する。同意版は`sdc-public-inventory-v1`。通常の名前に見えることを公開の証拠にしない。中央の設定はAccess JWT・現在のowner membership・CSRFを検証した`POST /admin/v1/inventory/policy`で行う。

```json
{"device_id":"合成例ではなく登録済みUUIDを指定","consent_revision":"sdc-public-inventory-v1","public_packages":["承認した公開名"],"enabled":true,"csrf":"現在のCSRF証明"}
```

任意path、URL、秘密値、患者情報は受け付けない。Macは既存CLIが`mcs_runtime`で固定したPythonの`importlib.metadata`を読み、依存moduleをimportしない。private名・direct_urlの内容・ローカルpathはDTOへ出さず、除外件数だけを送る。lock差異と実導入版は別の情報にする。

私有buildのlocal suffix（`+...`）や任意文字列版は、採取・lock・保存済みsnapshotの再送・中央の受信と外部照会の前に拒否する。suffixを削って公開版へ置換しない。旧保存行にも同じ読取検証をかけ、表示・exportへ私有版文字列を出さず、元の行は保持する。初版は数値と固定のa/b/rc/post/devからなる保守的な公開版文法だけを許し、除外件数と不完全/不明を残す。[PyPAの版仕様](https://packaging.python.org/en/latest/specifications/version-specifiers/)ではlocal labelを私有build等に使用できるため、この経路では収集しない。文法の一致だけで配布元や公開版の真正性を証明したとは説明しない。[共通の許可・拒否vector](../../contracts/fleet/inventory-versions.json)を両側で検証する。

## 分割と永続化

`POST /v2/inventory/pages`は既存SDC-HMAC-v1でraw bytesを署名する。既定は`INVENTORY_ENABLED`無効。本文は16KiB以下、1ページのpackage＋lock差異は100件以下、snapshotは最大32ページ、許可リストは最大1000名。上限を超えて完全と主張しない。

ページにはsnapshot UUID、全体hash、ページ番号／総数、runtime、採取時刻、source revision、complete／coverage、除外件数を固定する。同じID・ページの異なるbytesやmetadataを409で拒否する。ページと現在の認証・policy epochを同じD1 batchで照合する。全ページが揃い、重複packageがなく、全体hashが一致して初めてcomplete／partialへ確定する。receiving／rejectedは照合の入力にしない。ACK喪失後も同じID・bytesで収束する。

中央の専用枠は端末ごとにUTC日64個の新規ページ（各16KiBを予約し合計1MiB）まで、再送を含む受付は256回まで。未完了snapshotは4件、新規snapshotは1分に1件。同一ページの確認再送はページ枠を消費しない。24時間で放棄した受信予約を期限終了とし、policy変更時も未確定予約を無効化する。heartbeatの受付枠とは別で、枯渇しても停止・失効・通常監視を妨げない。

全体hashはsnapshotの`hash`フィールドを除いたJSONを`ensure_ascii=True, sort_keys=True, separators=(',',':')`で直列化し、SHA-256を取る。[機械可読schema](../../contracts/fleet/inventory.schema.json)と[Python生成の合成vector](../../contracts/fleet/inventory-vector.json)を両側で共有する。動的な現在許可・期限・ページ総数・全体hashは実装でも照合する。

## 情報源と判定

OSVは構成変更時または6時間ごと、KEVは1時間ごと。`INTELLIGENCE_ENABLED`も明示的に有効な場合だけ実行する。固定の公式接続先、15秒deadline、展開後16MiB、100件batch、全queryのページ終端とadvisory詳細取得を要求する。応答内の任意URLを取得しない。

version_match、exposure、intel_health、resolutionを分ける。OSV照会のfuzzyな一致だけを確定affectedへ昇格しない。KEV未掲載を安全と呼ばず、sensorがない外部到達性はunknown。部分取得・失敗・異常な全件消失で以前のfindingを解決しない。fixed_verifiedには、新しい完全な構成・当該packageの完全照会・実際のloaded runtimeの証拠を要求する。

情報源のhash・取得時刻・revisionと現在のpolicy／snapshotを保存直前に再照合する。重複cronの古い結果で新結果を上書きしない。raw応答・自由な例外文・説明HTMLを監査へ書かず、表示値はescapeする。

## 受入境界

合成試験は公開名制限、分割／hash、部分応答、再送、失効競合、鮮度、alias・撤回、lock差異、解決条件を検証する。実フィード、顧客端末、Cloudflareへの追加配備・有効化はこのローカル実装の成功とは別に記録する。
