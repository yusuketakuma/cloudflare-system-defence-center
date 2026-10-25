# R5：署名付きリリースと更新・復旧の設計

2026-10-24。状態：**中央設計を独立レビューで受入・軽微な明確化4件を反映済み**。R5専用の機械契約、中央API、製品updater接続、鍵発行、配備は未実施。

## 1. 範囲と進め方

[v2.0](../specs/implementation-v2.0.md) §21–22、SIGN-01、ROOT-KEYRING、RELEASE-MANIFEST、RESTORE-01、DOWNLOAD-01、UPDATE-PLAN/OWNER/VERIFY/RECOVERY/CANARYを具体化する。[v2.1](../specs/remote-support-v2.1.md) §07/09の専用更新経路を維持する。R4の添付、設定差分、診断同意を更新の権限に読み替えない。

R5aは正式なリリースの検証と読取り専用の計画まで。R5bは別の機械契約と個別承認により、製品の既存更新所有者へ適用を委譲する。本設計から実配備・実鍵作成・新規資源・追加費用を承認しない。R4c-2の合成904件はR5の実装・受入証拠ではない。

## 2. 鍵と所有者

| 責務 | 所有者と境界 |
|---|---|
| 初期rootの真正配布、外部復元基線 | 承認済み導入・運用担当。配布actor/channel、独立したexpected root digest、対象product/環境と端末の受領証跡が実有効化の前提 |
| root/keyring更新 | 別保管3 root鍵のうち2鍵。通常の配備credential、Fleet、Console、Support Brokerから秘密鍵へ到達させない |
| 正式release manifestの署名 | 独立したリリース工程。root/transport/R4の鍵とは別鍵。署名秘密はFleet、Console、Support Broker、Support Transfer、通常の配備credentialから到達不能とする。自由bytesを署名するAPIを追加しない |
| 現在の顧客・端末への適用許可 | リリースの真正性とは別の認可。対象、固定manifest、計画、現在権限、顧客同意、保守窓を束縛 |
| 検査、既存lock/journal、適用と復旧 | 製品owner。中央は任意argv、path、shell、別のgit pull、隠れschedulerを追加しない |

公開keyringに顧客情報や秘密を入れない。端末のbootstrap/plan/receiptは既存の私有ディレクトリ規則を継承し、repo・患者backupへ混ぜない。本人の「はい」、HTTPSという形式、配布応答内の公開鍵だけでは初期rootの真正性を成立させない。同じ担当者が2鍵を使っても、独立した二者レビューとは呼ばない。別保管2-of-3 root keyringの構築と初期rootの真正配布を受け入れるまで、顧客の更新機能はOFFを維持する。

## 3. 初期信頼とroot更新

初期rootは許可済み導入経路から独立に与えられたdigestと一致したbytesだけを受け入れる。自己署名は整合性検査であり初期の真正性を証明しない。取得先から渡されたrootやoriginを自己採用せず、既存R4 provision v1へrelease/root purposeを足さない。

製品側はPythonコアへ独自暗号を追加せず、限定adapterから監査済みOpenSSLを呼び、binaryの実path・所有者・対応版を検査する。PATH探索・`shell=True`は禁止し、検証できなければR5を停止してHMACや検証省略へ降格しない。

新しい閉じたroot familyを作る。署名はRSA-PSS 3072bit / SHA-256 / MGF1-SHA-256 / saltLength=32。既存の `SDC-SIGNED-v1`、改行、purpose、改行、kid、改行、正確なCJSON bytesという構造を維持する。purposeは閉じた列挙、kidはfingerprintから導出するASCII hexで、区切り文字を含めない。既存の制限付きCJSON（ASCII文字列・ソート済みkey・安全整数・深さ8）を再利用し、JCS準拠や新しい長さprefixへ置き換えたとは扱わない。root/release/操作承認/回復のpurposeは相互代用不可。検証するpurposeとroleは呼出側の独立した期待値で指定する。未知alg/kid/field、重複JSON key、BOM、不正UTF-8、floatや安全整数範囲外の値、上限超過は保存前に拒否する。

RSA公開鍵はimport後の正規化したpublic JWK `{e,kty:"RSA",n}` のCJSONへSHA-256を計算し、その64桁hexをkidとする。SPKIの表現違い、別名kid、PSS salt違いによる重複署名を別鍵として数えない。指数は既存の65537に固定し、同じmodulusやroot/release間の鍵流用を拒否する。fingerprintだけでは独立生成・安全な保管・侵害の不存在を証明できず、変換鍵の一般的なblacklistにもならない。実鍵ceremonyで標準暗号ツールによる公開鍵の健全性・共通因子等の検査と別保管を受け入れ、署名検証の票数とは別に証拠を残す。旧・新集合に継続する同じ鍵は各集合内で1票ずつ数えてよく、常に4本の別鍵を要求する仕様にはしない。

`Trust` はroot/keyring/失効/streamごとのmetadata epoch/鮮度policyを一つの採用単位とする。root_version、前版のTrust digest、同一trust domain、3 root鍵・閾値2を固定する。新規planは現在のTrust digestへ束縛し、通常のrelease鍵交換だけではepochや巻戻し防止記録をリセットしない。

root更新は現在版NからN+1だけを順番に検証し、旧rootの2-of-3と新rootの2-of-3を**同じ新payload**について満たす。署名を配列要素の数で数えない。公開鍵fingerprintをkidへ結び、同じ鍵を別名で複数回数えず、root/release間の鍵流用も拒否する。PSSの再署名bytesが違っても、同じ版・異なるpayloadは409とし、確定済みpayloadを置き換えない。

root版・payload digest・前版digest・keyring内容・受領receiptは原子的に耐久保存してから次の処理へ進む。途中失敗は旧版か新しい確定版のどちらかへ照合し、半端な版や自動初期化を作らない。expiredな旧rootを新規release/適用の根拠にせず、真正なroot更新の連鎖を検査する限定経路と、通常の実行許可を区別する。

## 4. リリースと計画の閉じた契約

完全なmanifestは、変更できない `ReleaseCore` と、それを包む `ReleaseAttestation` に分ける。別サービスを作るという意味ではない。

- Core：登録済みproduct/stream、code sequence、immutable commit、artifact SHA-256/size、依存lock hash、対応OS/CPU/Python、minimum updater、schema/移行互換性、適用内容、復旧方針。実行内容や適用可能性を変える項目はすべてCoreに置く。
- Attestation：Core全体、現在のmetadata epoch、発行/開始/失効時刻。release_idはCoreのdomain-separated CJSON hash、manifest_digestはAttestation全体の別prefixのhashとし、ランダムなPSS署名bytesをidentityに含めない。

`(product/登録済みstream, code_seq) → release_id` はepochをまたいで不変に保存する。同じ組へ別Coreが来れば409/整合性holdとし、後着で上書きしない。同じCoreの再署名・現在有効な鍵による鮮度更新でrelease_idは変わらないが、Attestationが変われば新しいmanifest_digestへ再計画・再承認が必要。tag名や「最新版」だけでは同定しない。署名前後でraw/CJSONの解釈を変えず、署名payloadは正規CJSON bytesとの一致も検査する。

配布hostは真正な導入設定の固定allowlistに置き、pathは登録済みproductと不変ID/digestから解決する。応答内の任意URL、redirect、proxy、認証情報継承は使わない。metadataとartifactは別の上限付き取得とし、artifactのsize/digest・署名の確認前に展開・実行しない。絶対path、..、symlink/hardlink逸脱、重複衝突、展開bytes/件数/timeout超過、hookを拒否する。実装時に製品の既存archive検査を照合し、中央に新しいinstallerを作らない。Git取得を使う場合も登録済み到達先とimmutable commitへ固定し、submodule、hook、credential継承を無断で有効化しない。未登録の取得形式は拒否し、機能不足を別のgit pullで補わない。

計画は現在版/commit・手編集の有無、空き容量、OS/CPU/Python/updater、現在schemaと移行互換性、実施窓、独立backup確認を含む閉じたDTOとする。unknownな必須条件を正常値で埋めない。manifest digest、artifact digest、trust context、全preconditionのCJSON hashへ計画IDを束縛する。

## 5. 巻戻し・失効・復元

既存ownerの耐久journalへ次の状態を分離して記録する。R5aの「読取り専用」はコード・業務DB・サービスへ副作用を出さない意味であり、信頼メタデータの観測とreceiptの耐久記録は必要。新しい独立schedulerや汎用state serviceは作らない。

| 記録 | 更新契機・不変条件 |
|---|---|
| T / R | 現在Trustと外部realm。Trust更新とquarantine/復元手順を通す |
| H | 現在metadata epochで正しく認証した最高sequenceとrelease_id。purpose・現在の鍵権限・scope・epoch・鮮度・schema検証後、互換性preflightや承認より**前**に観測証拠と同batchで耐久化 |
| A | 正確なplan digest、対象、権限、保守窓、例外modeに対する個別承認。最大sequenceではない |
| I | 最後に成功確認した現在のinstalled identity。承認済みcode rollbackで下がり得る |
| F | 成功導入した最大code sequenceとidentity。rollbackや失敗で下げない |
| J / Bindings | 未解決operationと所有者・耐久step・効果証拠、および既知のstream/sequence→release_id対応。unknownと競合履歴を自動消去しない |

正しく認証した高い候補が互換性不適合・容量不足・未承認・期限切れ・未適用・失敗でもHを消さず、I/Fは実際の成功がなければ進めない。署名不正・別scope・別epoch・鮮度不成立の入力はHを変更しない。新規通常適用は現在epochでtargetがH/Fを下回らないことを要求する。同じinstalled identityの再受信を新IDでの再適用許可にせず、既知operationは元receiptで照合する。

下位候補の選択とcode rollbackは別に導出する。`target.seq < H.seq` は `select_below_seen`、`target.seq < F.seq` は `code_rollback`。必要なmodeをmanifestの自己申告で決めない。両方なら両方の明示権限・個別承認が必要で、一般的な更新承認へ読み替えない。初期policyで該当権限/契約が未登録なら拒否する。例外承認は現在T/R/H/I/F・target release_id/manifest_digest・plan全体を固定する一回限りで、実施後もH/Fを書き下げない。引退したepochや同sequenceの別identityを例外で復活させない。

単独release signerが巨大な有効sequenceや不適合CoreでHを汚染する可能性は残る。回復はrootの逐次N+1更新内の**明示checkpoint**に限定する：旧metadata epoch、新epoch=旧+1、正確な回復先release_id/manifest_digest、問題鍵の失効/交換、BindingsとFの保持を束縛する。旧Hは履歴のまま新epochを開始し、装置ごとのT/R/H/I/Fを固定した新しいplanと個別承認を要求する。回復先がFより下ならcode rollback承認も必要。通常の鍵交換だけでHを消さず、candidateのminimum updaterや互換性をroot連鎖検証の条件にして回復を塞がない。root閾値を使えない場合の可用性は保証しない。既存コードを自動停止する根拠にもならない。

失効したrelease鍵は、署名に書かれた日付が失効前でも新規plan/開始の根拠にしない。Trust変更後の未開始Aはstale、再検証・再承認が必要。操作承認だけで鍵失効を上書きせず、旧releaseへ戻る場合も現在有効な同一Coreの表明または明示root回復許可を必要とする。開始済みJは過去の署名証拠を保持して同じ操作の照合を続け、失効を理由に未実行/成功へ書き換えない。

DB/端末stateの復元ではbackup中のH/Fだけで最新性を証明しない。既存R3のRESTORE-01（`fleet/retention.js`、[運用手順](../runbooks/r3-customer-lifecycle.md)）に従い、復元したdevice credentialはsuspended、未完了operationはreconcile-onlyとし、照合・再承認まで新規実行へ戻さない。新しい回復challenge、現在Trust digestと失効状態、許可するepoch/baseline、実コード/schema、未解決J、外部新realm/quarantineを、独立した認証済み運用で照合する。古い署名checkpointだけの再送は現在性の証拠ではない。古いownerが副作用を起こせないことを確かめ、解決できないJがあればquarantineを解除しない。信頼floor喪失をF=0やversion=1で補わず、履歴不明の再bootstrapとして明記する。コードrollbackとDB復元は別操作・別承認で、DB損失見込みを省略しない。

オフライン端末は未配送の失効や、より新しいreleaseの隠蔽を即時には知れない。時計の逆行/不明では新しい適用の鮮度gateを通さず、grantの単調時計予算と耐久期限も延長しない。外部realm・端末state・時計・入力がすべて同時に過去へ戻った場合、独立した現在の証拠なしの自動検出は保証できない。必要な現在性を確認できなければ新規applyはholdし、既存コードの自動削除/DB復元へ進まない。

## 6. R5bの適用・結果・canary

顧客の個別承認はtenant/installation/device/environment/realm、現在T/H/I/F、manifest/plan/precondition hash、導出した例外mode、対象版、保守窓、canary段階と検証条件を固定する。現地変更や期限・同意取消が先に勝てば再計画・再承認する。短寿命grantの線形化と開始済みin-flightの境界を機械契約へ記録し、未配送取消を瞬時観測できると説明しない。

承認の消費、同じoperationの枠確保、owner/start intentは最初の副作用より前に同じ耐久処理で確定する。Trust/realm更新と開始境界はownerの排他/CASで直列化し、先に失効が確定すれば開始拒否、先に開始すればin-flightとして同じJを追跡する。製品ownerは既存のupdate.lock→run.lock、journal、quiesce、watchdogを使う。durable receiptと所有継続なしに再dispatchせず、開始済みで結果がない処理はunknownを保持する。通信断や支援期限終了でも既存ownerが安全な完了/復旧まで追跡し、時間だけでkillや自動rollbackをしない。installer exit、bytes受領、ファイル存在をverifiedと同一視せず、対象runtimeの起動証拠、版、health、再接続、未処理receiptを照合する。

ローカルの導入成功を証明できた時点でI/Fを確定し、24時間観測未完了を理由に未導入扱いへ戻さない。canaryは自社検証機→同意済み1台→顧客ごとの少数batch。段階間に代表業務と24時間の状態を確認し、failed/unknownが1台でもあれば次batchへ進めない。保持期限でunknownを成功に変えず、全顧客一括更新を初期提供しない。

## 7. 実装の順序と受入

1. 本設計の独立レビュー後、R5a root/keyring・manifest・trust/sequence state・planの閉じたschema/正負vector/純粋validatorを同時追加する。新familyを旧R4のwireや署名purposeへ混ぜない。
2. 共通暗号vectorとroot更新、失効、改変、巻戻し、状態復元・保存失敗を完全合成で検証する。独立レビューと固定候補の一括検証後に中央の読取り配布・現在権限と製品owner接続を分担する。
3. R5bの機械契約と中央receipt/認可、既存updater接続、実機検証、canaryはそれぞれ別の受入状態にする。鍵の実保管、真正な導入、実backup/復旧、課金、配備は外部gateのまま保持する。

T42（署名/用途/固定release）、T43（危険archive/取得）、T44（計画後の変化）、T45（適用中断/復旧）、T46（runtime/canary）と既存F-IDを置換・削除せず、schema/vectorと実際のassertを各IDへ対応付ける。合成試験をMac/OpenSSL/Workersの実機受入へ昇格させない。

以下は今後の契約/実装で満たす反証であり、実行済みテストではない。

| 攻撃・途中失敗 | 必須の結果 |
|---|---|
| 同じroot鍵を別kidで2本、署名を重複して閾値を満たす | fingerprintで同一鍵を識別し拒否。未知/別purpose/別productも拒否 |
| rootの版飛ばし、同じ版の改変、旧側だけ/新側だけの署名 | 信頼版とreceipt不変。逐次・両側の閾値が揃った版だけ確定 |
| root保存直前のprocess終了、保存後ACK喪失 | 耐久state/同digestを照合し、半端なkeyringや信頼の自動初期化なし |
| release署名だけ正しいがscope/epoch/期限/schema不正 | H/I/F不変、計画・実行拒否 |
| 正しく認証した高い候補の互換性/容量検査やartifact/lockhash照合が失敗 | Hとbindingは耐久保持、I/F不変。失敗を理由に下位候補を通常更新として通さない |
| 巨大なHを認証し、通常鍵交換または明示root回復を試す | 通常鍵交換でHを消さない。root新epochとexact回復先・Bindings/F保持・個別承認が揃った場合だけ回復 |
| targetがH/Fの片方または両方より下 | 必要な例外modeを独立導出し、一つでも明示権限/承認が欠ければ拒否。例外でもH/Fを下げない |
| 同IDでmanifest bytesを変更、tagの指すcommitを移動 | 409またはdigest不一致、元の同定を保持 |
| 固定hostのredirect、別path、過大本文、危険archive | 保存/展開/実行境界で拒否し、任意到達先へ接続しない |
| 計画/承認後に現地commit・schema・空き容量・保守窓が変化 | owner lock取得後と開始直前にも照合し、新規適用を拒否 |
| 個別承認前にrelease key/rootを失効、古いbackupから復元 | 旧trust contextで新grantを出さず、真正な外部基線なしではhold |
| 開始済みだが中央ACK・installer結果・後継runtime証拠が不明 | 同じoperation/receiptを照合、枠とownerを保持。再実行/成功偽装なし |
| code rollbackにDB復元を混在 | データ損失を伴う別操作を自動実行せず、独立した計画/承認が必要 |
| canaryでunknown/業務検証未実施/24時間未到達 | 次batchを止め、単なる経過時間やインストールexitで昇格しない |
| ローカル時計の巻戻し・再起動で期限を延長 | 信頼時刻/耐久基線と所有継続を照合し、異常時は新規実行をhold |


## 8. 根拠と未受入事項

- 独立レビュー：`test-results/r5-design/design-review-claude.json`（P1/P2なし、P3 R5D-1〜4）。release秘密の到達不能、製品OpenSSL境界、顧客更新OFF、復元時suspended/reconcile-onlyを本書で明確化した。追加の実装・試験・実機受入を意味しない。
- 正本は本書冒頭のv2.0/v2.1。R5専用API/DDL/schema/validatorは本書作成時点で存在しない。
- TUFは脅威モデルとroot更新の比較資料に限定する。本方式をTUF準拠とは呼ばない。公式仕様の逐次root更新・閾値・凍結/巻戻し対策をTinyFish free Fetchで確認した（2026-10-24、`test-results/r5-design/tuf-fetch.json`）。参照：[TUF Specification](https://theupdateframework.github.io/specification/latest/)。
- 匿名Oracle session `anonymous-release-root-rollback-design`：browser / gpt-6-pro / Pro / select / files=0、14分22秒で完了（採否票：`test-results/r5-design/oracle-disposition.json`）。T/H/A/I/F/J分離、rootでのみ許可するepoch回復、保存境界、失効後の未開始拒否、復元時の外部基線と限界を原仕様へ照合して採用した。新しい長さprefix/JCSへの置換は採用せず、既存SDC framing/CJSONを維持する。助言そのものは独立レビュー・コード・実機の合格ではない。
- RSA-PSS/MGFとRSA公開鍵の同定は一次資料 [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html)、[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) をTinyFish free Fetchで本文確認した（`test-results/r5-design/rfc-fetch.json`）。実装時にはWeb Cryptoと製品の固定OpenSSLで同じ正負vectorを検証する。
- TTL、取得/展開/件数上限、許可origin/path、時計許容差、初期I/F/baselineは機械schemaと認証済み導入policyで固定してから実装を受け入れる。値がない状態を無制限/0/成功で埋めない。新しい機械契約・中央API/DB・製品接続・実鍵保管・真正配布・実復元・canary・本番はいずれも未実施。
