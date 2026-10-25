# R4c-1: 型付き支援データの転送・保持設計

作成日: 2026-10-23。状態: **設計準備・未受入**。2026-10-24、中央のローカル実装の判断を[ADR-0013](../decisions/0013-r4c-local-integration.md)で固定した（§11）。

本書は[v2.1追加仕様](../specs/remote-support-v2.1.md) §02・04・05・06・09・10を具体化する。R4a/R4bの受入前にartifact機能を実装・有効化しない。機械可読契約、API、migration、製品provider、配備設定は本書では追加しない。R2 bindingは既定で存在させず、R4c-1の別gateで専用の非公開bucketを導入する。R1の送信専用heartbeat、16KiB、通信周期、停止・解除の優先度は維持する。設定適用はR4c-2、実行挙動を変える更新資材はR5で扱う。

## 1. データ種別と生成元

初版の形式は`application/json`、厳格UTF-8、非圧縮のみ。JSONの中にbase64添付、コード、自由文ログ、任意URL・pathを入れてこの制限を迂回させない。ZIP、PDF、画像、DB、実行物、任意JSON Patch、設定ファイル全体は拒否する。

| 登録する種別の候補 | 方向・生成元 | 上限・内容の境界 |
| --- | --- | --- |
| 診断レポート | 端末→中央。製品の登録済み診断provider | 1MiB。許可イベントコード、観測時刻、保守上の件数、所要時間のみ。患者件数・本文・生ログは含めない |
| 安全な設定抜粋 | 端末→中央。製品の登録済みprofile所有者 | 16KiB。許可キーの型・値・世代、根拠のある秘密値設定有無のみ。秘密値や全設定は読まない |
| 確認用データ | 中央→端末。登録済み中央producer | 最大1MiB、種別ごとに縮小。固定コードと構造化結果のみ。具体的schemaと保存先所有者が未登録なら拒否 |

種別名、`schema_version`、`producer_id`、許可キー・値域の実値は、対応する製品担当と機械可読契約を固定する段階で確定する。拡張子やContent-Typeの自己申告、`public:true`のような主張だけを許可根拠にしない。product/provider登録は「任意データを安全と申告する権限」を与えない。

providerは許可した観測から閉じたDTOを直接生成する。任意ファイルを読み、後で伏字にする方式は採用しない。観測が不明なら`unknown`/`null`を使い、別の時刻や版を代用しない。版には既存の公開版文法を使い、私有suffixを削って送らない。中央でも未知field、自由文字列、深さ・件数・値域を検証するが、schema合格だけで生成元の非収集を証明したとは扱わない。

患者名・患者ID・診療内容・MCS本文/添付・レセプト・患者DB・Cookie・APIキー・環境変数・内部path・自由な例外文は対象外。監査・エラー応答へraw入力や検証失敗本文を残さない。

## 2. scope、同意、既存guardとの接続

scopeは`tenant / installation / device_id / environment / case_id`に固定する。端末資格情報と登録台帳から端末scopeを解決し、管理要求は現在のAccess identity・R3 grantと対象行を照合する。body、manifest、R2 metadataのscopeを認可の正本にしない。不在・別顧客・別端末・別環境は、存在を区別して漏らさない同一の拒否にする。

現行の[`cases.js`](../../fleet/support/cases.js) `caseGuard()`は、現在のrealm、active deviceと世代、契約・policy、case、担当者の現在role/grant、顧客同意・期限をprimary SELECTまたは受付CASへ含める。[`operations.js`](../../fleet/support/operations.js)は要求者と個別承認者の両方を確認する。R4cもこの方式を再利用し、事前に一度確認したsnapshotだけで予約・公開・取得しない。

ただし現在の同意と署名operationはR4aの固定`diagnostic_id`に限定される。**既存の診断同意をartifact転送への同意に読み替えない。** 将来のR4c契約では種別、producer、方向、受取先、最大size、case/consent/policy/device/realm世代と期限を個別承認へ束縛する。R4aの署名typeや固定列挙を黙って拡張せず、schema/vectorと互換試験を同時に追加する。transport HMAC鍵だけでは収集・転送を許可しない。

受信許可はcaseがopenで、現在の要求者・承認者・ローカル同意が有効な範囲に限る。支援の初期期間は30分で、延長は再承認する。転送開始/再送の期限とartifactの閲覧期限を別に保持する。case終了後も、確定済み資料の担当者閲覧は残存する`case.read`と保持期限がある場合に限り可能であり、転送再開の権限にはならない。

## 3. 不変manifestとD1台帳

以下は将来schemaの設計項目であり、現在のwire契約を変更するものではない。時刻はUTC millisecondsのsafe integer、ID・hash・enumは既存の厳格な検証方法を使う。

| 台帳 | 固定する項目 |
| --- | --- |
| artifact manifest | `artifact_id`、種別、schema版、登録producer、product、完全scope、関連operation/承認hash、raw bytesのSHA-256、size、生成時刻、サーバー作成時刻、アクセス失効時刻 |
| transfer | `transfer_id`、artifact、方向、送受信主体、同じsize/digest、開始/再送期限、世代群、state/state revision、受付request hash、安定したreceipt |
| attempt | 同じtransferに属する試行番号、開始境界、body受信/PUT開始/PUT結果、固定エラーコード。未開始・完了・結果不明を分離 |
| object/GC registry | サーバー生成の非公開key、transfer/manifest hash、realm、PUT試行参照、R2 version/checksum、保存/削除照合状態、再照合時刻・cursor |

R2 keyは予約時にサーバーが一度だけ生成し、D1へ保存する。クライアントはkey、bucket、path、任意URL、元のローカルファイル名を指定しない。旧realmと新realmでkeyを再利用しない。R2 metadataは整合確認用の複製であり、D1の認可や現在状態の代わりにならない。

初版は1artifactと1transferを固定した組にし、同じartifactを別transfer IDで再予約してquotaや試行数を回避させない。`transfer_id`/`artifact_id`の同じID・同じ固定manifest/bytesは同じreceiptへ収束する。digestだけでなく固定scope、方向、種別、size、世代も一致させ、差異は409。JSONの空白・キー順が異なる場合もcontentのraw bytesは別物であり、後からcanonical化して同一扱いしない。制御要求のraw request hashとartifact raw digestは別に保存する。

## 4. 予約、試行回数、競合するquota

予約・現在許可・一端末同時1件・case枠・request receipt・監査を、既存`repo.commit()`方式の**同じprimary D1 batch**で確定する。予約後にbodyを読み始める。並行prepareが同じ空き枠を二重消費できないCASとし、同ID確認再送は新しい予約を作らない。

- 1件は最大1,048,576 bytes、設定抜粋は16,384 bytes。1案件は10件・10,485,760 bytesまで。
- sizeは予約値を固定し、受信中・失敗・保存不明も件数とbytesへ算入する。同じcase内で失敗・取消・削除を繰り返して枠を無制限に再利用しない。同じtransferの再送では同じitemを二重計上しない。
- 内容送信は初回と最大3回の再試行、計4試行。本文受信を開始する直前に試行枠をCASで確保し、途中切断も消費する。並行再送は同時に走らせず、状態照会・完了receiptの再取得は新しい内容試行にしない。
- 期限・取消・409・上限到達で新規試行を止める。追加が必要なら新しい個別承認と残るcase枠が必要で、同じIDの上限や期限を延長しない。
- 支援の受付・帯域・処理時間を通常heartbeat、失効・解除の予算から分離する。tenantの現在のcost/admission制限も併用し、支援枯渇で安全処理を止めない。

受信leaseの時刻切れを、PUT未実行やwriter終端の証拠にしない。`put_started`が不明のままなら同時実行枠の単純な時限解放を避け、後述の照合へ進む。

## 5. 受付から公開ACKまで

候補経路は`POST /v2/support/transfers/prepare`、`transfers/{transfer_id}/content`、`transfers/{transfer_id}/status`、`artifacts/read`。実装時に固定host、no-redirect/no-proxy、POST限定、transport HMACのraw body署名を維持する。制御bodyは16KiB、contentだけが承認した種別の上限を持つ。R1や既存parserの既定上限を広げない。

1. **prepared**: 同意・承認・scope・期限・quotaを確認し、D1にtransfer、固定key、attempt枠、GC registryを予約する。これ以降、同じIDの意味を変えない。
2. **receiving**: 現在許可と試行枠を再確認してCAS開始。Content-Lengthだけを信用せずraw bytesを数え、宣言size超過や種別上限超過の時点で読取を中止する。圧縮を受理・展開せず、UTF-8不正、重複キー、未知field、不正数値、閉じた型への違反を拒否する。全体のraw digest/sizeをmanifestと照合する。
3. **PUT前検証済み**: 最大1MiBに収まる完全なbodyを検証してからR2へ書く。検証失敗のraw bodyはR2へ保存しない。直前の現在許可も確認するが、この確認と外部PUTを一括transactionと呼ばない。
4. **staged**: D1へPUT開始を記録した後、固定keyへ`onlyIf`のcreate-once条件と`sha256`を付けて保存する。無条件PUT、別keyへの逃避、既存artifactの上書きをしない。成功応答のkey/size/checksumを照合し、R2 version等を記録する。
5. **validated**: 不変objectと予約・manifest・完全schema検証の対応を確認する。PUT前に済ませたschema検査を省略する状態名ではない。保存不明ならこの段階へ推測で進めず`reconciling`とする。
6. **available**: 要求者・承認者・現在のcase/consent/policy/device/realm、期限、同一manifest、許可した前stateとrevisionをprimary batchで再照合し、CASで確定する。receipt・監査も成功CASに従属させる。
7. **ACK**: `available`と安定したreceiptがD1で確定してから返す。R2成功、Queue受領、HTTP受信だけではACK成功にしない。中央→端末でも、中央保存、端末受領、製品owner保存、適用・動作検証は別状態で記録する。

状態の概略は`prepared → receiving → staged → validated → available → expired / revoked → deleted`。確定拒否は`rejected`、保存・削除結果不明は照合substateとし、外部には成功を返さない。終端の失効・取消を古い処理が`available`へ戻せないstate/revision guardを置く。receiving/staged/validated/reconcilingは取得不可。

## 6. R2提供契約と結果不明の照合

公式[Workers API reference](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/)を確認した提供契約は次のとおり。D1との一括transactionや、任意の例外の確定分類は提供されていない。

| 結果 | 扱い |
| --- | --- |
| 条件付き`put()`が`R2Object`を返す | 保存成功。返却metadata/checksumを照合し、D1公開CASへ進む |
| 条件付き`put()`が`null`を返す | 条件不成立で今回のobjectは未保存。既存objectが正しい再送結果か、別内容の衝突かを同keyで確認する |
| `put()`がthrow、応答消失、timeout | 失敗本文を記録せず結果不明。未保存とも成功とも扱わず`reconciling` |
| `get()`がbodyを持つ | 全bodyを上限付き取得し、sizeとSHA-256を再計算。manifestと完全一致した場合だけ保存の証拠にする |
| 条件付き`get()`がbodyを持たない | 条件不成立。空ファイルや不存在の証明にしない |
| `get()`/`head()`が`null` | その照会時点の不存在。未終端のPUTがある場合、将来の後着保存を否定しない |

create-onceはWorkers bindingの`onlyIf`に`If-None-Match: *`相当の条件を指定する。競合条件はcommit時にatomic評価される。S3 HTTPの412とWorkers bindingの`null`を同じ返却型として扱わない。[Consistency model](https://developers.cloudflare.com/r2/reference/consistency/)による強整合性は、ここではcacheを通さないbindingの同key操作にだけ適用する。public/custom domainやCDN cacheの挙動へ拡張しない。

照合は元の`transfer_id / key / digest / size / realm`を固定して行う。`ETag`をSHA-256と見なさず、metadataのdigest自己申告だけで済ませない。必要に応じてversion/etag条件付きGETで同じobjectを参照し、完全bodyを読み終えてhashを確認する。不足、条件不一致、読取中断、非authoritativeな応答は`reconciling`のままにする。

一致objectがあれば、公開条件が今も有効な場合だけ元のCASを再開する。異なるobjectなら409と固定コード監査で停止し、上書きしない。ACK喪失後の再照会も同じreceiptへ収束し、新規objectや期限を作らない。初版はPUT結果不明の間の自動PUT再送を行わず、同keyのGET照合へ限定する。4試行はPUT開始前の受信中断や確定未保存の再送にも上限を設けるもので、unknownを再実行する指示ではない。同key・同bytesの条件付き再試行を追加する場合は別の判断とし、過去writerの終端や削除確定を推測しない。

**negative GETはwriter終端の証拠ではない。** 公式資料も、応答を失ったPUTがnegative readの後でcommitし得ると明記する。旧writerが終端不明なら、`null`やdelete成功だけで完全削除・枠回収を確定しない。D1墓標と全PUT試行の参照を残し、後着objectを同keyの回収対象にし続ける。

## 7. 取得、取消、期限の境界

担当者の一覧・詳細・取得・履歴・exportは毎回、対象artifact行と現在の`case.read`を同じprimary SELECTで照合する。scope・保持期限・realm・artifact stateも条件へ含める。先にcaseだけ認可し、その後無guardでartifactを取得しない。中央→端末の取得は、宛先端末の現在資格情報に加え、その方向の現在の個別承認・ローカル同意を要求する。

取得要求はartifact IDだけを受け付け、任意URLやkeyを応答しない。R2から完全bodyを取得してdigestを検証し、応答開始直前に現在許可・期限を再確認する。responseは`Cache-Control: no-store`、CDN/Cache API/公開bucket/presigned URLを使わない。HEAD・Range・条件付きHTTP要求による別経路を初版では作らない。JSONはデータとして扱い、HTMLへ未escapeで埋め込まない。

| 取消・期限の発生点 | 続けてよいこと／禁止すること |
| --- | --- |
| 未開始のprepared | 新規受信・収集・送信を拒否。予約は取消記録として残す |
| receiving/PUT開始済み | 可能なら受信を止める。D1公開CASは拒否。R2保存不明を成功や不存在へ変えず、内部照合・回収だけ継続 |
| available後にartifact/閲覧grant取消 | 新規取得を拒否。取消状態を単調に維持し、既存receiptの再送で公開を復活させない |
| case終了・支援30分終了 | 新規転送・再送を拒否。確定済み資料の担当者閲覧は、残るcase.readとartifact保持期限を別途確認 |
| ダウンロード応答開始後 | 新規取得を拒否し、検知できれば残る送信を止める。既送信bytesや保存済みコピーを回収したと表示しない |

ローカルの保存先は製品ownerが登録した私有領域へ固定し、path traversal、symlink、任意ファイル置換を許さない。通信adapterは保存先の選択や設定適用を所有しない。伏字設定を完全設定へ書き戻したり、確認用JSONを実行したりしない。受領receiptは適用成功やverifiedを意味しない。

## 8. 失効、削除、孤立objectと復元

artifactはサーバー作成後7日を上限にアクセス拒否し、caseの`content_expires_at`等が先ならそちらで短縮する。client生成時刻の未来値や再送で延長しない。失効判定をcron実行だけに依存せず、全readの現在時刻条件で拒否する。期限が過ぎた行を古いsnapshotや復元後の再試行でavailableへ戻さない。

削除はまずD1で`expired/revoked`と削除待ちを確定し、読取不可にしてから行う。GC registryはPUTより先に予約するので、R2成功後D1障害でも元のkeyを追跡できる。failed/staged/孤立候補は24時間を上限に回収を開始するが、24時間以内の物理削除完了は保証しない。

GCは既存scheduled経路の独立した予算・tryで実行し、停止・解除を先行させる。D1の既知keyを優先し、bucketとの照合はサーバー管理prefixに限定する。object列挙は`truncated`とcursorを使って最後まで進め、短いpageを終端と見なさない。cursorを持続させ、最初の固定件数だけを繰り返さない。削除対象は完全な予約scope/key/realmとの対応と保護期間を確認し、不明objectを即時削除しない。

`delete()`成功はその時点の削除の証拠であり、後着PUTの取消ではない。完了応答後にbindingの同key GET/HEADで不存在を照合し、**全writerが終端済みで、後着可能性が残らない場合だけ**`deleted`を確定する。throw/timeout、PUT終端不明、照合不完全なら削除待ちと墓標を残す。後着objectは再検出・再削除し、削除試行の成功数を完全削除件数に置き換えない。

R2 lifecycleは補助的な回収に使う。公式[Object lifecycles](https://developers.cloudflare.com/r2/buckets/object-lifecycles/)はexpirationから通常24時間以内の削除を説明する一方、遅延も認める。これを厳密な削除時刻、アクセス失効、D1との同期保証に置き換えない。初版は小容量の単一PUTのみとし、multipartや新しいQueueを必須化しない。

DB復元後は外部`REALM_EPOCH`とDB epochの不一致・quarantineで公開、取得、新規PUTを拒否する。古いD1のavailable行・同意・receiptだけで再有効化しない。旧realmの未完転送は新realmへ移植せず、信頼した復元手順で失効・GC対象を登録してから照合する。D1復元で失われたkey候補も専用bucketの旧realm prefixから発見し得るが、単一pageや過去cacheを完全一覧と呼ばない。通常のGCにもrealm guardを置き、quarantine中の跨realm削除を自動実行しない。

監査はscope、担当opaque参照、ID/hash、固定結果、時刻を保存し、本文は保存しない。通常の監査保持はR3の180日初期案を継承し契約で確定する。未終端writerと削除待ちの墓標を、artifactの7日保持だけを理由に先に消さない。

## 9. 最小の敵対的受入シナリオ

以下は**未実行の受入設計**であり、R4a候補の合成成功数へ加算しない。各段階のD1/R2故障注入と製品側受入を別に記録する。

| 試験 | 最小の刺激 | 必須の確認 |
| --- | --- | --- |
| SUP-T01 | Aの資格情報でBのIDをprepare/status/read/list/exportへ指定 | 同じ拒否、存在漏えい・Bのbody/metadataなし |
| SUP-T02 | 同tenantの別device/installation/environmentで再送 | 全scopeを照合して拒否。元manifest/receipt不変 |
| SUP-T03 | heartbeat資格情報だけ、または承認actor失効後に転送 | 新規収集・予約・公開を拒否。transport認証だけで許可しない |
| SUP-T04 | unknown field、合成secret/PHI風文字列、自由文ログ | provider非収集と中央の保存前拒否を別確認。raw監査なし |
| SUP-T05 | 圧縮bytes、不正UTF-8、重複キー、base64実行物、上限超過 | 展開・実行・R2保存なし。size/型を自己申告で迂回不可 |
| SUP-T06 | 同IDで1byte/size/方向を変更、同bytesを並行再送 | 差異409、上書きなし。同bytesは同receipt、予約二重計上なし |
| SUP-T07 | body受信中、PUT中、公開CAS直前の各点で取消 | available確定なし。後着PUTも取得不可でGC追跡 |
| SUP-T08 | body検証後・応答開始後に閲覧grant取消 | 新規取得拒否。送信済みbytesを回収済みと報告しない |
| SUP-T09 | PUT成功後D1失敗/ACK喪失、PUT timeout→GET null→後着成功、条件PUT null | 同key/hashで照合。二重公開・無条件再PUT・誤った不存在/削除確定なし |
| SUP-T10 | 7日到達、case/read grant失効後に再取得・旧HTTP条件を再利用 | 現在権限/期限で拒否。公開URL/cache経路なし |
| SUP-T15 | 11件目、競合prepare、4試行超過、未完10件で枯渇 | 予約CASで制限。失敗予約も算入、heartbeat/失効/解除は継続 |
| SUP-T16 | delete timeout、delete後のlate PUT、旧D1復元、GC page途中停止 | 墓標と削除待ちを保持。古いavailable復活なし。cursor再開、部分一覧を完了扱いしない |

## 10. 実装前に固定する判断と証拠の限界

- 種別ごとのDTO、producer、受取先owner、承認の表示内容、署名type/capability/同意版を中央・製品で固定する。汎用ファイル転送frameworkは追加しない。
- 未終端PUTの終端証拠と墓標保持・GCの運用をADRで固定する。GET nullだけで枠回収はしない。late createを阻む同key fence/tombstone案は比較対象にとどめ、artifactの上書き、fenceの先行lifecycle削除、不明writerの見逃しを解決済みとしない。
- 現行guardのR4c向け限定拡張、tenant別の転送負荷・費用、制御/本文deadline、削除照合の再試行上限・運用引継ぎを実装gateで決める。新しい権限や費用を既存R4aの許可から推定しない。
- SUP-03でmanifest/状態/予約と機械可読契約、SUP-04で受信/取得/保持を分け、R4a/R4b受入後に着手する。合成、独立レビュー、実D1/R2、Mac実機、顧客有効化は別の受入状態にする。

本書ではコード、schema、API、テスト、外部レビュー、他repo、本番を変更していない。R2/D1間の障害やデータ消失ゼロ、厳密な削除時刻、顧客同意、配備の完了を証明するものではない。

## 11. 中央ローカル実装で固定した判断（2026-10-24）

§10で未定だった判断を[ADR-0013](../decisions/0013-r4c-local-integration.md)で固定した。

- 本文：静的な登録表（[`transfer-payloads.js`](../../fleet/support/transfer-payloads.js)、[Schema](../../contracts/support/transfer-payload.schema.json)）に載った3種類の閉じたDTOだけを受け付ける。producer/recipient は `registered:false` の合成候補で、製品 owner が登録するまで prepare を拒否する。
- 署名：R4c 専用の typed family と専用の鍵設定を使う。旧 purpose や R4a/R4b の family は拡張しない。
- 本文受信の前の認証：宣言した content SHA-256 を、既存の HMAC canonical の body hash 欄で署名し、本文を読む前に検証してから試行枠を CAS で確保する。
- R2：サーバーが生成した乱数の key を再利用せず、fence は置かない。状態は進行と拒否の2軸で持ち、PUT・DELETE は事前に intent を記録する。結果が不明な writer は保持し、時間切れで解放しない。`deleted` は全 writer の終端が確定し、削除後に不存在を確認できた場合だけとする。復元時は閉じたまま扱う。

本書の§1〜§10は設計根拠としてそのまま残す。§10のうち fence を比較対象とする記述は、ADR-0013で「fence は使わない」として決着した。

### 参照・確認時点

- 正式根拠: [v2.0](../specs/implementation-v2.0.md)の既存安全境界、[v2.1](../specs/remote-support-v2.1.md) §02/04/05/06/09/10。既存実装の接続点は`fleet/support/cases.js`、`operations.js`、`fleet/tenancy.js`を読取り確認。
- [Workers API reference](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/): TinyFish free Fetch、`force_fresh:true`、2026-10-23 08:21:57 UTC取得。ページ更新日2026-07-31。bindingの返却型、条件付き操作、checksum、listを確認。
- [Object lifecycles](https://developers.cloudflare.com/r2/buckets/object-lifecycles/): 同経路、2026-10-23 08:21:56 UTC取得。ページ更新日2026-04-21。削除遅延を確認。
- [Consistency model](https://developers.cloudflare.com/r2/reference/consistency/): 同経路、2026-10-23 08:22:52 UTC取得。ページ更新日2026-10-14。条件評価、in-flight後のnegative read、cache例外を確認。

外部取得へ送ったのは上記公開URLだけであり、私有仕様・コード・ログ・実データは送っていない。公式の提供契約を設計根拠に使った段階で、実サービスへの保存・削除試験は未実施。
