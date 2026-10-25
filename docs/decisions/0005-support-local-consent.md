# ADR-0005: 遠隔サポートの初回同意と受領照合

2026-10-23。中央の未配備R4a契約として採用。製品側の接続・公開pin導入・実機受入は別gateとする。

## 背景

通常監視の登録には支援先origin、支援署名pin、caseの許可は含まれない。受信したoperation自身から期待scopeを作ると、ローカル同意を検証する独立した根拠が失われる。また、診断結果のACK喪失後に案件が閉じると、結果本文を再送せずに受領を確かめる経路が必要になる。

## 決定

1. originと公開pinは承認済みの現地導入で先に固定する。heartbeat・previewから新origin/鍵を発見しない。
2. 人がConsoleのcase IDをMacへ渡し、`POST /v2/support/cases/preview` で署名済みの閉じたmetadataを得る。現在の中央同意、担当者、登録claim/device/key、全scopeと世代を照合する。診断やgrantは伴わない。
3. previewは5分以内、同意はcaseと現在許可に収まる最大30分。署名purposeは`consent-preview`。既存2用途pinへ黙って追加しない。診断ID・担当者参照はASCII昇順・一意、担当者は最大16人で、超過時に切り捨てない。
4. binding hashはCJSONから`preview_id / issued_at / not_before / expires_at / consent_binding_hash`だけを除いたSHA-256。期限・担当・対象の変更は新bindingであり、同一local epochの同意を自動拡張しない。
5. Macは対象・目的・担当・診断・明示期限を表示し、確認済みの同意receiptと取消墓標を原子的に保存する。その後、`cases/accept`へ固定accept ID、preview ID、binding、local epoch、local receipt IDを送る。中央記録は認証済み端末による保存済み同意の申告であり、人のクリックを独立に証明したものではない。
6. 初回acceptはpreview期限内に現在許可を再検査してCAS確定。同一ID・同一bytesは保存済みACKに収束し、同意期限を延ばさない。ACK再取得はpreview失効後も現在のcase同意期限内だけ可能。poll/admit/grantはdevice・key・case・世代・要求者が一致する登録を要求する。
7. `owner_generation`は操作受付と一回開始の境界に残す。case同意には永続local receipt IDを使い、processごとの継続を同意の永久所有者にしない。秘密値と秘密のhash、端末pathを中央へ送らない。
8. operation・approval・grantにも`device_epoch`を必須化し、preview/local receiptと直接比較できるようにする。省略時の旧契約fallbackはない。pollは個別approval recordを同時返却し、署名operationのapproval hashへ照合する。別のapproval署名用途は増やさない。
9. `operations/status`は現在のdevice資格・realm・全scopeで、既知のoperation/payload/receipt/report IDだけを照会する。消費済みに加え、保存済みadmit要求とcanonical ACKが完全一致する既知pregrantに限り、grant null、revision 0、`locally_admitted/canceled/expired`で照会を許可する。返すのは特定reportのraw body hash・状態・revisionと現在operation状態。診断本文、grant、一覧は返さず、`report:null`を失敗・未実行の確定としない。ローカル無効化後の通信は製品側で停止する。

## 復旧と制約

### 初回scopeの確立

MCS所有者の確認`28b48496c7aa4a73aa157568dda27329`に対し、初回local stateにtenant/installationがない場合の正本を明確にする。追加の手入力`expected_scope`は初回bootstrapの必須条件にしない。

承認済みsupport originと用途別pinを事前導入し、独立に保持するmonitorのclaim/device/key/environment/audience、および人が指定したcase ID・今回のpreview IDを照合する。閉じた27field、専用purpose、PS256署名、CJSON/hash、時刻・期限の検証を通過したpreviewだけを表示に使う。監視資格に既存の世代束縛がある場合も矛盾を許さない。検証前の受信scopeをそのまま`expected`へ複製して、独立した照合が済んだことにしない。

中央は`resolveDeviceScope()`で認証済みdevice/keyからtenant/installationを解決し、`consentPreviewContext()`で現在の顧客・担当・case承認・登録claim・全scope/世代を検査したmetadataだけを署名し、同じ条件で保存CASする。その署名済みscopeと担当者を人が確認・明示同意し、現在のローカル許可・資格と整合する原子的なreceiptへ固定して、初めて初回の支援範囲を確立する。表示・同意前にacceptや診断を送らない。

以後のoperation/grantはこの保存済みreceiptから期待scopeと許可を取り、受信operation自身から作らない。新しいscope・担当・期限は新たな同意であり、古いreceiptを自動拡張しない。この経路でも、未知origin/鍵の採用、真正pin導入・失効root・実機受入の省略は許可しない。

未消費の4状態はcase終了・epoch変更により0009 triggerで取消され、期限sweepはcaseをexpiredへ進める。新受付はsweep完了前には一時停止する。消費済み/running/unknownは自動解放せず、同じ処理を再実行しない。

### admit応答喪失後のpregrant照合

MCS所有者の回復gap報告`90aa922f0bab44fcb71ebe393e68d7f2`を受け、既存statusのmetadata-only経路を狭く拡張する。admit ACK不明のままgrantを要求せずprocessが終了した場合も、保存済みadmissionと一致するreceiptだけを照合できる。report IDは端末がactive intentで事前に固定したUUIDを使い、本文を再送しない。未知receipt、scope不一致、保存ACK不整合、pregrantなのにreport行が存在する場合は拒否する。case終了・期限後も現在の端末資格・realm・tenant guardは維持する。

`locally_admitted`や`report:null`だけではslotを解放しない。端末の永続的な未開始証拠と中央の`canceled/expired`が一致した場合だけ「未開始で終了」を確定できる。consumed/running/unknownをこの経路で自動解除せず、grant再dispatchや新IDによる再実行へ迂回しない。request/response field・型・署名vectorは変更せず、control schemaとOpenAPIの説明digestだけを更新する。検証の正本は[`r4a-pregrant-status-results.json`](../release/r4a-pregrant-status-results.json)。

中央取消の実行開始に対する確定点はgrantの現在許可CAS。確定後はin-flightで、送信済みbytesを回収したとは扱わない。中央の合成検証は、Macの実行所有権、真正pin配布、実Cloudflare/D1、顧客同意、配備を代替しない。

MCS所有者はb7851a6eの連絡で固定digestの受領・接続着手を報告し、永続同意のlocal receipt IDと操作のalive continuation世代を分ける点に合意した。製品コードの統合検証完了という意味ではない。
