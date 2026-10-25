# ADR-0004: 顧客監視の権限・資格情報・復元境界

日付: 2026-10-23。状態: v2.0全体と追加v2.1を実装するユーザー指示に基づく採用。ローカル実装の判断であり、顧客有効化・追加配備の承認票ではない。

## 背景

R1のself固定、資格情報file、管理者一種類を顧客向けへそのまま広げると、他顧客の参照、期限切れ許可の利用、復元による失効復活が起きる。v2.0第19章の顧客分離・同意・保持と、AUTH-03/RESTORE-01を具体的なDB条件と製品側の保存方式へ接続する。中央とConnectorは [ADR-0002](0002-repository-separation.md) の別repoで管理する。

## 決定

1. **所属と現在権限を同じSQL条件に含める。** 端末scopeは資格情報/登録台帳から解決し、管理者は検証済みJWTに現在membership＋担当scope grantを重ねる。tenant/installation/device/environment、permission、期限、policy/realm epochをデータSELECTと受付CASに含める。事前認証だけを後続読取・書込の許可にしない。
2. **顧客鍵はKeychain限定とする。** 明示 `mcs connect --customer` と新しい私有rootを使い、markerから固定Keychain項目へ束縛する。不正markerやlocked/unavailable時に平文へ戻さず、self資格情報を自動移行・削除しない。中央の `credential_storage` は自己申告であり、実機受入の代替ではない。
3. **顧客realmとglobal quotaを明示設定する。** `CUSTOMER_ENABLED` とDB外の `REALM_EPOCH`、現在契約/grantを必要とする。global日/月上限に既定の大きな値を入れず、設定行がなければmetered受付を拒否する。停止・失効・解除を通常通信quotaから分離する。
4. **復元は隔離を経由する。** 外部epoch更新後、非公開の信頼した運用関数でquarantineとreceiptを保存する。credential/grantを失効し、未完解除はreconcile-onlyへ移す。再承認なしに復元した許可を使わない。
5. **既存行をASSERTで保護する。** migration 0005はFKを有効のまま遅延し、想定外schemaなら停止する。再構築3表の行数・全列・双方向EXCEPTと最終FK整合をSQL内で検査する。canary一行の一致を全行保存と呼ばない。

## 結果と受入範囲

roleだけ、任意tenant ID、flagだけ、過去のsnapshotだけで顧客機能を有効化できない。self互換は未初期化realmへ限定し、初期化後の設定欠落で旧経路へ戻さない。保持・停止は [R3設計](../design/r3-tenancy.md) の別receipt/解除証拠と契約条件へ接続する。未実装の診断保存、通知、支援artifact保存（R4c）等の経路へ、実装済みの権限範囲を広げない。

Oracleの一般助言はmigration設計の参考であり、実D1検証の証拠ではない。実D1のR3 migration、実Keychain、顧客有効化は未実施。合成結果と実機受入は別記録とし、[ADR-0003](0003-user-test-acceptance.md) の開発継続判断を未測定項目の成功へ変えない。

## 未配備markerの束縛修正

MCS担当の独立確認で、UUID accountだけのmarkerを別rootへコピーすると元のKeychain項目へ達する誤採用経路が見つかった。元の383件成功候補は履歴として保持し、marker v2で安全に開いたrootのpath/uid/device/inodeと承認済みendpointをhashに束縛する。毎回Keychain操作前に照合し、旧v1・コピー・移設・接続先変更を自動移行せず拒否する。既存selfのfile方式は変更しない。

未登録→claim→登録ID照合は既存の資格情報/state/中央台帳の経路を維持する。markerへdeviceやrotation stateを二重mirrorし、Keychainと複数ファイルの新しい原子的更新を要求する方式は採用しない。実Keychainの移行受入は別に必要であり、この束縛を同一UID間のOS隔離とは呼ばない。
