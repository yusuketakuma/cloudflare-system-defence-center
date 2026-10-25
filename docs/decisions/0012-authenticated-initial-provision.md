# ADR 0012: 認証済みConsoleからの初回公開設定の個別導入

2026-10-24。状態：既存R4未完部分の実装判断。実配布・有効化は未受入。

初回trustは、既知のConsole originへの独立した認証と現地の対象/hash照合を根拠にする。閉じた公開設定をサーバー側policyから発行し、任意URL・公開鍵のrequest入力、資料自身を根拠にした自己採用を認めない。初回R1は既存enrollment/installationとrootの公開IDへ結び、未発行deviceを要求しない。登録後の受領申告はそのenrollmentの実deviceへ限定する。

中央はimmutable issuance/receiptと単調head、現在許可CAS、明示的失効、metadataのみの照会を所有する。外部REALM_EPOCHと既存quarantineを復元基線として再利用する。policyの有効化/更新も信頼済み内部運用helperの明示CASとし、旧Worker設定の再発行を現在policy hashで拒否する。

具体的なbundle/5 POST/専用予算/境界と合成受入は[固定設計](../design/initial-provision.md)を参照する。旧R1/R4 wire・署名用途、中央grant CAS以後の最大30秒in-flightは変えない。R5 keyring、任意転送、新scheduler、実際のactor/channel/pinの仮値による有効化は追加しない。外部Keychainの現在性と全OS/DB復元の独立正本は別の所有者・運用受入を必要とする。

案件外の自動診断ERR-01〜07は本判断に含めない。2026-10-24に中央側ユーザーが追加実装を承認したため、別の契約・所有範囲で追跡する。
