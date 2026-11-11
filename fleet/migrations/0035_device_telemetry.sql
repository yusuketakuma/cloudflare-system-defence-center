-- 端末テレメトリ: Mac側が送信を許可した固定項目(ハードウェア分類・稼働状態・正規化ログ)を
-- 端末単位で保持する。個人情報・秘密・path・ホスト名・シリアル値・MACアドレスは契約で除外し、
-- 本文は受信から最長7日・端末ごと最新200件までに制限する。contracts/telemetry/v1/ が正本。
CREATE TABLE device_telemetry_reports (
 tenant_id TEXT NOT NULL,
 device_id TEXT NOT NULL,
 report_id TEXT NOT NULL,
 sequence INTEGER NOT NULL,
 observed_at INTEGER NOT NULL,
 received_at INTEGER NOT NULL,
 body_hash TEXT NOT NULL,
 sections TEXT NOT NULL,
 PRIMARY KEY(tenant_id,device_id,report_id)
);
CREATE INDEX device_telemetry_reports_device ON device_telemetry_reports(tenant_id,device_id,received_at DESC);
