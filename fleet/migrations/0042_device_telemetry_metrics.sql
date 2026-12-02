-- 端末telemetryの固定値だけを正規化した分析用fact表。
-- 生report(7日)より長く傾向を見るため90日保持するが、自由文・path・患者情報・job payloadは持たない。
CREATE TABLE device_telemetry_metrics (
 tenant_id TEXT NOT NULL,
 device_id TEXT NOT NULL,
 report_id TEXT NOT NULL,
 sequence INTEGER NOT NULL,
 bucket_start INTEGER NOT NULL,
 observed_at INTEGER NOT NULL,
 received_at INTEGER NOT NULL,
 errors_total INTEGER,
 error_sources TEXT,
 disk_free_mb INTEGER,
 ledger_bytes INTEGER,
 ledger_free_bytes INTEGER,
 ledger_wal_bytes INTEGER,
 snapshot_age_s INTEGER,
 manual_backup_bytes INTEGER,
 semantic_pending INTEGER,
 semantic_oldest_age_seconds INTEGER,
 extract_qc_pending INTEGER,
 extract_qc_oldest_age_seconds INTEGER,
 notification_pending_cards INTEGER,
 notification_oldest_pending_age_seconds INTEGER,
 notification_queued_renders INTEGER,
 notification_unknown_renders INTEGER,
 notification_unsettled_attempts INTEGER,
 runtime_mode TEXT CHECK(runtime_mode IS NULL OR runtime_mode IN ('hermes','standalone')),
 installed_commit TEXT,
 loaded_commit TEXT,
 python_version TEXT,
 macos_version TEXT,
 health_overall TEXT CHECK(health_overall IS NULL OR health_overall IN ('ok','degraded','failed','unknown')),
 run_status TEXT CHECK(run_status IS NULL OR run_status IN ('ok','partial','failed','session_expired','unknown')),
 backup_state TEXT,
 last_ok_age_seconds INTEGER,
 PRIMARY KEY(tenant_id,device_id,report_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE INDEX device_telemetry_metrics_fleet ON device_telemetry_metrics(tenant_id,bucket_start);
CREATE INDEX device_telemetry_metrics_device_time ON device_telemetry_metrics(tenant_id,device_id,observed_at DESC);

-- telemetry送信を開始した事实だけは保持し、metrics保持期限後も欠損通知と最新report特定を正しく行う。
CREATE TABLE device_telemetry_activity (
 tenant_id TEXT NOT NULL,
 device_id TEXT NOT NULL,
 first_received_at INTEGER NOT NULL,
 last_received_at INTEGER NOT NULL,
 last_report_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,device_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
