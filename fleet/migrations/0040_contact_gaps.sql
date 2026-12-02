-- 接続の途切れ: heartbeatを受理したとき、直前の受理から15分を超えて空いていた区間を1行で残す。
-- 開始は直前の受理時刻、終了は今回の受理時刻で、どちらもサーバー時刻。進行中の途切れは保存せず
-- devices.last_contact_at から求める。保持はheartbeat由来の記録（heartbeat_transitions）と同じ日数。
CREATE TABLE contact_gaps (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, gap_id TEXT NOT NULL,
 started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL,
 CHECK(ended_at>started_at),
 PRIMARY KEY(tenant_id,device_id,gap_id), UNIQUE(tenant_id,device_id,started_at),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE INDEX contact_gaps_retention ON contact_gaps(tenant_id,ended_at);
