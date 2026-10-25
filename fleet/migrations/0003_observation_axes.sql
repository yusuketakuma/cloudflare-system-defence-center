ALTER TABLE devices ADD COLUMN last_reported_at INTEGER;
ALTER TABLE devices ADD COLUMN last_clock_status TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE devices ADD COLUMN observation_status TEXT NOT NULL DEFAULT 'unknown';
