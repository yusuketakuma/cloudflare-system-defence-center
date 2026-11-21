-- 監査hash chain・署名digest・独立beacon受信の永続化。
ALTER TABLE audit_events ADD COLUMN entry_hash TEXT;
CREATE TABLE audit_chain_state (
  tenant_id TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL CHECK(typeof(last_seq)='integer' AND last_seq>=0),
  head_hash TEXT,
  last_rowid INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0)
);
CREATE TABLE audit_digests (
  tenant_id TEXT NOT NULL, digest_id TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK(seq>=1), head_hash TEXT NOT NULL,
  payload TEXT NOT NULL, signature TEXT,
  created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
  PRIMARY KEY(tenant_id,digest_id)
);
-- 中央障害の独立sink: 固定レコードを最小認証で受け付けるbeaconの保存先。
CREATE TABLE platform_beacon (
  component TEXT NOT NULL, code TEXT NOT NULL, bucket_start INTEGER NOT NULL CHECK(bucket_start>=0),
  body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
  received_at INTEGER NOT NULL CHECK(typeof(received_at)='integer' AND received_at>=0),
  PRIMARY KEY(component,code,bucket_start)
);
