-- C4 materials: ReleaseAcceptanceの中央保管。受入票はcommit外の署名文書で
-- target SHAへ束縛され、登録後は不変(UPDATE/DELETE禁止)。envelope_rawは
-- mcs-release-acceptance-v3 purposeの中央署名、actor_refは登録者の実認証由来。
CREATE TABLE mcs_auto_acceptances (
  acceptance_id TEXT PRIMARY KEY CHECK(length(acceptance_id)=36),
  acceptance_sha256 TEXT NOT NULL CHECK(length(acceptance_sha256)=64 AND acceptance_sha256 NOT GLOB '*[^0-9a-f]*'),
  source_commit TEXT NOT NULL CHECK(length(source_commit)=40 AND source_commit NOT GLOB '*[^0-9a-f]*'),
  tag TEXT NOT NULL CHECK(length(tag)<=64),
  request_id TEXT NOT NULL CHECK(length(request_id)<=128),
  acceptance_raw TEXT NOT NULL CHECK(json_valid(acceptance_raw) AND length(CAST(acceptance_raw AS BLOB))<=65536),
  envelope_raw TEXT NOT NULL CHECK(json_valid(envelope_raw) AND length(CAST(envelope_raw AS BLOB))<=65536),
  actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
  created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0)
);
CREATE TRIGGER mcs_auto_acceptances_no_update BEFORE UPDATE ON mcs_auto_acceptances BEGIN SELECT RAISE(ABORT,'ACCEPTANCE_IMMUTABLE'); END;
CREATE TRIGGER mcs_auto_acceptances_no_delete BEFORE DELETE ON mcs_auto_acceptances BEGIN SELECT RAISE(ABORT,'ACCEPTANCE_IMMUTABLE'); END;
CREATE INDEX mcs_auto_acceptances_source ON mcs_auto_acceptances(source_commit,tag);
