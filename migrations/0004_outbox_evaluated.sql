-- queue経由で処理済みのoutbox行を'evaluated'へ遷移できるようにCHECKを広げる。
-- SQLiteはCHECKをALTERできないため、テーブルを作り直す。
CREATE TABLE telemetry_outbox_v2 (
  source TEXT NOT NULL,
  event_id TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending', 'sent', 'evaluated')),
  PRIMARY KEY(source, event_id),
  FOREIGN KEY(source, event_id) REFERENCES events(source, event_id)
);
INSERT INTO telemetry_outbox_v2 SELECT source, event_id, state FROM telemetry_outbox;
DROP TABLE telemetry_outbox;
ALTER TABLE telemetry_outbox_v2 RENAME TO telemetry_outbox;
