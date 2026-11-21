-- New, spec-derived baseline; this is not a recovered historical migration.
PRAGMA foreign_keys = ON;
CREATE TABLE events (
  source TEXT NOT NULL,
  event_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('auth_failure', 'auth_success')),
  ip TEXT NOT NULL,
  subject_hash TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY(source, event_id)
);
CREATE INDEX events_window ON events(source, ip, received_at, kind);
CREATE TABLE telemetry_outbox (
  source TEXT NOT NULL,
  event_id TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending', 'sent', 'evaluated')),
  PRIMARY KEY(source, event_id),
  FOREIGN KEY(source, event_id) REFERENCES events(source, event_id)
);
CREATE TABLE leases (
  ip TEXT PRIMARY KEY,
  lease_id TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL,
  account_id TEXT NOT NULL,
  list_id TEXT NOT NULL,
  policy_epoch INTEGER NOT NULL,
  state TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  action_expires_at INTEGER NOT NULL,
  owner_comment TEXT,
  claim_token TEXT,
  owned_observed INTEGER NOT NULL DEFAULT 0,
  add_terminal INTEGER NOT NULL DEFAULT 0,
  last_code TEXT,
  updated_at INTEGER NOT NULL
);
CREATE INDEX leases_sweep ON leases(state, expires_at);
CREATE TABLE audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  policy_epoch INTEGER,
  result TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
