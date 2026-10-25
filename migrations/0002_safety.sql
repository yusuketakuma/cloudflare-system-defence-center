ALTER TABLE events ADD COLUMN body_hash TEXT;
CREATE TABLE ingest_nonces (
  source TEXT NOT NULL,
  nonce TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY(source, nonce)
);
CREATE TABLE safety_policy (
  singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
  mode TEXT NOT NULL CHECK(mode IN ('observe', 'enforce')),
  epoch INTEGER NOT NULL CHECK(epoch > 0),
  max_active INTEGER NOT NULL CHECK(max_active BETWEEN 1 AND 100),
  max_daily INTEGER NOT NULL CHECK(max_daily BETWEEN 1 AND 1000)
);
INSERT INTO safety_policy VALUES (1, 'observe', 1, 5, 5);
CREATE TABLE source_permissions (
  source TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  list_id TEXT NOT NULL,
  allowed INTEGER NOT NULL CHECK(allowed IN (0, 1))
);
CREATE TABLE mutation_receipts (
  mutation_id TEXT PRIMARY KEY,
  lease_id TEXT NOT NULL REFERENCES leases(lease_id),
  kind TEXT NOT NULL CHECK(kind IN ('ADD', 'DELETE')),
  state TEXT NOT NULL CHECK(state IN ('dispatching', 'submitted', 'completed', 'failed', 'outcome_unknown', 'not_sent')),
  provider_operation_id TEXT,
  item_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX one_add_intent ON mutation_receipts(lease_id) WHERE kind = 'ADD';
CREATE INDEX mutation_poll ON mutation_receipts(lease_id, kind, state);
