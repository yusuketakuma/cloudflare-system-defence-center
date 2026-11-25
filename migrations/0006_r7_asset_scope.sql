-- R7: scope every lease to tenant/asset/environment/list/IP and register independent asset executors.
PRAGMA foreign_keys = OFF;

CREATE TABLE leases_r7 (
  tenant_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  route_class TEXT NOT NULL CHECK(route_class IN ('browser')),
  ip TEXT NOT NULL,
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
  updated_at INTEGER NOT NULL,
  remove_requested INTEGER NOT NULL DEFAULT 0 CHECK(remove_requested IN (0,1)),
  absence_proof TEXT,
  PRIMARY KEY(tenant_id, asset_id, environment, list_id, ip)
);
INSERT INTO leases_r7
SELECT 'legacy','legacy','legacy','browser',ip,lease_id,source,account_id,list_id,policy_epoch,state,
  expires_at,action_expires_at,owner_comment,claim_token,owned_observed,add_terminal,last_code,updated_at,
  remove_requested,absence_proof
FROM leases;
CREATE TABLE mutation_receipts_preservation AS SELECT * FROM mutation_receipts;
DROP TABLE mutation_receipts;
DROP TABLE leases;
ALTER TABLE leases_r7 RENAME TO leases;
CREATE INDEX leases_sweep ON leases(state, expires_at);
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
INSERT INTO mutation_receipts SELECT * FROM mutation_receipts_preservation;
DROP TABLE mutation_receipts_preservation;
CREATE UNIQUE INDEX one_add_intent ON mutation_receipts(lease_id) WHERE kind = 'ADD';
CREATE INDEX mutation_poll ON mutation_receipts(lease_id, kind, state);

ALTER TABLE events ADD COLUMN tenant_id TEXT;
ALTER TABLE events ADD COLUMN asset_id TEXT;
ALTER TABLE events ADD COLUMN environment TEXT;
ALTER TABLE events ADD COLUMN route_class TEXT;

CREATE TABLE waf_assets (
  asset_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  host TEXT NOT NULL,
  source TEXT NOT NULL,
  account_id TEXT NOT NULL,
  list_id TEXT NOT NULL,
  route_class TEXT NOT NULL DEFAULT 'browser' CHECK(route_class IN ('browser')),
  mode TEXT NOT NULL CHECK(mode IN ('observe','pilot','enforce','stopped','false_positive')),
  policy_epoch INTEGER NOT NULL CHECK(policy_epoch > 0),
  max_active INTEGER NOT NULL DEFAULT 5 CHECK(max_active BETWEEN 1 AND 5),
  max_daily INTEGER NOT NULL DEFAULT 5 CHECK(max_daily BETWEEN 1 AND 5),
  normal_login_count INTEGER NOT NULL DEFAULT 0 CHECK(normal_login_count >= 0),
  observation_started_at INTEGER NOT NULL,
  pilot_enabled_at INTEGER,
  false_positive INTEGER NOT NULL DEFAULT 0 CHECK(false_positive IN (0,1)),
  false_positive_reason TEXT,
  reenable_conditions TEXT,
  business_operation_confirmed_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(tenant_id, asset_id, environment, list_id)
);

CREATE TRIGGER waf_auth_success_count AFTER INSERT ON events
WHEN NEW.kind='auth_success' AND NEW.asset_id IS NOT NULL
BEGIN
  UPDATE waf_assets SET normal_login_count=normal_login_count+1,updated_at=NEW.received_at
  WHERE asset_id=NEW.asset_id AND tenant_id=NEW.tenant_id AND environment=NEW.environment
    AND source=NEW.source AND route_class='browser' AND mode='observe' AND false_positive=0;
END;

PRAGMA foreign_keys = ON;
