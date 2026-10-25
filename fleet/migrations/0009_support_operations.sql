CREATE TABLE support_operations (
  tenant_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  installation_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  device_id TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  requester_issuer TEXT NOT NULL,
  requester_subject TEXT NOT NULL,
  approver_issuer TEXT,
  approver_subject TEXT,
  intent TEXT NOT NULL CHECK(json_valid(intent)),
  intent_hash TEXT NOT NULL,
  approval_id TEXT,
  approval_request_hash TEXT,
  approval_hash TEXT,
  approval TEXT CHECK(approval IS NULL OR json_valid(approval)),
  payload TEXT CHECK(payload IS NULL OR json_valid(payload)),
  payload_hash TEXT,
  envelope TEXT CHECK(envelope IS NULL OR json_valid(envelope)),
  state TEXT NOT NULL CHECK(state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','succeeded','failed','unknown','canceled','expired','denied')),
  receipt_id TEXT,
  admission_id TEXT,
  owner_generation TEXT,
  grant_request_id TEXT,
  grant_id TEXT,
  grant_envelope TEXT CHECK(grant_envelope IS NULL OR json_valid(grant_envelope)),
  grant_expires_at INTEGER,
  state_revision INTEGER NOT NULL DEFAULT 0 CHECK(state_revision>=0),
  observed_at INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(tenant_id,operation_id),
  UNIQUE(tenant_id,approval_id),
  UNIQUE(tenant_id,device_id,receipt_id),
  FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
  FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE UNIQUE INDEX support_one_unresolved_device ON support_operations(tenant_id,device_id)
 WHERE state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown');
CREATE INDEX support_operation_case ON support_operations(tenant_id,case_id,created_at);
CREATE TRIGGER support_case_invalidates_unconsumed AFTER UPDATE OF state,case_epoch ON support_cases
 WHEN NEW.state!='open' OR NEW.case_epoch!=OLD.case_epoch
 BEGIN
  UPDATE support_operations SET state=CASE WHEN NEW.state='expired' THEN 'expired' ELSE 'canceled' END,updated_at=unixepoch()*1000
   WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id AND grant_id IS NULL AND state IN ('proposed','approved','queued','locally_admitted');
 END;
CREATE TABLE support_device_requests (
  tenant_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('poll','admit','grant','report')),
  body_hash TEXT NOT NULL,
  operation_id TEXT,
  response TEXT NOT NULL CHECK(json_valid(response)),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(tenant_id,device_id,request_id),
  FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
  FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TABLE support_diagnostic_results (
  tenant_id TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  diagnostic_id TEXT NOT NULL,
  result_hash TEXT NOT NULL,
  result TEXT CHECK(result IS NULL OR json_valid(result)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY(tenant_id,operation_id),
  FOREIGN KEY(tenant_id,operation_id) REFERENCES support_operations(tenant_id,operation_id)
);
