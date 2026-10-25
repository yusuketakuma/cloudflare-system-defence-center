PRAGMA foreign_keys=ON;
CREATE TABLE tenants (tenant_id TEXT PRIMARY KEY CHECK(tenant_id='self'));
CREATE TABLE installations (
 tenant_id TEXT NOT NULL, installation_id TEXT NOT NULL CHECK(installation_id='self'),
 environment TEXT NOT NULL, display_name TEXT NOT NULL,
 PRIMARY KEY(tenant_id,installation_id), UNIQUE(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
CREATE TABLE devices (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 alias TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','active','suspended','revoked')),
 policy_epoch INTEGER NOT NULL DEFAULT 1, highest_sequence INTEGER NOT NULL DEFAULT 0,
 last_event_id TEXT, last_body_hash TEXT, last_contact_at INTEGER, last_observed_at INTEGER, snapshot TEXT,
 created_at INTEGER NOT NULL, PRIMARY KEY(tenant_id,device_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment)
);
CREATE UNIQUE INDEX one_active_device ON devices(tenant_id) WHERE state='active';
CREATE TABLE device_credentials (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, key_id TEXT NOT NULL,
 generation INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','prepared','active','retiring','revoked')),
 ciphertext TEXT NOT NULL, kek_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
 created_at INTEGER NOT NULL, expires_at INTEGER, rotation_id TEXT, previous_key_id TEXT,
 PRIMARY KEY(tenant_id,device_id,key_id), UNIQUE(tenant_id,device_id,generation),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE UNIQUE INDEX one_active_key ON device_credentials(tenant_id,device_id) WHERE status='active';
CREATE UNIQUE INDEX one_prepared_key ON device_credentials(tenant_id,device_id) WHERE status='prepared';
CREATE UNIQUE INDEX rotation_identity ON device_credentials(tenant_id,device_id,rotation_id) WHERE rotation_id IS NOT NULL;
CREATE TABLE enrollments (
 tenant_id TEXT NOT NULL, enrollment_id TEXT NOT NULL, installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 alias TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, issued_at INTEGER NOT NULL, token_expires_at INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('issued','claimed','admin_approved','active','expired','rejected')),
 claim_id TEXT, device_id TEXT, key_id TEXT, fingerprint TEXT, pending_expires_at INTEGER, consent_revision TEXT NOT NULL,
 PRIMARY KEY(tenant_id,enrollment_id), UNIQUE(tenant_id,claim_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id)
);
CREATE TABLE admin_memberships (
 tenant_id TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role='operator_owner'), active INTEGER NOT NULL CHECK(active IN (0,1)),
 PRIMARY KEY(tenant_id,issuer,subject), FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
CREATE TABLE request_commits (
 tenant_id TEXT NOT NULL, request_id TEXT NOT NULL, result TEXT NOT NULL, created_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,request_id), FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
CREATE TABLE nonces (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, nonce TEXT NOT NULL, request_hash TEXT NOT NULL, expires_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,device_id,nonce), FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TABLE ingest_receipts (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, event_id TEXT NOT NULL, sequence INTEGER NOT NULL,
 body_hash TEXT NOT NULL, received_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,device_id,event_id), FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TABLE audit_events (
 tenant_id TEXT NOT NULL, audit_id TEXT NOT NULL, actor_kind TEXT NOT NULL, actor_id TEXT NOT NULL,
 action TEXT NOT NULL, resource_id TEXT NOT NULL, epoch INTEGER, result TEXT NOT NULL, created_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,audit_id), FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
CREATE INDEX receipt_expiry ON ingest_receipts(tenant_id,expires_at);
CREATE INDEX nonce_expiry ON nonces(tenant_id,expires_at);
CREATE INDEX audit_time ON audit_events(tenant_id,created_at);
