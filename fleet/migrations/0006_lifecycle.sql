CREATE TABLE tenant_stops (
 tenant_id TEXT NOT NULL, stop_id TEXT NOT NULL, payload_hash TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 issuer TEXT NOT NULL, subject TEXT NOT NULL, reason_code TEXT NOT NULL CHECK(reason_code IN ('CONSENT_WITHDRAWN','SERVICE_TERMINATED')),
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), realm_epoch TEXT NOT NULL,
 return_delete_ref TEXT, delete_after INTEGER, release_request_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('stopping','retention','deleted')),
 created_at INTEGER NOT NULL, released_at INTEGER, destroyed_at INTEGER,
 CHECK(return_delete_ref IS NULL AND delete_after IS NULL OR return_delete_ref IS NOT NULL AND delete_after IS NOT NULL),
 PRIMARY KEY(tenant_id,stop_id), UNIQUE(tenant_id,release_request_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment)
);
CREATE TABLE tenant_release_requests (
 tenant_id TEXT NOT NULL, request_id TEXT NOT NULL, stop_id TEXT NOT NULL, request_hash TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, policy_epoch INTEGER NOT NULL, realm_epoch TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','dispatching','unknown','confirmed_absent')),
 mode TEXT NOT NULL CHECK(mode IN ('active','reconcile_only')),
 provider_receipt TEXT, proof_hash TEXT, dispatch_started_at INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,request_id), UNIQUE(tenant_id,stop_id),
 FOREIGN KEY(tenant_id,stop_id) REFERENCES tenant_stops(tenant_id,stop_id)
);
CREATE INDEX tenant_release_pending ON tenant_release_requests(tenant_id,state,updated_at);
CREATE TABLE realm_restore_receipts (
 approval_id TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, expected_epoch TEXT NOT NULL, new_epoch TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state='quarantined'), created_at INTEGER NOT NULL
);
CREATE TABLE global_request_limits (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 day_limit INTEGER NOT NULL CHECK(typeof(day_limit)='integer' AND day_limit>0),
 month_limit INTEGER NOT NULL CHECK(typeof(month_limit)='integer' AND month_limit>0)
);
CREATE TABLE global_admission_usage (
 bucket TEXT PRIMARY KEY, count INTEGER NOT NULL CHECK(typeof(count)='integer' AND count>=0)
);
