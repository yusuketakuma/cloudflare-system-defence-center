-- Observation only: no relation to the R0 event outbox, IP lists, leases or device credentials.
CREATE TABLE web_assets (
 tenant_id TEXT NOT NULL, asset_id TEXT NOT NULL UNIQUE, installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 app_id TEXT NOT NULL, boundary_id TEXT NOT NULL, host TEXT NOT NULL,
 deployment_sha256 TEXT NOT NULL CHECK(length(deployment_sha256)=64 AND deployment_sha256 NOT GLOB '*[^0-9a-f]*'),
 state TEXT NOT NULL CHECK(state IN ('draft','active','suspended','revoked')),
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), realm_epoch TEXT NOT NULL,
 not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 minute_limit INTEGER NOT NULL CHECK(minute_limit BETWEEN 1 AND 10000),
 day_limit INTEGER NOT NULL CHECK(day_limit BETWEEN 1 AND 1000000),
 request_minute_limit INTEGER NOT NULL CHECK(request_minute_limit BETWEEN 1 AND 10000),
 request_day_limit INTEGER NOT NULL CHECK(request_day_limit BETWEEN 1 AND 1000000),
 query_minute_limit INTEGER NOT NULL CHECK(query_minute_limit BETWEEN 1 AND 1000),
 retention_ms INTEGER NOT NULL CHECK(retention_ms BETWEEN 1 AND 2592000000),
 CHECK(expires_at>not_before AND not_before>=0 AND not_before%1000=0 AND expires_at%1000=0),
 CHECK(length(host) BETWEEN 1 AND 253 AND host NOT GLOB '*[^a-z0-9.-]*' AND instr(host,'..')=0),
 PRIMARY KEY(tenant_id,asset_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment)
);
CREATE TABLE web_producers (
 tenant_id TEXT NOT NULL, producer_id TEXT NOT NULL UNIQUE, asset_id TEXT NOT NULL,
 source_kind TEXT NOT NULL CHECK(source_kind IN ('application','access_edge')),
 max_coverage TEXT NOT NULL CHECK(max_coverage IN ('unknown','sampled','complete')),
 state TEXT NOT NULL CHECK(state IN ('active','revoked')),
 producer_epoch INTEGER NOT NULL CHECK(producer_epoch>=1), asset_policy_epoch INTEGER NOT NULL CHECK(asset_policy_epoch>=1),
 not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 CHECK(expires_at>not_before AND not_before>=0 AND not_before%1000=0 AND expires_at%1000=0),
 PRIMARY KEY(tenant_id,producer_id), FOREIGN KEY(tenant_id,asset_id) REFERENCES web_assets(tenant_id,asset_id)
);
CREATE TABLE web_credentials (
 tenant_id TEXT NOT NULL, producer_id TEXT NOT NULL, key_id TEXT NOT NULL UNIQUE,
 state TEXT NOT NULL CHECK(state IN ('active','revoked')),
 credential_epoch INTEGER NOT NULL CHECK(credential_epoch>=1), realm_epoch TEXT NOT NULL, keyring_revision TEXT NOT NULL,
 not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 CHECK(expires_at>not_before AND not_before>=0 AND not_before%1000=0 AND expires_at%1000=0),
 PRIMARY KEY(tenant_id,producer_id,key_id),
 FOREIGN KEY(tenant_id,producer_id) REFERENCES web_producers(tenant_id,producer_id)
);
CREATE TABLE web_asset_grants (
 tenant_id TEXT NOT NULL, grant_id TEXT NOT NULL, asset_id TEXT NOT NULL,
 issuer TEXT NOT NULL, subject TEXT NOT NULL, permission TEXT NOT NULL CHECK(permission='web.read'),
 realm_epoch TEXT NOT NULL, asset_policy_epoch INTEGER NOT NULL, tenant_policy_epoch INTEGER,
 not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER,
 CHECK(expires_at>not_before AND not_before>=0 AND not_before%1000=0 AND expires_at%1000=0),
 PRIMARY KEY(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,asset_id) REFERENCES web_assets(tenant_id,asset_id),
 FOREIGN KEY(tenant_id,issuer,subject) REFERENCES admin_memberships(tenant_id,issuer,subject)
);
CREATE TABLE web_nonces (
 tenant_id TEXT NOT NULL, producer_id TEXT NOT NULL, key_id TEXT NOT NULL, nonce TEXT NOT NULL,
 request_hash TEXT NOT NULL, expires_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,producer_id,key_id,nonce),
 FOREIGN KEY(tenant_id,producer_id) REFERENCES web_producers(tenant_id,producer_id)
);
CREATE TABLE web_observations (
 tenant_id TEXT NOT NULL, asset_id TEXT NOT NULL, producer_id TEXT NOT NULL, event_id TEXT NOT NULL,
 body_hash TEXT NOT NULL, receipt_id TEXT NOT NULL UNIQUE, ingest_request_id TEXT NOT NULL,
 source_kind TEXT NOT NULL CHECK(source_kind IN ('application','access_edge')),
 coverage TEXT NOT NULL CHECK(coverage IN ('unknown','sampled','complete')),
 observed_at INTEGER NOT NULL, received_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, payload TEXT,
 PRIMARY KEY(tenant_id,asset_id,producer_id,event_id),
 UNIQUE(tenant_id,asset_id,event_id),
 FOREIGN KEY(tenant_id,asset_id) REFERENCES web_assets(tenant_id,asset_id),
 FOREIGN KEY(tenant_id,producer_id) REFERENCES web_producers(tenant_id,producer_id)
);
CREATE INDEX web_observation_query ON web_observations(tenant_id,asset_id,received_at,event_id);
CREATE INDEX web_observation_expiry ON web_observations(tenant_id,asset_id,expires_at) WHERE payload IS NOT NULL;
CREATE TABLE web_admission_usage (
 tenant_id TEXT NOT NULL, asset_id TEXT NOT NULL, period TEXT NOT NULL CHECK(period IN ('minute','day','request_minute','request_day','query_minute')),
 bucket INTEGER NOT NULL, count INTEGER NOT NULL CHECK(count>=0), PRIMARY KEY(tenant_id,asset_id,period,bucket),
 FOREIGN KEY(tenant_id,asset_id) REFERENCES web_assets(tenant_id,asset_id)
);
CREATE TRIGGER web_observation_identity_immutable BEFORE UPDATE ON web_observations
WHEN NEW.tenant_id!=OLD.tenant_id OR NEW.asset_id!=OLD.asset_id OR NEW.producer_id!=OLD.producer_id OR NEW.event_id!=OLD.event_id
 OR NEW.body_hash!=OLD.body_hash OR NEW.receipt_id!=OLD.receipt_id OR NEW.ingest_request_id!=OLD.ingest_request_id
 OR NEW.source_kind!=OLD.source_kind OR NEW.coverage!=OLD.coverage OR NEW.observed_at!=OLD.observed_at
 OR NEW.received_at!=OLD.received_at OR NEW.expires_at!=OLD.expires_at
 OR (NEW.payload IS NOT NULL AND NEW.payload IS NOT OLD.payload)
BEGIN SELECT RAISE(ABORT,'WEB_OBSERVATION_IMMUTABLE'); END;
CREATE TRIGGER web_observation_tombstone BEFORE DELETE ON web_observations
BEGIN SELECT RAISE(ABORT,'WEB_TOMBSTONE_RETAINED'); END;
CREATE TRIGGER web_asset_identity BEFORE UPDATE ON web_assets
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.asset_id IS NOT OLD.asset_id OR NEW.installation_id IS NOT OLD.installation_id
 OR NEW.environment IS NOT OLD.environment OR NEW.app_id IS NOT OLD.app_id OR NEW.boundary_id IS NOT OLD.boundary_id OR NEW.host IS NOT OLD.host
 OR NEW.policy_epoch<OLD.policy_epoch OR (OLD.state='revoked' AND NEW.state!='revoked')
 OR (OLD.state='suspended' AND NEW.state='active' AND NEW.policy_epoch<=OLD.policy_epoch)
BEGIN SELECT RAISE(ABORT,'WEB_ASSET_IDENTITY'); END;
CREATE TRIGGER web_producer_identity BEFORE UPDATE ON web_producers
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.producer_id IS NOT OLD.producer_id OR NEW.asset_id IS NOT OLD.asset_id
 OR NEW.source_kind IS NOT OLD.source_kind OR NEW.producer_epoch<OLD.producer_epoch OR (OLD.state='revoked' AND NEW.state!='revoked')
BEGIN SELECT RAISE(ABORT,'WEB_PRODUCER_IDENTITY'); END;
CREATE TRIGGER web_credential_identity BEFORE UPDATE ON web_credentials
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.producer_id IS NOT OLD.producer_id OR NEW.key_id IS NOT OLD.key_id
 OR NEW.realm_epoch IS NOT OLD.realm_epoch OR NEW.keyring_revision IS NOT OLD.keyring_revision OR NEW.credential_epoch<OLD.credential_epoch
 OR (OLD.state='revoked' AND NEW.state!='revoked')
BEGIN SELECT RAISE(ABORT,'WEB_CREDENTIAL_IDENTITY'); END;
CREATE TRIGGER web_grant_identity BEFORE UPDATE ON web_asset_grants
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.grant_id IS NOT OLD.grant_id OR NEW.asset_id IS NOT OLD.asset_id
 OR NEW.issuer IS NOT OLD.issuer OR NEW.subject IS NOT OLD.subject OR NEW.permission IS NOT OLD.permission
 OR NEW.realm_epoch IS NOT OLD.realm_epoch OR NEW.asset_policy_epoch IS NOT OLD.asset_policy_epoch
 OR NEW.tenant_policy_epoch IS NOT OLD.tenant_policy_epoch
 OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
BEGIN SELECT RAISE(ABORT,'WEB_GRANT_IDENTITY'); END;
CREATE TRIGGER web_asset_tombstone BEFORE DELETE ON web_assets BEGIN SELECT RAISE(ABORT,'WEB_ASSET_RETAINED'); END;
CREATE TRIGGER web_producer_tombstone BEFORE DELETE ON web_producers BEGIN SELECT RAISE(ABORT,'WEB_PRODUCER_RETAINED'); END;
CREATE TRIGGER web_credential_tombstone BEFORE DELETE ON web_credentials BEGIN SELECT RAISE(ABORT,'WEB_CREDENTIAL_RETAINED'); END;
