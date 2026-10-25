-- ERR-01..07 fixed diagnostic events; independent of 0014 and of every support/R1 table shape.
-- Content is removed after 7 days; ID/hash/epoch/result tombstones remain for 180 days so a reused ID is still 409.
CREATE TABLE diagnostic_event_consents (
 tenant_id TEXT NOT NULL, consent_id TEXT NOT NULL, device_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 consent_epoch INTEGER NOT NULL CHECK(consent_epoch>=1),
 consent_revision TEXT NOT NULL CHECK(consent_revision='sdc-diagnostic-events-consent-v1'),
 device_epoch INTEGER NOT NULL CHECK(device_epoch>=1), policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), realm_epoch TEXT NOT NULL,
 granted_by TEXT NOT NULL CHECK(length(granted_by)=64 AND granted_by NOT GLOB '*[^0-9a-f]*'),
 granter_issuer TEXT NOT NULL, granter_subject TEXT NOT NULL,
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
 created_at INTEGER NOT NULL, not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 revoked_at INTEGER, revocation_id TEXT,
 revocation_hash TEXT CHECK(revocation_hash IS NULL OR (length(revocation_hash)=64 AND revocation_hash NOT GLOB '*[^0-9a-f]*')),
 revoked_by TEXT CHECK(revoked_by IS NULL OR (length(revoked_by)=64 AND revoked_by NOT GLOB '*[^0-9a-f]*')),
 CHECK(expires_at>not_before AND expires_at<=not_before+7776000000),
 CHECK((revoked_at IS NULL)=(revoked_by IS NULL)),
 PRIMARY KEY(tenant_id,consent_id), UNIQUE(tenant_id,device_id,consent_epoch), UNIQUE(tenant_id,revocation_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,granter_issuer,granter_subject) REFERENCES admin_memberships(tenant_id,issuer,subject)
);
CREATE UNIQUE INDEX diagnostic_event_open_consent ON diagnostic_event_consents(tenant_id,device_id) WHERE revoked_at IS NULL;
CREATE TABLE diagnostic_batches (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, batch_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, key_id TEXT NOT NULL,
 consent_epoch INTEGER NOT NULL CHECK(consent_epoch>=1),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 event_count INTEGER NOT NULL CHECK(event_count BETWEEN 1 AND 64),
 dropped_events INTEGER NOT NULL CHECK(dropped_events BETWEEN 0 AND 1000000), partial INTEGER NOT NULL CHECK(partial IN (0,1)),
 content_state TEXT NOT NULL CHECK(content_state IN ('stored','expired','deleted')),
 accepted_at INTEGER NOT NULL, content_expires_at INTEGER NOT NULL CHECK(content_expires_at=accepted_at+604800000),
 expires_at INTEGER NOT NULL CHECK(expires_at=accepted_at+15552000000),
 PRIMARY KEY(tenant_id,device_id,batch_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE INDEX diagnostic_batch_expiry ON diagnostic_batches(tenant_id,expires_at);
CREATE INDEX diagnostic_batch_content ON diagnostic_batches(tenant_id,content_state,content_expires_at);
CREATE TABLE diagnostic_events (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, batch_id TEXT NOT NULL, ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 0 AND 63),
 component TEXT NOT NULL CHECK(component IN ('runtime','scheduler','notification','connectivity','update','storage','config','connector')),
 stage TEXT NOT NULL CHECK(stage IN ('startup','run','send','receive','apply','verify','shutdown','unknown')),
 code TEXT NOT NULL CHECK(code IN ('TIMEOUT','UNAVAILABLE','REJECTED','INVALID_STATE','RESOURCE_LIMIT','PERMISSION_DENIED','CONFLICT','INTEGRITY_FAILURE','CRASH','UNKNOWN')),
 severity TEXT NOT NULL CHECK(severity IN ('info','warning','error','critical')),
 bucket_start INTEGER NOT NULL CHECK(bucket_start>=0 AND bucket_start%600000=0), count INTEGER NOT NULL CHECK(count BETWEEN 1 AND 100000),
 expires_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,device_id,batch_id,ordinal),
 FOREIGN KEY(tenant_id,device_id,batch_id) REFERENCES diagnostic_batches(tenant_id,device_id,batch_id)
);
CREATE INDEX diagnostic_event_read ON diagnostic_events(tenant_id,device_id,bucket_start);
CREATE INDEX diagnostic_event_expiry ON diagnostic_events(tenant_id,expires_at);
CREATE TABLE diagnostic_artifact_approvals (
 tenant_id TEXT NOT NULL, approval_id TEXT NOT NULL, artifact_id TEXT NOT NULL, case_id TEXT NOT NULL, device_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 case_epoch INTEGER NOT NULL CHECK(case_epoch>=1), local_consent_epoch INTEGER NOT NULL CHECK(local_consent_epoch>=1),
 artifact_kind TEXT NOT NULL CHECK(artifact_kind='sdc.diagnostics.case-artifact.v1'),
 artifact_sha256 TEXT NOT NULL CHECK(length(artifact_sha256)=64 AND artifact_sha256 NOT GLOB '*[^0-9a-f]*'),
 artifact_size INTEGER NOT NULL CHECK(artifact_size BETWEEN 2 AND 16384),
 approved_by TEXT NOT NULL CHECK(length(approved_by)=64 AND approved_by NOT GLOB '*[^0-9a-f]*'),
 approver_issuer TEXT NOT NULL, approver_subject TEXT NOT NULL,
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at AND expires_at<=created_at+1800000),
 consumed_at INTEGER, revoked_at INTEGER,
 PRIMARY KEY(tenant_id,approval_id), UNIQUE(tenant_id,artifact_id),
 FOREIGN KEY(tenant_id,case_id,installation_id,environment,device_id) REFERENCES support_cases(tenant_id,case_id,installation_id,environment,device_id),
 FOREIGN KEY(tenant_id,approver_issuer,approver_subject) REFERENCES admin_memberships(tenant_id,issuer,subject)
);
CREATE TABLE diagnostic_case_artifacts (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, artifact_id TEXT NOT NULL, approval_id TEXT NOT NULL, case_id TEXT NOT NULL,
 case_epoch INTEGER NOT NULL CHECK(case_epoch>=1), local_consent_epoch INTEGER NOT NULL CHECK(local_consent_epoch>=1), key_id TEXT NOT NULL,
 artifact_sha256 TEXT NOT NULL CHECK(length(artifact_sha256)=64 AND artifact_sha256 NOT GLOB '*[^0-9a-f]*'),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 artifact TEXT CHECK(artifact IS NULL OR (json_valid(artifact) AND length(artifact)<=16384)),
 content_state TEXT NOT NULL CHECK(content_state IN ('stored','expired','deleted') AND (content_state='stored')=(artifact IS NOT NULL)),
 accepted_at INTEGER NOT NULL, content_expires_at INTEGER NOT NULL CHECK(content_expires_at>accepted_at AND content_expires_at<=accepted_at+604800000),
 expires_at INTEGER NOT NULL CHECK(expires_at=accepted_at+15552000000),
 PRIMARY KEY(tenant_id,device_id,artifact_id), UNIQUE(tenant_id,approval_id),
 FOREIGN KEY(tenant_id,approval_id) REFERENCES diagnostic_artifact_approvals(tenant_id,approval_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE INDEX diagnostic_artifact_case ON diagnostic_case_artifacts(tenant_id,case_id);
CREATE INDEX diagnostic_artifact_content ON diagnostic_case_artifacts(tenant_id,content_state,content_expires_at);
CREATE TABLE diagnostic_deletions (
 tenant_id TEXT NOT NULL, deletion_id TEXT NOT NULL, device_id TEXT NOT NULL, installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
 deleted_by TEXT NOT NULL CHECK(length(deleted_by)=64 AND deleted_by NOT GLOB '*[^0-9a-f]*'),
 deleted_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at=deleted_at+15552000000),
 PRIMARY KEY(tenant_id,deletion_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TRIGGER diagnostic_deletions_no_update BEFORE UPDATE ON diagnostic_deletions BEGIN SELECT RAISE(ABORT,'DIAGNOSTIC_IMMUTABLE'); END;
CREATE INDEX diagnostic_deletion_expiry ON diagnostic_deletions(tenant_id,expires_at);
