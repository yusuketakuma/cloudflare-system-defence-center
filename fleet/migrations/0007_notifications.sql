CREATE TABLE notification_targets (
 tenant_id TEXT NOT NULL CHECK(tenant_id!='self'), target_id TEXT NOT NULL CHECK(length(target_id) BETWEEN 1 AND 128),
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, device_id TEXT,
 notification_ref TEXT NOT NULL CHECK(length(notification_ref) BETWEEN 1 AND 128),
 alternate_ref TEXT NOT NULL CHECK(length(alternate_ref) BETWEEN 1 AND 128),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 PRIMARY KEY(tenant_id,target_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TABLE notification_policies (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, target_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 actor_issuer TEXT NOT NULL, actor_subject TEXT NOT NULL,
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), device_epoch INTEGER NOT NULL CHECK(device_epoch>=1),
 realm_epoch TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>=1),
 consent_revision TEXT NOT NULL CHECK(consent_revision='sdc-notification-v1'),
 notification_ref TEXT NOT NULL, alternate_ref TEXT NOT NULL,
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 scan_cursor TEXT NOT NULL DEFAULT '', scanned_at INTEGER NOT NULL DEFAULT 0,
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,device_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id),
 FOREIGN KEY(tenant_id,target_id) REFERENCES notification_targets(tenant_id,target_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,actor_issuer,actor_subject) REFERENCES admin_memberships(tenant_id,issuer,subject)
);
CREATE INDEX notification_policy_scan ON notification_policies(tenant_id,installation_id,environment,scanned_at,device_id);
CREATE TABLE notification_outbox (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, notice_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, target_id TEXT NOT NULL,
 policy_revision INTEGER NOT NULL CHECK(policy_revision>=1), policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), realm_epoch TEXT NOT NULL,
 finding_id TEXT NOT NULL CHECK(length(finding_id)=64 AND finding_id NOT GLOB '*[^0-9a-f]*'),
 state_generation TEXT NOT NULL CHECK(length(state_generation)=64 AND state_generation NOT GLOB '*[^0-9a-f]*'),
 reminder INTEGER NOT NULL CHECK(reminder BETWEEN 1 AND 3),
 payload TEXT NOT NULL, payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
 state TEXT NOT NULL CHECK(state IN ('pending','dispatching','accepted','failed','unknown','canceled')),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 3),
 inspections INTEGER NOT NULL DEFAULT 0 CHECK(inspections>=0), retryable INTEGER NOT NULL DEFAULT 0 CHECK(retryable IN (0,1)),
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_attempt_at INTEGER, accepted_at INTEGER,
 checked_at INTEGER NOT NULL DEFAULT 0, next_due INTEGER NOT NULL DEFAULT 0,
 last_code TEXT NOT NULL CHECK(last_code IN ('DELIVERY_PENDING','DELIVERY_UNAVAILABLE','DELIVERY_QUOTA_BLOCKED','DELIVERY_ACCEPTED','DELIVERY_FAILED','DELIVERY_RETRY_PENDING','DELIVERY_UNKNOWN','DELIVERY_CANCELED','DELIVERY_INVALID_NOTICE','DELIVERY_STALE_FINDING')),
 receipt_id TEXT,
 PRIMARY KEY(tenant_id,notice_id), UNIQUE(tenant_id,device_id,finding_id,state_generation,reminder),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id),
 FOREIGN KEY(tenant_id,target_id) REFERENCES notification_targets(tenant_id,target_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment)
);
CREATE INDEX notification_generation ON notification_outbox(tenant_id,device_id,finding_id,state_generation,created_at);
CREATE INDEX notification_pending ON notification_outbox(tenant_id,installation_id,environment,state,next_due,checked_at,notice_id);
