CREATE TABLE support_cases (
 tenant_id TEXT NOT NULL, case_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, device_id TEXT NOT NULL,
 product TEXT NOT NULL CHECK(product='hermes-mcs'),
 purpose_code TEXT NOT NULL CHECK(purpose_code IN ('NOTIFICATION_FAILURE','PROCESS_STALL','CONFIG_MISMATCH','UPDATE_FAILURE','HEALTH_CHECK')),
 state TEXT NOT NULL CHECK(state IN ('open','closed','canceled','expired')),
 case_epoch INTEGER NOT NULL CHECK(case_epoch>=1), policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), device_epoch INTEGER NOT NULL CHECK(device_epoch>=1),
 realm_epoch TEXT NOT NULL, created_by TEXT NOT NULL CHECK(length(created_by)=64 AND created_by NOT GLOB '*[^0-9a-f]*'),
 creator_issuer TEXT NOT NULL, creator_subject TEXT NOT NULL,
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, content_expires_at INTEGER NOT NULL,
 closed_at INTEGER, customer_confirmed INTEGER NOT NULL DEFAULT 0 CHECK(customer_confirmed IN (0,1)),
 CHECK(expires_at>=created_at AND (state!='open' OR expires_at>created_at) AND content_expires_at>created_at),
 PRIMARY KEY(tenant_id,case_id), UNIQUE(tenant_id,case_id,installation_id,environment,device_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id),
 FOREIGN KEY(tenant_id,creator_issuer,creator_subject) REFERENCES admin_memberships(tenant_id,issuer,subject)
);
CREATE INDEX support_case_scope ON support_cases(tenant_id,installation_id,environment,device_id,state,expires_at);
CREATE TABLE support_case_consents (
 tenant_id TEXT NOT NULL, consent_id TEXT NOT NULL, case_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, device_id TEXT NOT NULL,
 case_epoch INTEGER NOT NULL CHECK(case_epoch>=1), policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), realm_epoch TEXT NOT NULL,
 consent_revision TEXT NOT NULL CHECK(consent_revision='sdc-support-consent-v1'), diagnostic_ids TEXT NOT NULL,
 local_consent_epoch INTEGER NOT NULL CHECK(local_consent_epoch>=1),
 approved_by TEXT NOT NULL CHECK(length(approved_by)=64 AND approved_by NOT GLOB '*[^0-9a-f]*'), approver_issuer TEXT NOT NULL, approver_subject TEXT NOT NULL,
 issued_at INTEGER NOT NULL, not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER,
 CHECK(expires_at>not_before AND expires_at<=issued_at+1800000),
 PRIMARY KEY(tenant_id,consent_id), UNIQUE(tenant_id,case_id,case_epoch),
 FOREIGN KEY(tenant_id,case_id,installation_id,environment,device_id) REFERENCES support_cases(tenant_id,case_id,installation_id,environment,device_id),
 FOREIGN KEY(tenant_id,approver_issuer,approver_subject) REFERENCES admin_memberships(tenant_id,issuer,subject)
);
CREATE TABLE support_case_assignees (
 tenant_id TEXT NOT NULL, case_id TEXT NOT NULL,
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 permission TEXT NOT NULL CHECK(permission IN ('case.read','case.operate')), assignment_id TEXT NOT NULL,
 case_epoch INTEGER NOT NULL CHECK(case_epoch>=1), issuer TEXT NOT NULL, subject TEXT NOT NULL,
 not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER,
 CHECK(expires_at>not_before),
 PRIMARY KEY(tenant_id,case_id,actor_ref,permission),
 FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
 FOREIGN KEY(tenant_id,issuer,subject) REFERENCES admin_memberships(tenant_id,issuer,subject)
);
CREATE INDEX support_assignee_actor ON support_case_assignees(tenant_id,issuer,subject,permission,expires_at);
CREATE TABLE support_case_requests (
 tenant_id TEXT NOT NULL, request_id TEXT NOT NULL, case_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('open','consent','assign','close')),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'), response TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,request_id), FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id)
);
