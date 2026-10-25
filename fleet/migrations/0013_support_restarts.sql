-- Isolated restart records; diagnostic schemas and historical migrations remain unchanged.
CREATE TABLE support_restart_registrations (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, service_revision INTEGER NOT NULL CHECK(service_revision>=1),
 installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 service_id TEXT NOT NULL CHECK(service_id='mcs.standalone'), effects_profile TEXT NOT NULL CHECK(effects_profile='mcs.standalone.restart.v1'),
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), device_epoch INTEGER NOT NULL CHECK(device_epoch>=1), realm_epoch TEXT NOT NULL,
 causal_evidence_supported INTEGER NOT NULL CHECK(causal_evidence_supported IN (0,1)), state TEXT NOT NULL CHECK(state IN ('active','revoked')),
 registration_id TEXT NOT NULL, body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 registered_by TEXT NOT NULL, created_at INTEGER NOT NULL, not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 revocation_id TEXT, revocation_hash TEXT CHECK(revocation_hash IS NULL OR (length(revocation_hash)=64 AND revocation_hash NOT GLOB '*[^0-9a-f]*')), revoked_by TEXT,
 CHECK(created_at>=0 AND not_before>=0 AND expires_at>not_before),
 PRIMARY KEY(tenant_id,device_id,service_revision), UNIQUE(tenant_id,registration_id), UNIQUE(tenant_id,revocation_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment)
);
CREATE UNIQUE INDEX support_restart_active_registration ON support_restart_registrations(tenant_id,device_id) WHERE state='active';
CREATE TABLE support_restart_inspections (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, inspection_id TEXT NOT NULL,
 case_id TEXT NOT NULL, installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 key_id TEXT NOT NULL, claim_id TEXT NOT NULL, service_revision INTEGER NOT NULL,
 local_planning_consent_id TEXT NOT NULL,
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 context TEXT NOT NULL CHECK(json_valid(context)), preflight TEXT NOT NULL CHECK(json_valid(preflight)),
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,inspection_id),
 UNIQUE(tenant_id,inspection_id),
 UNIQUE(tenant_id,device_id,inspection_id,case_id,installation_id,environment),
 FOREIGN KEY(tenant_id,device_id,service_revision) REFERENCES support_restart_registrations(tenant_id,device_id,service_revision),
 FOREIGN KEY(tenant_id,case_id,installation_id,environment,device_id) REFERENCES support_cases(tenant_id,case_id,installation_id,environment,device_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id)
);
CREATE TABLE support_restart_operations (
 tenant_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, device_id TEXT NOT NULL, inspection_id TEXT NOT NULL,
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
 requested_by TEXT NOT NULL, requester_issuer TEXT NOT NULL, requester_subject TEXT NOT NULL,
 intent TEXT NOT NULL CHECK(json_valid(intent)), intent_hash TEXT NOT NULL CHECK(length(intent_hash)=64 AND intent_hash NOT GLOB '*[^0-9a-f]*'),
 approval_id TEXT, approval_request_hash TEXT, approval_hash TEXT, approval TEXT CHECK(approval IS NULL OR json_valid(approval)),
 approver_issuer TEXT, approver_subject TEXT, change_consent_id TEXT,
 payload TEXT CHECK(payload IS NULL OR json_valid(payload)), payload_hash TEXT,
 envelope TEXT CHECK(envelope IS NULL OR json_valid(envelope)), accept_id TEXT,
 receipt_id TEXT, admission_id TEXT, owner_generation TEXT,
 grant_request_id TEXT, grant_id TEXT, grant_envelope TEXT CHECK(grant_envelope IS NULL OR json_valid(grant_envelope)), grant_expires_at INTEGER,
 state_revision INTEGER NOT NULL DEFAULT 0 CHECK(state_revision>=0), observed_at INTEGER,
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at), updated_at INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','succeeded','failed','unknown','canceled','expired','denied')),
 PRIMARY KEY(tenant_id,operation_id), UNIQUE(tenant_id,operation_id,device_id,case_id),
 UNIQUE(tenant_id,approval_id), UNIQUE(tenant_id,device_id,receipt_id),
 FOREIGN KEY(tenant_id,device_id,inspection_id,case_id,installation_id,environment)
  REFERENCES support_restart_inspections(tenant_id,device_id,inspection_id,case_id,installation_id,environment),
 FOREIGN KEY(tenant_id,case_id,installation_id,environment,device_id) REFERENCES support_cases(tenant_id,case_id,installation_id,environment,device_id),
 FOREIGN KEY(tenant_id,requester_issuer,requester_subject) REFERENCES admin_memberships(tenant_id,issuer,subject),
 FOREIGN KEY(tenant_id,approver_issuer,approver_subject) REFERENCES admin_memberships(tenant_id,issuer,subject)
);
CREATE UNIQUE INDEX support_restart_one_unresolved_device ON support_restart_operations(tenant_id,device_id)
 WHERE state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown');
CREATE INDEX support_restart_operation_case ON support_restart_operations(tenant_id,case_id,created_at);
CREATE TABLE support_restart_previews (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, preview_id TEXT NOT NULL,
 operation_id TEXT NOT NULL, case_id TEXT NOT NULL, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
 payload TEXT NOT NULL CHECK(json_valid(payload)), response TEXT NOT NULL CHECK(json_valid(response)),
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,preview_id),
 UNIQUE(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES support_restart_operations(tenant_id,operation_id,device_id,case_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id)
);
CREATE TABLE support_restart_acceptances (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, accept_id TEXT NOT NULL,
 operation_id TEXT NOT NULL, preview_id TEXT NOT NULL, case_id TEXT NOT NULL, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 local_receipt_id TEXT NOT NULL, local_receipt_hash TEXT NOT NULL CHECK(length(local_receipt_hash)=64 AND local_receipt_hash NOT GLOB '*[^0-9a-f]*'),
 preview_payload_hash TEXT NOT NULL CHECK(length(preview_payload_hash)=64 AND preview_payload_hash NOT GLOB '*[^0-9a-f]*'),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
 response TEXT NOT NULL CHECK(json_valid(response)), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,accept_id), UNIQUE(tenant_id,operation_id), UNIQUE(tenant_id,device_id,local_receipt_id),
 FOREIGN KEY(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id)
  REFERENCES support_restart_previews(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id)
);
CREATE TABLE support_restart_requests (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, request_id TEXT NOT NULL,
 case_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('inspection','preview','accept','poll','admit','grant','report','status')),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 operation_id TEXT, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 response TEXT NOT NULL CHECK(json_valid(response)), created_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,device_id,request_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES support_restart_operations(tenant_id,operation_id,device_id,case_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id)
);
CREATE TABLE support_restart_results (
 tenant_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL, device_id TEXT NOT NULL,
 result_hash TEXT NOT NULL CHECK(length(result_hash)=64 AND result_hash NOT GLOB '*[^0-9a-f]*'),
 result TEXT CHECK(result IS NULL OR json_valid(result)), state_revision INTEGER NOT NULL CHECK(state_revision>=1),
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,operation_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES support_restart_operations(tenant_id,operation_id,device_id,case_id)
);
CREATE INDEX support_restart_result_expiry ON support_restart_results(tenant_id,expires_at) WHERE result IS NOT NULL;

CREATE TRIGGER support_restart_operation_identity BEFORE UPDATE ON support_restart_operations
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.operation_id IS NOT OLD.operation_id OR NEW.case_id IS NOT OLD.case_id
 OR NEW.installation_id IS NOT OLD.installation_id OR NEW.environment IS NOT OLD.environment OR NEW.device_id IS NOT OLD.device_id
 OR NEW.inspection_id IS NOT OLD.inspection_id OR NEW.request_hash IS NOT OLD.request_hash OR NEW.requested_by IS NOT OLD.requested_by
 OR NEW.requester_issuer IS NOT OLD.requester_issuer OR NEW.requester_subject IS NOT OLD.requester_subject
 OR NEW.intent IS NOT OLD.intent OR NEW.intent_hash IS NOT OLD.intent_hash OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
 OR (OLD.approval_id IS NOT NULL AND NEW.approval_id IS NOT OLD.approval_id)
 OR (OLD.approval_request_hash IS NOT NULL AND NEW.approval_request_hash IS NOT OLD.approval_request_hash)
 OR (OLD.approval_hash IS NOT NULL AND NEW.approval_hash IS NOT OLD.approval_hash)
 OR (OLD.approval IS NOT NULL AND NEW.approval IS NOT OLD.approval)
 OR (OLD.approver_issuer IS NOT NULL AND NEW.approver_issuer IS NOT OLD.approver_issuer)
 OR (OLD.approver_subject IS NOT NULL AND NEW.approver_subject IS NOT OLD.approver_subject)
 OR (OLD.change_consent_id IS NOT NULL AND NEW.change_consent_id IS NOT OLD.change_consent_id)
 OR (OLD.payload IS NOT NULL AND NEW.payload IS NOT OLD.payload)
 OR (OLD.payload_hash IS NOT NULL AND NEW.payload_hash IS NOT OLD.payload_hash)
 OR (OLD.envelope IS NOT NULL AND NEW.envelope IS NOT OLD.envelope)
 OR (OLD.accept_id IS NOT NULL AND NEW.accept_id IS NOT OLD.accept_id)
 OR (OLD.receipt_id IS NOT NULL AND NEW.receipt_id IS NOT OLD.receipt_id)
 OR (OLD.admission_id IS NOT NULL AND NEW.admission_id IS NOT OLD.admission_id)
 OR (OLD.owner_generation IS NOT NULL AND NEW.owner_generation IS NOT OLD.owner_generation)
 OR (OLD.grant_request_id IS NOT NULL AND NEW.grant_request_id IS NOT OLD.grant_request_id)
 OR (OLD.grant_id IS NOT NULL AND NEW.grant_id IS NOT OLD.grant_id)
 OR (OLD.grant_envelope IS NOT NULL AND NEW.grant_envelope IS NOT OLD.grant_envelope)
 OR (OLD.grant_expires_at IS NOT NULL AND NEW.grant_expires_at IS NOT OLD.grant_expires_at)
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_IDENTITY'); END;
CREATE TRIGGER support_restart_operation_state BEFORE UPDATE ON support_restart_operations
WHEN NEW.state_revision<OLD.state_revision OR (OLD.observed_at IS NOT NULL AND (NEW.observed_at IS NULL OR NEW.observed_at<OLD.observed_at))
 OR (OLD.grant_id IS NOT NULL AND NEW.state NOT IN ('grant_consumed','running','unknown','succeeded','failed'))
 OR (OLD.state IN ('succeeded','failed','canceled','expired','denied') AND NEW.state IS NOT OLD.state)
 OR (OLD.state='unknown' AND NEW.state NOT IN ('unknown','succeeded','failed'))
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_STATE'); END;
CREATE TRIGGER support_restart_result_identity BEFORE UPDATE ON support_restart_results
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.operation_id IS NOT OLD.operation_id OR NEW.case_id IS NOT OLD.case_id
 OR NEW.device_id IS NOT OLD.device_id OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
 OR NEW.state_revision<OLD.state_revision
 OR (NEW.state_revision=OLD.state_revision AND (NEW.result_hash IS NOT OLD.result_hash OR (NEW.result IS NOT NULL AND NEW.result IS NOT OLD.result)))
 OR (NEW.result IS NOT NULL AND NEW.expires_at<=unixepoch()*1000)
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_RESULT_IDENTITY'); END;
CREATE TRIGGER support_restart_result_expired BEFORE INSERT ON support_restart_results
WHEN NEW.result IS NOT NULL AND NEW.expires_at<=unixepoch()*1000
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_RESULT_EXPIRED'); END;
CREATE TRIGGER support_restart_case_invalidates_unconsumed AFTER UPDATE OF state,case_epoch ON support_cases
WHEN NEW.state!='open' OR NEW.case_epoch!=OLD.case_epoch
BEGIN
 UPDATE support_restart_operations SET state=CASE WHEN NEW.state='expired' THEN 'expired' ELSE 'canceled' END,updated_at=unixepoch()*1000
  WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id AND grant_id IS NULL AND state IN ('proposed','approved','queued','locally_admitted');
END;
CREATE TRIGGER support_restart_registration_invalidates_unconsumed AFTER UPDATE OF state ON support_restart_registrations
WHEN OLD.state='active' AND NEW.state='revoked'
BEGIN
 UPDATE support_restart_operations SET state='canceled',updated_at=unixepoch()*1000
  WHERE tenant_id=NEW.tenant_id AND device_id=NEW.device_id AND json_extract(intent,'$.service_revision')=NEW.service_revision
   AND grant_id IS NULL AND state IN ('proposed','approved','queued','locally_admitted');
END;
CREATE TRIGGER support_restart_operations_cross_insert BEFORE INSERT ON support_restart_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')
 AND EXISTS(SELECT 1 FROM support_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id
  AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown'))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_restart_operations_cross_update BEFORE UPDATE ON support_restart_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')
 AND EXISTS(SELECT 1 FROM support_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id
  AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown'))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_operations_cross_insert BEFORE INSERT ON support_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')
 AND EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id
  AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown'))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_operations_cross_update BEFORE UPDATE ON support_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')
 AND EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id
  AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown'))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_restart_registrations_immutable BEFORE UPDATE ON support_restart_registrations
WHEN NEW.tenant_id IS NOT OLD.tenant_id
 OR NEW.device_id IS NOT OLD.device_id
 OR NEW.service_revision IS NOT OLD.service_revision
 OR NEW.installation_id IS NOT OLD.installation_id
 OR NEW.environment IS NOT OLD.environment
 OR NEW.service_id IS NOT OLD.service_id
 OR NEW.effects_profile IS NOT OLD.effects_profile
 OR NEW.policy_epoch IS NOT OLD.policy_epoch
 OR NEW.device_epoch IS NOT OLD.device_epoch
 OR NEW.realm_epoch IS NOT OLD.realm_epoch
 OR NEW.causal_evidence_supported IS NOT OLD.causal_evidence_supported
 OR NEW.registration_id IS NOT OLD.registration_id
 OR NEW.body_hash IS NOT OLD.body_hash
 OR NEW.registered_by IS NOT OLD.registered_by
 OR NEW.created_at IS NOT OLD.created_at
 OR NEW.not_before IS NOT OLD.not_before
 OR NEW.expires_at IS NOT OLD.expires_at
 OR (OLD.revocation_id IS NOT NULL AND NEW.revocation_id IS NOT OLD.revocation_id)
 OR (OLD.revocation_hash IS NOT NULL AND NEW.revocation_hash IS NOT OLD.revocation_hash)
 OR (OLD.revoked_by IS NOT NULL AND NEW.revoked_by IS NOT OLD.revoked_by)
 OR (OLD.state='revoked' AND NEW.state!='revoked')
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_IMMUTABLE'); END;
CREATE TRIGGER support_restart_inspections_immutable BEFORE UPDATE ON support_restart_inspections
WHEN NEW.tenant_id IS NOT OLD.tenant_id
 OR NEW.device_id IS NOT OLD.device_id
 OR NEW.inspection_id IS NOT OLD.inspection_id
 OR NEW.case_id IS NOT OLD.case_id
 OR NEW.installation_id IS NOT OLD.installation_id
 OR NEW.environment IS NOT OLD.environment
 OR NEW.key_id IS NOT OLD.key_id
 OR NEW.claim_id IS NOT OLD.claim_id
 OR NEW.service_revision IS NOT OLD.service_revision
 OR NEW.local_planning_consent_id IS NOT OLD.local_planning_consent_id
 OR NEW.body_hash IS NOT OLD.body_hash
 OR NEW.context IS NOT OLD.context
 OR NEW.preflight IS NOT OLD.preflight
 OR NEW.created_at IS NOT OLD.created_at
 OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_IMMUTABLE'); END;
CREATE TRIGGER support_restart_previews_immutable BEFORE UPDATE ON support_restart_previews
WHEN NEW.tenant_id IS NOT OLD.tenant_id
 OR NEW.device_id IS NOT OLD.device_id
 OR NEW.preview_id IS NOT OLD.preview_id
 OR NEW.operation_id IS NOT OLD.operation_id
 OR NEW.case_id IS NOT OLD.case_id
 OR NEW.key_id IS NOT OLD.key_id
 OR NEW.claim_id IS NOT OLD.claim_id
 OR NEW.body_hash IS NOT OLD.body_hash
 OR NEW.binding_hash IS NOT OLD.binding_hash
 OR NEW.payload_hash IS NOT OLD.payload_hash
 OR NEW.payload IS NOT OLD.payload
 OR NEW.response IS NOT OLD.response
 OR NEW.created_at IS NOT OLD.created_at
 OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_IMMUTABLE'); END;
CREATE TRIGGER support_restart_acceptances_immutable BEFORE UPDATE ON support_restart_acceptances
WHEN NEW.tenant_id IS NOT OLD.tenant_id
 OR NEW.device_id IS NOT OLD.device_id
 OR NEW.accept_id IS NOT OLD.accept_id
 OR NEW.operation_id IS NOT OLD.operation_id
 OR NEW.preview_id IS NOT OLD.preview_id
 OR NEW.case_id IS NOT OLD.case_id
 OR NEW.key_id IS NOT OLD.key_id
 OR NEW.claim_id IS NOT OLD.claim_id
 OR NEW.local_receipt_id IS NOT OLD.local_receipt_id
 OR NEW.local_receipt_hash IS NOT OLD.local_receipt_hash
 OR NEW.preview_payload_hash IS NOT OLD.preview_payload_hash
 OR NEW.body_hash IS NOT OLD.body_hash
 OR NEW.binding_hash IS NOT OLD.binding_hash
 OR NEW.response IS NOT OLD.response
 OR NEW.created_at IS NOT OLD.created_at
 OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_IMMUTABLE'); END;
CREATE TRIGGER support_restart_requests_immutable BEFORE UPDATE ON support_restart_requests
WHEN NEW.tenant_id IS NOT OLD.tenant_id
 OR NEW.device_id IS NOT OLD.device_id
 OR NEW.request_id IS NOT OLD.request_id
 OR NEW.case_id IS NOT OLD.case_id
 OR NEW.kind IS NOT OLD.kind
 OR NEW.body_hash IS NOT OLD.body_hash
 OR NEW.operation_id IS NOT OLD.operation_id
 OR NEW.key_id IS NOT OLD.key_id
 OR NEW.claim_id IS NOT OLD.claim_id
 OR NEW.response IS NOT OLD.response
 OR NEW.created_at IS NOT OLD.created_at
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_IMMUTABLE'); END;
CREATE TRIGGER support_restart_registrations_tombstone BEFORE DELETE ON support_restart_registrations
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_TOMBSTONE'); END;
CREATE TRIGGER support_restart_inspections_tombstone BEFORE DELETE ON support_restart_inspections
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_TOMBSTONE'); END;
CREATE TRIGGER support_restart_previews_tombstone BEFORE DELETE ON support_restart_previews
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_TOMBSTONE'); END;
CREATE TRIGGER support_restart_acceptances_tombstone BEFORE DELETE ON support_restart_acceptances
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_TOMBSTONE'); END;
CREATE TRIGGER support_restart_requests_tombstone BEFORE DELETE ON support_restart_requests
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_TOMBSTONE'); END;
CREATE TRIGGER support_restart_operations_tombstone BEFORE DELETE ON support_restart_operations
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_TOMBSTONE'); END;
CREATE TRIGGER support_restart_results_tombstone BEFORE DELETE ON support_restart_results
BEGIN SELECT RAISE(ABORT,'SUPPORT_RESTART_TOMBSTONE'); END;
