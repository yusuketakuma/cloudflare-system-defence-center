-- R4c-2 only. No active authority or profile is seeded. Old rows are retained.
-- JSON/hash/schema validation and current authority belong to the authenticated
-- handler; these guards also protect the shared slot from an older binary.
CREATE TABLE support_config_authority (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), realm_epoch TEXT NOT NULL CHECK(length(realm_epoch) BETWEEN 1 AND 128),
 policy_revision INTEGER NOT NULL CHECK(typeof(policy_revision)='integer' AND policy_revision>=1),
 policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64 AND policy_hash NOT GLOB '*[^0-9a-f]*'), updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0)
);
CREATE TABLE support_config_authority_receipts (
 approval_id TEXT PRIMARY KEY NOT NULL, payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
 realm_epoch TEXT NOT NULL, policy_revision INTEGER NOT NULL CHECK(policy_revision>=1),
 policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64 AND policy_hash NOT GLOB '*[^0-9a-f]*'), created_at INTEGER NOT NULL CHECK(created_at>=0),
 UNIQUE(realm_epoch,policy_revision), UNIQUE(realm_epoch,policy_revision,policy_hash)
);
CREATE TABLE support_config_operations (
 tenant_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, device_id TEXT NOT NULL, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 realm_epoch TEXT NOT NULL, policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), device_epoch INTEGER NOT NULL CHECK(device_epoch>=1),
 case_epoch INTEGER NOT NULL CHECK(case_epoch>=1), local_consent_epoch INTEGER NOT NULL CHECK(local_consent_epoch>=1),
 config_profile_id TEXT NOT NULL CHECK(config_profile_id='support-poll'), base_revision INTEGER NOT NULL CHECK(typeof(base_revision)='integer' AND base_revision>=1),
 changes TEXT NOT NULL CHECK(json_valid(changes) AND json_type(changes)='array' AND json_array_length(changes)=1 AND length(CAST(changes AS BLOB))<=1024),
 effect_expires_at INTEGER NOT NULL,
 config_authority_revision INTEGER NOT NULL CHECK(config_authority_revision>=1), config_authority_hash TEXT NOT NULL CHECK(length(config_authority_hash)=64 AND config_authority_hash NOT GLOB '*[^0-9a-f]*'), device_registration_id TEXT NOT NULL,
 proposal_id TEXT NOT NULL, request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'), requested_by TEXT NOT NULL CHECK(length(requested_by)=64 AND requested_by NOT GLOB '*[^0-9a-f]*'), requester_issuer TEXT NOT NULL, requester_subject TEXT NOT NULL,
 excerpt_transfer_id TEXT NOT NULL, excerpt_sha256 TEXT NOT NULL CHECK(length(excerpt_sha256)=64 AND excerpt_sha256 NOT GLOB '*[^0-9a-f]*'), intent TEXT NOT NULL CHECK(json_valid(intent) AND json_type(intent)='object' AND length(CAST(intent AS BLOB))<=8192), intent_hash TEXT NOT NULL CHECK(length(intent_hash)=64 AND intent_hash NOT GLOB '*[^0-9a-f]*'),
 approval_id TEXT, approval_request_hash TEXT CHECK(approval_request_hash IS NULL OR (length(approval_request_hash)=64 AND approval_request_hash NOT GLOB '*[^0-9a-f]*')), approval_hash TEXT CHECK(approval_hash IS NULL OR (length(approval_hash)=64 AND approval_hash NOT GLOB '*[^0-9a-f]*')), approval TEXT CHECK(approval IS NULL OR (json_valid(approval) AND json_type(approval)='object' AND length(CAST(approval AS BLOB))<=8192)), approver_issuer TEXT, approver_subject TEXT,
 preview_id TEXT, preview_payload_hash TEXT CHECK(preview_payload_hash IS NULL OR (length(preview_payload_hash)=64 AND preview_payload_hash NOT GLOB '*[^0-9a-f]*')), accept_id TEXT, local_change_receipt_id TEXT, local_change_receipt_hash TEXT CHECK(local_change_receipt_hash IS NULL OR (length(local_change_receipt_hash)=64 AND local_change_receipt_hash NOT GLOB '*[^0-9a-f]*')),
 payload TEXT CHECK(payload IS NULL OR (json_valid(payload) AND json_type(payload)='object' AND length(CAST(payload AS BLOB))<=8192)), payload_hash TEXT CHECK(payload_hash IS NULL OR (length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*')), envelope TEXT CHECK(envelope IS NULL OR (json_valid(envelope) AND json_type(envelope)='object' AND length(CAST(envelope AS BLOB))<=16384)),
 receipt_id TEXT, admission_id TEXT, owner_generation TEXT CHECK(owner_generation IS NULL OR (length(owner_generation)=32 AND owner_generation NOT GLOB '*[^0-9a-f]*')),
 current_revision INTEGER CHECK(current_revision IS NULL OR current_revision=base_revision),
 grant_request_id TEXT, grant_id TEXT, grant_payload TEXT CHECK(grant_payload IS NULL OR (json_valid(grant_payload) AND json_type(grant_payload)='object' AND length(CAST(grant_payload AS BLOB))<=8192)), grant_hash TEXT CHECK(grant_hash IS NULL OR (length(grant_hash)=64 AND grant_hash NOT GLOB '*[^0-9a-f]*')), grant_envelope TEXT CHECK(grant_envelope IS NULL OR (json_valid(grant_envelope) AND json_type(grant_envelope)='object' AND length(CAST(grant_envelope AS BLOB))<=16384)), grant_expires_at INTEGER,
 state TEXT NOT NULL DEFAULT 'proposed' CHECK(state IN ('proposed','approved','queued','locally_admitted','grant_consumed','applying','applied','verified','failed','unknown','restore_pending','restored','restore_conflict','restore_unknown','expired','canceled')), state_revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(state_revision)='integer' AND state_revision>=0),
 slot_held INTEGER NOT NULL DEFAULT 1 CHECK(slot_held IN (0,1)), cleanup_requested INTEGER NOT NULL DEFAULT 0 CHECK(cleanup_requested IN (0,1)),
 forward_report_id TEXT, forward_report_hash TEXT CHECK(forward_report_hash IS NULL OR (length(forward_report_hash)=64 AND forward_report_hash NOT GLOB '*[^0-9a-f]*')), terminal_report_id TEXT, observed_at INTEGER,
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,operation_id), UNIQUE(tenant_id,operation_id,device_id,case_id),
 UNIQUE(tenant_id,proposal_id), UNIQUE(tenant_id,approval_id), UNIQUE(tenant_id,device_id,receipt_id), UNIQUE(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,case_id,installation_id,environment,device_id) REFERENCES support_cases(tenant_id,case_id,installation_id,environment,device_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id),
 FOREIGN KEY(tenant_id,requester_issuer,requester_subject) REFERENCES admin_memberships(tenant_id,issuer,subject),
 FOREIGN KEY(tenant_id,approver_issuer,approver_subject) REFERENCES admin_memberships(tenant_id,issuer,subject),
 FOREIGN KEY(realm_epoch,config_authority_revision,config_authority_hash) REFERENCES support_config_authority_receipts(realm_epoch,policy_revision,policy_hash),
 CHECK(typeof(created_at)='integer' AND created_at>=0 AND typeof(updated_at)='integer' AND updated_at>=created_at
  AND typeof(effect_expires_at)='integer' AND effect_expires_at BETWEEN created_at+60000 AND created_at+1800000 AND expires_at=effect_expires_at),
 CHECK(observed_at IS NULL OR (typeof(observed_at)='integer' AND observed_at>=0)),
 CHECK((approval_id IS NULL AND approval_request_hash IS NULL AND approval_hash IS NULL AND approval IS NULL AND approver_issuer IS NULL AND approver_subject IS NULL)
  OR (approval_id IS NOT NULL AND approval_request_hash IS NOT NULL AND approval_hash IS NOT NULL AND approval IS NOT NULL AND approver_issuer IS NOT NULL AND approver_subject IS NOT NULL)),
 CHECK((preview_id IS NULL AND preview_payload_hash IS NULL) OR (preview_id IS NOT NULL AND preview_payload_hash IS NOT NULL)),
 CHECK((accept_id IS NULL AND local_change_receipt_id IS NULL AND local_change_receipt_hash IS NULL)
  OR (accept_id IS NOT NULL AND local_change_receipt_id IS NOT NULL AND local_change_receipt_hash IS NOT NULL AND preview_id IS NOT NULL)),
 CHECK((payload IS NULL AND payload_hash IS NULL AND envelope IS NULL)
  OR (payload IS NOT NULL AND payload_hash IS NOT NULL AND envelope IS NOT NULL AND approval_id IS NOT NULL AND accept_id IS NOT NULL)),
 CHECK((receipt_id IS NULL AND admission_id IS NULL AND owner_generation IS NULL AND current_revision IS NULL)
  OR (receipt_id IS NOT NULL AND admission_id IS NOT NULL AND owner_generation IS NOT NULL AND current_revision IS NOT NULL AND payload_hash IS NOT NULL)),
 CHECK((grant_id IS NULL AND grant_request_id IS NULL AND grant_payload IS NULL AND grant_hash IS NULL AND grant_envelope IS NULL AND grant_expires_at IS NULL)
  OR (grant_id IS NOT NULL AND grant_request_id IS NOT NULL AND grant_payload IS NOT NULL AND grant_hash IS NOT NULL AND grant_envelope IS NOT NULL
   AND grant_expires_at IS NOT NULL AND admission_id IS NOT NULL AND grant_expires_at<=effect_expires_at)),
 CHECK((forward_report_id IS NULL AND forward_report_hash IS NULL) OR (forward_report_id IS NOT NULL AND forward_report_hash IS NOT NULL)),
 CHECK((grant_id IS NULL AND terminal_report_id IS NULL AND forward_report_id IS NULL
   AND ((state IN ('proposed','approved','queued','locally_admitted') AND slot_held=1) OR (state IN ('expired','canceled') AND slot_held=0)))
  OR (grant_id IS NOT NULL AND state IN ('grant_consumed','applying','applied','verified','failed','unknown','restore_pending','restored','restore_conflict','restore_unknown')
   AND (slot_held=1 OR (state IN ('failed','restored','restore_conflict') AND terminal_report_id IS NOT NULL)))),
 CHECK(COALESCE(json_extract(intent,'$.schema_version')='sdc.support.config-intent.v1'
  AND json_extract(intent,'$.tenant')=tenant_id AND json_extract(intent,'$.installation')=installation_id
  AND json_extract(intent,'$.environment')=environment AND json_extract(intent,'$.device_id')=device_id AND json_extract(intent,'$.case_id')=case_id
  AND json_extract(intent,'$.operation_id')=operation_id AND json_extract(intent,'$.proposal_id')=proposal_id
  AND json_extract(intent,'$.key_id')=key_id AND json_extract(intent,'$.claim_id')=claim_id AND json_extract(intent,'$.realm_epoch')=realm_epoch
  AND json_extract(intent,'$.policy_epoch')=policy_epoch AND json_extract(intent,'$.device_epoch')=device_epoch
  AND json_extract(intent,'$.case_epoch')=case_epoch AND json_extract(intent,'$.local_consent_epoch')=local_consent_epoch
  AND json_extract(intent,'$.config_profile_id')=config_profile_id AND json_extract(intent,'$.base_revision')=base_revision
  AND json_extract(intent,'$.changes')=changes AND json_extract(intent,'$.effect_expires_at')=effect_expires_at
  AND json_extract(intent,'$.requested_by')=requested_by AND json_extract(intent,'$.excerpt_transfer_id')=excerpt_transfer_id
  AND json_extract(intent,'$.excerpt_sha256')=excerpt_sha256 AND json_extract(intent,'$.issued_at')=created_at,0))
);
CREATE UNIQUE INDEX support_config_one_unresolved_device ON support_config_operations(tenant_id,device_id) WHERE slot_held=1;
CREATE INDEX support_config_case ON support_config_operations(tenant_id,case_id,created_at);
CREATE INDEX support_config_expiry ON support_config_operations(tenant_id,expires_at) WHERE grant_id IS NULL AND slot_held=1;
CREATE TABLE support_config_previews (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, preview_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 key_id TEXT NOT NULL, claim_id TEXT NOT NULL, body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
 payload TEXT NOT NULL CHECK(json_valid(payload) AND json_type(payload)='object' AND length(CAST(payload AS BLOB))<=8192), envelope TEXT NOT NULL CHECK(json_valid(envelope) AND json_type(envelope)='object' AND length(CAST(envelope AS BLOB))<=16384), response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(created_at>=0), expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,preview_id), UNIQUE(tenant_id,preview_id),
 UNIQUE(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES support_config_operations(tenant_id,operation_id,device_id,case_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id)
);
CREATE TABLE support_config_acceptances (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, accept_id TEXT NOT NULL, operation_id TEXT NOT NULL, preview_id TEXT NOT NULL, case_id TEXT NOT NULL,
 key_id TEXT NOT NULL, claim_id TEXT NOT NULL, local_change_receipt_id TEXT NOT NULL, local_change_receipt_hash TEXT NOT NULL CHECK(length(local_change_receipt_hash)=64 AND local_change_receipt_hash NOT GLOB '*[^0-9a-f]*'), local_change_receipt TEXT NOT NULL CHECK(json_valid(local_change_receipt) AND json_type(local_change_receipt)='object' AND length(CAST(local_change_receipt AS BLOB))<=8192),
 preview_payload_hash TEXT NOT NULL CHECK(length(preview_payload_hash)=64 AND preview_payload_hash NOT GLOB '*[^0-9a-f]*'), body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), acceptance TEXT NOT NULL CHECK(json_valid(acceptance) AND json_type(acceptance)='object' AND length(CAST(acceptance AS BLOB))<=8192), acceptance_hash TEXT NOT NULL CHECK(length(acceptance_hash)=64 AND acceptance_hash NOT GLOB '*[^0-9a-f]*'), response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(created_at>=0), expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,accept_id), UNIQUE(tenant_id,operation_id), UNIQUE(tenant_id,device_id,local_change_receipt_id),
 FOREIGN KEY(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id)
  REFERENCES support_config_previews(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id)
);
CREATE TABLE support_config_admissions (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, admission_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 key_id TEXT NOT NULL, claim_id TEXT NOT NULL, receipt_id TEXT NOT NULL, owner_generation TEXT NOT NULL CHECK(length(owner_generation)=32 AND owner_generation NOT GLOB '*[^0-9a-f]*'),
 current_revision INTEGER NOT NULL CHECK(current_revision>=1), payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'), body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), admission TEXT NOT NULL CHECK(json_valid(admission) AND json_type(admission)='object' AND length(CAST(admission AS BLOB))<=8192), admission_hash TEXT NOT NULL CHECK(length(admission_hash)=64 AND admission_hash NOT GLOB '*[^0-9a-f]*'), response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(created_at>=0), expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,admission_id), UNIQUE(tenant_id,operation_id), UNIQUE(tenant_id,device_id,receipt_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES support_config_operations(tenant_id,operation_id,device_id,case_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id)
);
CREATE TABLE support_config_requests (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, request_id TEXT NOT NULL, case_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('preview','accept','poll','admit','grant','report','status')),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), operation_id TEXT, key_id TEXT NOT NULL, claim_id TEXT NOT NULL, response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 commit_id TEXT NOT NULL, created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,device_id,request_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES support_config_operations(tenant_id,operation_id,device_id,case_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id)
);
CREATE TABLE support_config_admin_requests (
 tenant_id TEXT NOT NULL, request_id TEXT NOT NULL, case_id TEXT NOT NULL, operation_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('propose','approve','revoke')), body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'), response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 commit_id TEXT NOT NULL, created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,request_id), FOREIGN KEY(tenant_id,operation_id) REFERENCES support_config_operations(tenant_id,operation_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id)
);
CREATE TABLE support_config_reports (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, report_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 receipt_id TEXT NOT NULL, admission_id TEXT NOT NULL, admission_hash TEXT NOT NULL CHECK(length(admission_hash)=64 AND admission_hash NOT GLOB '*[^0-9a-f]*'), grant_id TEXT NOT NULL, grant_hash TEXT NOT NULL CHECK(length(grant_hash)=64 AND grant_hash NOT GLOB '*[^0-9a-f]*'),
 owner_generation TEXT NOT NULL CHECK(length(owner_generation)=32 AND owner_generation NOT GLOB '*[^0-9a-f]*'),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), outcome_hash TEXT NOT NULL CHECK(length(outcome_hash)=64 AND outcome_hash NOT GLOB '*[^0-9a-f]*'), outcome TEXT NOT NULL CHECK(json_valid(outcome) AND json_type(outcome)='object' AND length(CAST(outcome AS BLOB))<=8192),
 sequence INTEGER NOT NULL CHECK(typeof(sequence)='integer' AND sequence>=1), phase TEXT NOT NULL CHECK(phase IN ('apply','restore')),
 state TEXT NOT NULL CHECK(state IN ('applying','applied','verified','failed','unknown','restore_pending','restored','restore_conflict','restore_unknown')),
 terminal_kind TEXT CHECK(terminal_kind IN ('apply_failed_prewrite','restored','restore_conflict')),
 disposition TEXT NOT NULL CHECK(disposition IN ('advanced','history')),
 observed_at INTEGER NOT NULL CHECK(observed_at>=0), created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,device_id,report_id), UNIQUE(tenant_id,operation_id,sequence), UNIQUE(tenant_id,operation_id,report_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES support_config_operations(tenant_id,operation_id,device_id,case_id),
 CHECK((state IN ('failed','restored','restore_conflict') AND terminal_kind IS NOT NULL AND terminal_kind=CASE state WHEN 'failed' THEN 'apply_failed_prewrite' ELSE state END)
  OR (state NOT IN ('failed','restored','restore_conflict') AND terminal_kind IS NULL)),
 CHECK(COALESCE(json_extract(outcome,'$.schema_version')='sdc.support.config-report.v1' AND json_extract(outcome,'$.report_id')=report_id
  AND json_extract(outcome,'$.operation_id')=operation_id AND json_extract(outcome,'$.receipt_id')=receipt_id
  AND json_extract(outcome,'$.admission_id')=admission_id AND json_extract(outcome,'$.admission_hash')=admission_hash
  AND json_extract(outcome,'$.grant_id')=grant_id AND json_extract(outcome,'$.grant_hash')=grant_hash
  AND json_extract(outcome,'$.owner_generation')=owner_generation AND json_extract(outcome,'$.sequence')=sequence
  AND json_extract(outcome,'$.phase')=phase AND json_extract(outcome,'$.state')=state AND json_extract(outcome,'$.observed_at')=observed_at,0)),
 CHECK(terminal_kind IS NULL OR COALESCE(json_extract(outcome,'$.terminal_receipt.kind')=terminal_kind
  AND json_extract(outcome,'$.terminal_receipt.operation_id')=operation_id AND json_extract(outcome,'$.terminal_receipt.receipt_id')=receipt_id
  AND json_extract(outcome,'$.terminal_receipt.payload_hash')=json_extract(outcome,'$.payload_hash')
  AND json_extract(outcome,'$.terminal_receipt.admission_id')=admission_id AND json_extract(outcome,'$.terminal_receipt.admission_hash')=admission_hash
  AND json_extract(outcome,'$.terminal_receipt.grant_id')=grant_id AND json_extract(outcome,'$.terminal_receipt.grant_hash')=grant_hash
  AND json_extract(outcome,'$.terminal_receipt.owner_generation')=owner_generation AND json_extract(outcome,'$.terminal_receipt.sequence')=sequence,0))
);
CREATE TABLE support_config_integrity_holds (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, hold_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, realm_epoch TEXT NOT NULL,
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'), receipt_id TEXT NOT NULL, admission_id TEXT NOT NULL, grant_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence>=1), existing_hash TEXT NOT NULL CHECK(length(existing_hash)=64 AND existing_hash NOT GLOB '*[^0-9a-f]*'), incoming_hash TEXT NOT NULL CHECK(length(incoming_hash)=64 AND incoming_hash NOT GLOB '*[^0-9a-f]*'),
 reason TEXT NOT NULL CHECK(reason IN ('SEQUENCE_CONFLICT','FACT_CONFLICT','TERMINAL_CONFLICT')), created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,device_id), UNIQUE(tenant_id,hold_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES support_config_operations(tenant_id,operation_id,device_id,case_id),
 CHECK(existing_hash!=incoming_hash)
);

CREATE TRIGGER support_config_operation_identity BEFORE UPDATE ON support_config_operations
WHEN NEW.tenant_id IS NOT OLD.tenant_id
 OR NEW.operation_id IS NOT OLD.operation_id
 OR NEW.case_id IS NOT OLD.case_id
 OR NEW.installation_id IS NOT OLD.installation_id
 OR NEW.environment IS NOT OLD.environment
 OR NEW.device_id IS NOT OLD.device_id
 OR NEW.key_id IS NOT OLD.key_id
 OR NEW.claim_id IS NOT OLD.claim_id
 OR NEW.realm_epoch IS NOT OLD.realm_epoch
 OR NEW.policy_epoch IS NOT OLD.policy_epoch
 OR NEW.device_epoch IS NOT OLD.device_epoch
 OR NEW.case_epoch IS NOT OLD.case_epoch
 OR NEW.local_consent_epoch IS NOT OLD.local_consent_epoch
 OR NEW.config_profile_id IS NOT OLD.config_profile_id
 OR NEW.base_revision IS NOT OLD.base_revision
 OR NEW.changes IS NOT OLD.changes
 OR NEW.effect_expires_at IS NOT OLD.effect_expires_at
 OR NEW.config_authority_revision IS NOT OLD.config_authority_revision
 OR NEW.config_authority_hash IS NOT OLD.config_authority_hash
 OR NEW.device_registration_id IS NOT OLD.device_registration_id
 OR NEW.proposal_id IS NOT OLD.proposal_id
 OR NEW.request_hash IS NOT OLD.request_hash
 OR NEW.requested_by IS NOT OLD.requested_by
 OR NEW.requester_issuer IS NOT OLD.requester_issuer
 OR NEW.requester_subject IS NOT OLD.requester_subject
 OR NEW.excerpt_transfer_id IS NOT OLD.excerpt_transfer_id
 OR NEW.excerpt_sha256 IS NOT OLD.excerpt_sha256
 OR NEW.intent IS NOT OLD.intent
 OR NEW.intent_hash IS NOT OLD.intent_hash
 OR NEW.created_at IS NOT OLD.created_at
 OR NEW.expires_at IS NOT OLD.expires_at
 OR (OLD.approval_id IS NOT NULL AND NEW.approval_id IS NOT OLD.approval_id)
 OR (OLD.approval_request_hash IS NOT NULL AND NEW.approval_request_hash IS NOT OLD.approval_request_hash)
 OR (OLD.approval_hash IS NOT NULL AND NEW.approval_hash IS NOT OLD.approval_hash)
 OR (OLD.approval IS NOT NULL AND NEW.approval IS NOT OLD.approval)
 OR (OLD.approver_issuer IS NOT NULL AND NEW.approver_issuer IS NOT OLD.approver_issuer)
 OR (OLD.approver_subject IS NOT NULL AND NEW.approver_subject IS NOT OLD.approver_subject)
 OR (OLD.preview_id IS NOT NULL AND NEW.preview_id IS NOT OLD.preview_id)
 OR (OLD.preview_payload_hash IS NOT NULL AND NEW.preview_payload_hash IS NOT OLD.preview_payload_hash)
 OR (OLD.accept_id IS NOT NULL AND NEW.accept_id IS NOT OLD.accept_id)
 OR (OLD.local_change_receipt_id IS NOT NULL AND NEW.local_change_receipt_id IS NOT OLD.local_change_receipt_id)
 OR (OLD.local_change_receipt_hash IS NOT NULL AND NEW.local_change_receipt_hash IS NOT OLD.local_change_receipt_hash)
 OR (OLD.payload IS NOT NULL AND NEW.payload IS NOT OLD.payload)
 OR (OLD.payload_hash IS NOT NULL AND NEW.payload_hash IS NOT OLD.payload_hash)
 OR (OLD.envelope IS NOT NULL AND NEW.envelope IS NOT OLD.envelope)
 OR (OLD.receipt_id IS NOT NULL AND NEW.receipt_id IS NOT OLD.receipt_id)
 OR (OLD.admission_id IS NOT NULL AND NEW.admission_id IS NOT OLD.admission_id)
 OR (OLD.owner_generation IS NOT NULL AND NEW.owner_generation IS NOT OLD.owner_generation)
 OR (OLD.current_revision IS NOT NULL AND NEW.current_revision IS NOT OLD.current_revision)
 OR (OLD.grant_request_id IS NOT NULL AND NEW.grant_request_id IS NOT OLD.grant_request_id)
 OR (OLD.grant_id IS NOT NULL AND NEW.grant_id IS NOT OLD.grant_id)
 OR (OLD.grant_payload IS NOT NULL AND NEW.grant_payload IS NOT OLD.grant_payload)
 OR (OLD.grant_hash IS NOT NULL AND NEW.grant_hash IS NOT OLD.grant_hash)
 OR (OLD.grant_envelope IS NOT NULL AND NEW.grant_envelope IS NOT OLD.grant_envelope)
 OR (OLD.grant_expires_at IS NOT NULL AND NEW.grant_expires_at IS NOT OLD.grant_expires_at)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY'); END;
CREATE TRIGGER support_config_operation_state BEFORE UPDATE ON support_config_operations
WHEN NEW.state_revision<OLD.state_revision OR NEW.updated_at<OLD.updated_at OR NEW.cleanup_requested<OLD.cleanup_requested
 OR NEW.slot_held>OLD.slot_held OR (OLD.observed_at IS NOT NULL AND (NEW.observed_at IS NULL OR NEW.observed_at<OLD.observed_at))
 OR (OLD.slot_held=0 AND (NEW.state IS NOT OLD.state OR NEW.forward_report_id IS NOT OLD.forward_report_id OR NEW.forward_report_hash IS NOT OLD.forward_report_hash OR NEW.terminal_report_id IS NOT OLD.terminal_report_id))
 OR (OLD.grant_id IS NOT NULL AND NEW.state IN ('proposed','approved','queued','locally_admitted','expired','canceled'))
 OR (OLD.state='unknown' AND NEW.state='applying') OR (OLD.state='restore_unknown' AND NEW.state='restore_pending')
 OR (OLD.state='verified' AND NEW.state IN ('applying','applied','unknown'))
 OR (OLD.state IN ('restore_pending','restore_unknown','restored','restore_conflict') AND NEW.state IN ('grant_consumed','applying','applied','verified','unknown','failed'))
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_STATE'); END;
CREATE TRIGGER support_config_forward_binding BEFORE UPDATE ON support_config_operations
WHEN NEW.forward_report_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM support_config_reports r WHERE r.tenant_id=NEW.tenant_id AND r.device_id=NEW.device_id AND r.operation_id=NEW.operation_id
 AND r.case_id=NEW.case_id AND r.report_id=NEW.forward_report_id AND r.outcome_hash=NEW.forward_report_hash AND r.disposition='advanced'
 AND r.receipt_id=NEW.receipt_id AND r.admission_id=NEW.admission_id AND r.grant_id=NEW.grant_id AND r.grant_hash=NEW.grant_hash
 AND r.state=NEW.state AND r.observed_at=NEW.observed_at)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_FORWARD'); END;
CREATE TRIGGER support_config_terminal_binding BEFORE UPDATE ON support_config_operations
WHEN NEW.grant_id IS NOT NULL AND NEW.slot_held=0 AND NOT EXISTS(
 SELECT 1 FROM support_config_reports r JOIN support_config_admissions n ON n.tenant_id=r.tenant_id AND n.operation_id=r.operation_id
 WHERE r.tenant_id=NEW.tenant_id AND r.device_id=NEW.device_id AND r.operation_id=NEW.operation_id AND r.case_id=NEW.case_id
 AND r.report_id=NEW.terminal_report_id AND r.report_id=NEW.forward_report_id AND r.outcome_hash=NEW.forward_report_hash
 AND r.disposition='advanced' AND r.state=NEW.state AND r.terminal_kind=CASE NEW.state WHEN 'failed' THEN 'apply_failed_prewrite' ELSE NEW.state END
 AND r.receipt_id=NEW.receipt_id AND r.admission_id=NEW.admission_id AND r.admission_hash=n.admission_hash
 AND r.grant_id=NEW.grant_id AND r.grant_hash=NEW.grant_hash AND r.owner_generation=NEW.owner_generation
 AND n.admission_id=NEW.admission_id AND n.receipt_id=NEW.receipt_id AND n.payload_hash=NEW.payload_hash AND n.owner_generation=NEW.owner_generation)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_TERMINAL'); END;
CREATE TRIGGER support_config_report_binding BEFORE INSERT ON support_config_reports
WHEN NOT EXISTS(SELECT 1 FROM support_config_operations o JOIN support_config_admissions n ON n.tenant_id=o.tenant_id AND n.operation_id=o.operation_id
 WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.operation_id=NEW.operation_id AND o.case_id=NEW.case_id
 AND o.grant_id=NEW.grant_id AND o.grant_hash=NEW.grant_hash AND o.receipt_id=NEW.receipt_id AND o.admission_id=NEW.admission_id
 AND o.owner_generation=NEW.owner_generation AND n.admission_hash=NEW.admission_hash
 AND json_extract(NEW.outcome,'$.payload_hash')=o.payload_hash)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_REPORT_BINDING'); END;
CREATE TRIGGER support_config_grant_binding BEFORE UPDATE ON support_config_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM support_config_admissions n WHERE n.tenant_id=NEW.tenant_id AND n.device_id=NEW.device_id AND n.operation_id=NEW.operation_id
 AND n.case_id=NEW.case_id AND n.admission_id=NEW.admission_id AND n.receipt_id=NEW.receipt_id AND n.owner_generation=NEW.owner_generation
 AND n.payload_hash=NEW.payload_hash AND n.current_revision=NEW.base_revision
 AND json_extract(NEW.grant_payload,'$.operation_id')=NEW.operation_id AND json_extract(NEW.grant_payload,'$.payload_hash')=NEW.payload_hash
 AND json_extract(NEW.grant_payload,'$.receipt_id')=NEW.receipt_id AND json_extract(NEW.grant_payload,'$.admission_id')=NEW.admission_id
 AND json_extract(NEW.grant_payload,'$.owner_generation')=NEW.owner_generation AND json_extract(NEW.grant_payload,'$.current_revision')=NEW.base_revision
 AND json_extract(NEW.grant_payload,'$.grant_id')=NEW.grant_id AND json_extract(NEW.grant_payload,'$.grant_request_id')=NEW.grant_request_id
 AND json_extract(NEW.grant_payload,'$.expires_at')=NEW.grant_expires_at)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_GRANT_BINDING'); END;
CREATE TRIGGER support_config_hold_binding BEFORE INSERT ON support_config_integrity_holds
WHEN NOT EXISTS(SELECT 1 FROM support_config_operations o JOIN support_config_reports r ON r.tenant_id=o.tenant_id AND r.operation_id=o.operation_id
 WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.operation_id=NEW.operation_id AND o.case_id=NEW.case_id
 AND o.installation_id=NEW.installation_id AND o.environment=NEW.environment AND o.realm_epoch=NEW.realm_epoch
 AND o.payload_hash=NEW.payload_hash AND o.receipt_id=NEW.receipt_id AND o.admission_id=NEW.admission_id AND o.grant_id=NEW.grant_id
 AND r.outcome_hash=NEW.existing_hash)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_HOLD_BINDING'); END;
CREATE TRIGGER support_config_authority_monotonic BEFORE UPDATE ON support_config_authority
WHEN NEW.singleton IS NOT OLD.singleton OR NEW.policy_revision<=OLD.policy_revision OR NEW.updated_at<OLD.updated_at
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_AUTHORITY'); END;
CREATE TRIGGER support_config_case_invalidates_unconsumed AFTER UPDATE OF state,case_epoch ON support_cases
WHEN NEW.state!='open' OR NEW.case_epoch!=OLD.case_epoch
BEGIN
 UPDATE support_config_operations SET state=CASE WHEN NEW.state='expired' THEN 'expired' ELSE 'canceled' END,slot_held=0,updated_at=unixepoch()*1000
 WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id AND grant_id IS NULL AND state IN ('proposed','approved','queued','locally_admitted');
 UPDATE support_config_operations SET cleanup_requested=1,updated_at=MAX(updated_at,unixepoch()*1000)
 WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id AND grant_id IS NOT NULL AND cleanup_requested=0;
END;
CREATE TRIGGER support_config_authority_invalidates AFTER UPDATE ON support_config_authority
BEGIN
 UPDATE support_config_operations SET state='canceled',slot_held=0,updated_at=MAX(updated_at,unixepoch()*1000)
 WHERE grant_id IS NULL AND state IN ('proposed','approved','queued','locally_admitted')
 AND (realm_epoch!=NEW.realm_epoch OR config_authority_revision!=NEW.policy_revision OR config_authority_hash!=NEW.policy_hash);
 UPDATE support_config_operations SET cleanup_requested=1,updated_at=MAX(updated_at,unixepoch()*1000)
 WHERE grant_id IS NOT NULL AND cleanup_requested=0
 AND (realm_epoch!=NEW.realm_epoch OR config_authority_revision!=NEW.policy_revision OR config_authority_hash!=NEW.policy_hash);
END;
CREATE TRIGGER support_operations_config_cross_insert BEFORE INSERT ON support_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown') AND (EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')) OR EXISTS(SELECT 1 FROM support_config_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_operations_config_cross_update BEFORE UPDATE ON support_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown') AND (EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')) OR EXISTS(SELECT 1 FROM support_config_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_operations_config_limit BEFORE INSERT ON support_operations
WHEN ((SELECT COUNT(*) FROM support_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id))>=20
BEGIN SELECT RAISE(ABORT,'SUPPORT_CASE_OPERATION_LIMIT'); END;
CREATE TRIGGER support_operations_config_hold_insert BEFORE INSERT ON support_operations
WHEN EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_operations_config_hold_grant BEFORE UPDATE ON support_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL
 AND EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_restart_operations_config_cross_insert BEFORE INSERT ON support_restart_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown') AND (EXISTS(SELECT 1 FROM support_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')) OR EXISTS(SELECT 1 FROM support_config_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_restart_operations_config_cross_update BEFORE UPDATE ON support_restart_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown') AND (EXISTS(SELECT 1 FROM support_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')) OR EXISTS(SELECT 1 FROM support_config_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_restart_operations_config_limit BEFORE INSERT ON support_restart_operations
WHEN ((SELECT COUNT(*) FROM support_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id))>=20
BEGIN SELECT RAISE(ABORT,'SUPPORT_CASE_OPERATION_LIMIT'); END;
CREATE TRIGGER support_restart_operations_config_hold_insert BEFORE INSERT ON support_restart_operations
WHEN EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_restart_operations_config_hold_grant BEFORE UPDATE ON support_restart_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL
 AND EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_config_operations_config_cross_insert BEFORE INSERT ON support_config_operations
WHEN NEW.slot_held=1 AND (EXISTS(SELECT 1 FROM support_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')) OR EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_config_operations_config_cross_update BEFORE UPDATE ON support_config_operations
WHEN NEW.slot_held=1 AND (EXISTS(SELECT 1 FROM support_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')) OR EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_config_operations_config_limit BEFORE INSERT ON support_config_operations
WHEN ((SELECT COUNT(*) FROM support_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id))>=20
BEGIN SELECT RAISE(ABORT,'SUPPORT_CASE_OPERATION_LIMIT'); END;
CREATE TRIGGER support_config_operations_config_hold_insert BEFORE INSERT ON support_config_operations
WHEN EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_config_operations_config_hold_grant BEFORE UPDATE ON support_config_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL
 AND EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_config_authority_receipts_immutable BEFORE UPDATE ON support_config_authority_receipts BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IMMUTABLE'); END;
CREATE TRIGGER support_config_authority_receipts_retained BEFORE DELETE ON support_config_authority_receipts BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_authority_receipts_no_replace BEFORE INSERT ON support_config_authority_receipts
WHEN EXISTS(SELECT 1 FROM support_config_authority_receipts WHERE approval_id=NEW.approval_id OR realm_epoch=NEW.realm_epoch AND policy_revision=NEW.policy_revision)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_previews_immutable BEFORE UPDATE ON support_config_previews BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IMMUTABLE'); END;
CREATE TRIGGER support_config_previews_retained BEFORE DELETE ON support_config_previews BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_previews_no_replace BEFORE INSERT ON support_config_previews
WHEN EXISTS(SELECT 1 FROM support_config_previews WHERE tenant_id=NEW.tenant_id AND preview_id=NEW.preview_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_acceptances_immutable BEFORE UPDATE ON support_config_acceptances BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IMMUTABLE'); END;
CREATE TRIGGER support_config_acceptances_retained BEFORE DELETE ON support_config_acceptances BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_acceptances_no_replace BEFORE INSERT ON support_config_acceptances
WHEN EXISTS(SELECT 1 FROM support_config_acceptances WHERE tenant_id=NEW.tenant_id AND (device_id=NEW.device_id AND (accept_id=NEW.accept_id OR local_change_receipt_id=NEW.local_change_receipt_id) OR operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_admissions_immutable BEFORE UPDATE ON support_config_admissions BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IMMUTABLE'); END;
CREATE TRIGGER support_config_admissions_retained BEFORE DELETE ON support_config_admissions BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_admissions_no_replace BEFORE INSERT ON support_config_admissions
WHEN EXISTS(SELECT 1 FROM support_config_admissions WHERE tenant_id=NEW.tenant_id AND (device_id=NEW.device_id AND (admission_id=NEW.admission_id OR receipt_id=NEW.receipt_id) OR operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_requests_immutable BEFORE UPDATE ON support_config_requests BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IMMUTABLE'); END;
CREATE TRIGGER support_config_requests_retained BEFORE DELETE ON support_config_requests BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_requests_no_replace BEFORE INSERT ON support_config_requests
WHEN EXISTS(SELECT 1 FROM support_config_requests WHERE tenant_id=NEW.tenant_id AND device_id=NEW.device_id AND request_id=NEW.request_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_admin_requests_immutable BEFORE UPDATE ON support_config_admin_requests BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IMMUTABLE'); END;
CREATE TRIGGER support_config_admin_requests_retained BEFORE DELETE ON support_config_admin_requests BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_admin_requests_no_replace BEFORE INSERT ON support_config_admin_requests
WHEN EXISTS(SELECT 1 FROM support_config_admin_requests WHERE tenant_id=NEW.tenant_id AND request_id=NEW.request_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_reports_immutable BEFORE UPDATE ON support_config_reports BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IMMUTABLE'); END;
CREATE TRIGGER support_config_reports_retained BEFORE DELETE ON support_config_reports BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_reports_no_replace BEFORE INSERT ON support_config_reports
WHEN EXISTS(SELECT 1 FROM support_config_reports WHERE tenant_id=NEW.tenant_id AND (device_id=NEW.device_id AND report_id=NEW.report_id OR operation_id=NEW.operation_id AND sequence=NEW.sequence))
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_integrity_holds_immutable BEFORE UPDATE ON support_config_integrity_holds BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IMMUTABLE'); END;
CREATE TRIGGER support_config_integrity_holds_retained BEFORE DELETE ON support_config_integrity_holds BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_integrity_holds_no_replace BEFORE INSERT ON support_config_integrity_holds
WHEN EXISTS(SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=NEW.tenant_id AND (device_id=NEW.device_id OR hold_id=NEW.hold_id))
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_operation_no_replace BEFORE INSERT ON support_config_operations
WHEN EXISTS(SELECT 1 FROM support_config_operations o WHERE o.tenant_id=NEW.tenant_id AND
 (o.operation_id=NEW.operation_id OR o.proposal_id=NEW.proposal_id OR o.approval_id=NEW.approval_id OR o.grant_id=NEW.grant_id
  OR o.device_id=NEW.device_id AND o.receipt_id=NEW.receipt_id))
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_operation_initial BEFORE INSERT ON support_config_operations
WHEN NEW.state!='proposed' OR NEW.state_revision!=0 OR NEW.slot_held!=1 OR NEW.cleanup_requested!=0
 OR NEW.approval_id IS NOT NULL OR NEW.preview_id IS NOT NULL OR NEW.accept_id IS NOT NULL OR NEW.payload IS NOT NULL OR NEW.grant_id IS NOT NULL
 OR NEW.forward_report_id IS NOT NULL OR NEW.terminal_report_id IS NOT NULL OR NEW.observed_at IS NOT NULL
BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_INITIAL'); END;
CREATE TRIGGER support_config_operation_retained BEFORE DELETE ON support_config_operations BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
CREATE TRIGGER support_config_authority_no_replace BEFORE INSERT ON support_config_authority
WHEN EXISTS(SELECT 1 FROM support_config_authority) BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_IDENTITY_REUSED'); END;
CREATE TRIGGER support_config_authority_retained BEFORE DELETE ON support_config_authority BEGIN SELECT RAISE(ABORT,'SUPPORT_CONFIG_RETAINED'); END;
