-- R5b central only (docs/design/r5b-central-layout.md). No authority, owner or device registration is seeded; every row is retained.
-- Record shapes, hashes and current authority belong to the authenticated handler; these guards also protect the shared
-- device slot, holds and history from an older binary.
CREATE TABLE release_apply_authority (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), realm_epoch TEXT NOT NULL CHECK(length(realm_epoch) BETWEEN 1 AND 128),
 policy_revision INTEGER NOT NULL CHECK(typeof(policy_revision)='integer' AND policy_revision>=1),
 policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64 AND policy_hash NOT GLOB '*[^0-9a-f]*'), updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0)
);
CREATE TABLE release_apply_authority_receipts (
 approval_id TEXT PRIMARY KEY NOT NULL, payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
 realm_epoch TEXT NOT NULL, policy_revision INTEGER NOT NULL CHECK(policy_revision>=1),
 policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64 AND policy_hash NOT GLOB '*[^0-9a-f]*'), created_at INTEGER NOT NULL CHECK(created_at>=0),
 UNIQUE(realm_epoch,policy_revision), UNIQUE(realm_epoch,policy_revision,policy_hash)
);
CREATE TABLE release_apply_plan_reports (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, report_id TEXT NOT NULL, case_id TEXT NOT NULL, installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 key_id TEXT NOT NULL, claim_id TEXT NOT NULL, local_planning_consent_id TEXT NOT NULL,
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), report_hash TEXT NOT NULL CHECK(length(report_hash)=64 AND report_hash NOT GLOB '*[^0-9a-f]*'),
 plan TEXT NOT NULL CHECK(json_valid(plan) AND json_type(plan)='object' AND length(CAST(plan AS BLOB))<=8192),
 state TEXT NOT NULL CHECK(json_valid(state) AND json_type(state)='object' AND length(CAST(state AS BLOB))<=8192),
 context TEXT NOT NULL CHECK(json_valid(context) AND json_type(context)='object' AND length(CAST(context AS BLOB))<=8192),
 plan_hash TEXT NOT NULL CHECK(length(plan_hash)=64 AND plan_hash NOT GLOB '*[^0-9a-f]*'), trust_digest TEXT NOT NULL CHECK(length(trust_digest)=64 AND trust_digest NOT GLOB '*[^0-9a-f]*'),
 response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(created_at>=0), expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,report_id), UNIQUE(tenant_id,report_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id),
 CHECK(COALESCE(json_extract(plan,'$.tenant')=tenant_id AND json_extract(plan,'$.device_id')=device_id AND json_extract(plan,'$.trust_digest')=trust_digest
  AND json_extract(plan,'$.expires_at')=expires_at AND json_extract(state,'$.device_id')=device_id,0))
);
CREATE TABLE release_apply_operations (
 tenant_id TEXT NOT NULL CHECK(tenant_id='self'), operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, device_id TEXT NOT NULL, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 realm_epoch TEXT NOT NULL, policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), device_epoch INTEGER NOT NULL CHECK(device_epoch>=1),
 case_epoch INTEGER NOT NULL CHECK(case_epoch>=1), local_consent_epoch INTEGER NOT NULL CHECK(local_consent_epoch>=1),
 product TEXT NOT NULL CHECK(product='hermes-mcs'), trust_domain TEXT NOT NULL, stream_id TEXT NOT NULL,
 trust_digest TEXT NOT NULL CHECK(length(trust_digest)=64 AND trust_digest NOT GLOB '*[^0-9a-f]*'), root_version INTEGER NOT NULL CHECK(root_version>=1), metadata_epoch INTEGER NOT NULL CHECK(metadata_epoch>=1),
 release_id TEXT NOT NULL CHECK(length(release_id)=64 AND release_id NOT GLOB '*[^0-9a-f]*'), manifest_digest TEXT NOT NULL CHECK(length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
 target_code_seq INTEGER NOT NULL CHECK(target_code_seq>=1), plan_id TEXT NOT NULL, plan_hash TEXT NOT NULL CHECK(length(plan_hash)=64 AND plan_hash NOT GLOB '*[^0-9a-f]*'),
 plan_report_id TEXT NOT NULL, window_starts_at INTEGER NOT NULL, window_ends_at INTEGER NOT NULL CHECK(window_ends_at>window_starts_at),
 apply_authority_revision INTEGER NOT NULL CHECK(apply_authority_revision>=1), apply_authority_hash TEXT NOT NULL CHECK(length(apply_authority_hash)=64 AND apply_authority_hash NOT GLOB '*[^0-9a-f]*'),
 device_registration_id TEXT NOT NULL, verified_result_supported INTEGER NOT NULL CHECK(verified_result_supported IN (0,1)),
 proposal_id TEXT NOT NULL, request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'), requested_by TEXT NOT NULL CHECK(length(requested_by)=64 AND requested_by NOT GLOB '*[^0-9a-f]*'),
 requester_issuer TEXT NOT NULL, requester_subject TEXT NOT NULL,
 intent TEXT NOT NULL CHECK(json_valid(intent) AND json_type(intent)='object' AND length(CAST(intent AS BLOB))<=8192), intent_hash TEXT NOT NULL CHECK(length(intent_hash)=64 AND intent_hash NOT GLOB '*[^0-9a-f]*'),
 approval_id TEXT, approval_request_hash TEXT, approval_hash TEXT, approval TEXT CHECK(approval IS NULL OR (json_valid(approval) AND json_type(approval)='object' AND length(CAST(approval AS BLOB))<=8192)),
 approver_issuer TEXT, approver_subject TEXT, change_consent_id TEXT,
 preview_id TEXT, preview_payload_hash TEXT, accept_id TEXT, local_change_receipt_id TEXT, local_change_receipt_hash TEXT,
 payload TEXT CHECK(payload IS NULL OR (json_valid(payload) AND json_type(payload)='object' AND length(CAST(payload AS BLOB))<=8192)), payload_hash TEXT,
 envelope TEXT CHECK(envelope IS NULL OR (json_valid(envelope) AND json_type(envelope)='object' AND length(CAST(envelope AS BLOB))<=16384)),
 receipt_id TEXT, admission_id TEXT, owner_generation TEXT CHECK(owner_generation IS NULL OR (length(owner_generation)=32 AND owner_generation NOT GLOB '*[^0-9a-f]*')),
 grant_request_id TEXT, grant_id TEXT, grant_payload TEXT CHECK(grant_payload IS NULL OR (json_valid(grant_payload) AND json_type(grant_payload)='object' AND length(CAST(grant_payload AS BLOB))<=8192)),
 grant_hash TEXT, grant_envelope TEXT CHECK(grant_envelope IS NULL OR (json_valid(grant_envelope) AND json_type(grant_envelope)='object' AND length(CAST(grant_envelope AS BLOB))<=16384)), grant_expires_at INTEGER,
 state TEXT NOT NULL DEFAULT 'proposed' CHECK(state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','succeeded','failed','unknown','canceled','expired','stale')),
 state_revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(state_revision)='integer' AND state_revision>=0),
 slot_held INTEGER NOT NULL DEFAULT 1 CHECK(slot_held IN (0,1)), released_prestart INTEGER NOT NULL DEFAULT 0 CHECK(released_prestart IN (0,1)),
 known_facts TEXT NOT NULL DEFAULT '{"installed_code_seq":null,"installed_release_id":null,"start_receipt_id":null,"started_at":null,"verified_at":null}'
  CHECK(json_valid(known_facts) AND json_type(known_facts)='object'),
 forward_report_id TEXT, forward_report_hash TEXT, observed_at INTEGER,
 created_at INTEGER NOT NULL CHECK(created_at>=0), expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,operation_id), UNIQUE(tenant_id,operation_id,device_id,case_id),
 UNIQUE(tenant_id,proposal_id), UNIQUE(tenant_id,approval_id), UNIQUE(tenant_id,device_id,receipt_id), UNIQUE(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,case_id,installation_id,environment,device_id) REFERENCES support_cases(tenant_id,case_id,installation_id,environment,device_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES enrollments(tenant_id,claim_id),
 FOREIGN KEY(tenant_id,device_id,plan_report_id) REFERENCES release_apply_plan_reports(tenant_id,device_id,report_id),
 FOREIGN KEY(realm_epoch,apply_authority_revision,apply_authority_hash) REFERENCES release_apply_authority_receipts(realm_epoch,policy_revision,policy_hash),
 CHECK(typeof(created_at)='integer' AND typeof(updated_at)='integer' AND updated_at>=created_at AND typeof(expires_at)='integer'
  AND expires_at BETWEEN created_at+60000 AND created_at+1800000 AND expires_at<=window_ends_at),
 CHECK((approval_id IS NULL AND approval_request_hash IS NULL AND approval_hash IS NULL AND approval IS NULL AND approver_issuer IS NULL AND approver_subject IS NULL AND change_consent_id IS NULL)
  OR (approval_id IS NOT NULL AND approval_request_hash IS NOT NULL AND approval_hash IS NOT NULL AND approval IS NOT NULL AND approver_issuer IS NOT NULL AND approver_subject IS NOT NULL AND change_consent_id IS NOT NULL)),
 CHECK((preview_id IS NULL AND preview_payload_hash IS NULL) OR (preview_id IS NOT NULL AND preview_payload_hash IS NOT NULL AND approval_id IS NOT NULL)),
 CHECK((accept_id IS NULL AND local_change_receipt_id IS NULL AND local_change_receipt_hash IS NULL AND payload IS NULL AND payload_hash IS NULL AND envelope IS NULL)
  OR (accept_id IS NOT NULL AND local_change_receipt_id IS NOT NULL AND local_change_receipt_hash IS NOT NULL AND payload IS NOT NULL AND payload_hash IS NOT NULL AND envelope IS NOT NULL AND preview_id IS NOT NULL)),
 CHECK((receipt_id IS NULL AND admission_id IS NULL AND owner_generation IS NULL) OR (receipt_id IS NOT NULL AND admission_id IS NOT NULL AND owner_generation IS NOT NULL AND payload_hash IS NOT NULL)),
 CHECK((grant_id IS NULL AND grant_request_id IS NULL AND grant_payload IS NULL AND grant_hash IS NULL AND grant_envelope IS NULL AND grant_expires_at IS NULL)
  OR (grant_id IS NOT NULL AND grant_request_id IS NOT NULL AND grant_payload IS NOT NULL AND grant_hash IS NOT NULL AND grant_envelope IS NOT NULL AND grant_expires_at IS NOT NULL AND admission_id IS NOT NULL AND grant_expires_at<=expires_at)),
 CHECK((forward_report_id IS NULL AND forward_report_hash IS NULL) OR (forward_report_id IS NOT NULL AND forward_report_hash IS NOT NULL)),
 -- Slot rule (design §6): pregrant terminals, a definite pre-start failure, or a capability-backed success release it; nothing else.
 CHECK((grant_id IS NULL AND forward_report_id IS NULL AND released_prestart=0
   AND ((state IN ('proposed','approved','queued','locally_admitted') AND slot_held=1) OR (state IN ('canceled','expired','stale') AND slot_held=0)))
  OR (grant_id IS NOT NULL AND state IN ('grant_consumed','running','succeeded','failed','unknown')
   AND (slot_held=1 OR (state='failed' AND released_prestart=1) OR (state='succeeded' AND verified_result_supported=1 AND released_prestart=0)))),
 CHECK(released_prestart=0 OR (state='failed' AND slot_held=0 AND json_extract(known_facts,'$.started_at') IS NULL AND json_extract(known_facts,'$.start_receipt_id') IS NULL
  AND json_extract(known_facts,'$.verified_at') IS NULL AND json_extract(known_facts,'$.installed_release_id') IS NULL AND json_extract(known_facts,'$.installed_code_seq') IS NULL)),
 CHECK(COALESCE(json_extract(intent,'$.schema_version')='sdc.release.apply-intent.v1'
  AND json_extract(intent,'$.tenant')=tenant_id AND json_extract(intent,'$.installation')=installation_id AND json_extract(intent,'$.environment')=environment
  AND json_extract(intent,'$.device_id')=device_id AND json_extract(intent,'$.case_id')=case_id AND json_extract(intent,'$.operation_id')=operation_id
  AND json_extract(intent,'$.key_id')=key_id AND json_extract(intent,'$.claim_id')=claim_id AND json_extract(intent,'$.realm_epoch')=realm_epoch
  AND json_extract(intent,'$.policy_epoch')=policy_epoch AND json_extract(intent,'$.device_epoch')=device_epoch
  AND json_extract(intent,'$.case_epoch')=case_epoch AND json_extract(intent,'$.local_consent_epoch')=local_consent_epoch
  AND json_extract(intent,'$.product')=product AND json_extract(intent,'$.trust_domain')=trust_domain AND json_extract(intent,'$.stream_id')=stream_id
  AND json_extract(intent,'$.trust_digest')=trust_digest AND json_extract(intent,'$.root_version')=root_version AND json_extract(intent,'$.metadata_epoch')=metadata_epoch
  AND json_extract(intent,'$.release_id')=release_id AND json_extract(intent,'$.manifest_digest')=manifest_digest AND json_extract(intent,'$.target_code_seq')=target_code_seq
  AND json_extract(intent,'$.plan_id')=plan_id AND json_extract(intent,'$.plan_hash')=plan_hash AND json_extract(intent,'$.plan_report_id')=plan_report_id
  AND json_extract(intent,'$.window.starts_at')=window_starts_at AND json_extract(intent,'$.window.ends_at')=window_ends_at
  AND json_extract(intent,'$.requested_by')=requested_by AND json_extract(intent,'$.issued_at')=created_at AND json_extract(intent,'$.expires_at')=expires_at,0))
);
CREATE UNIQUE INDEX release_apply_one_unresolved_device ON release_apply_operations(tenant_id,device_id) WHERE slot_held=1;
CREATE INDEX release_apply_case ON release_apply_operations(tenant_id,case_id,created_at);
CREATE INDEX release_apply_expiry ON release_apply_operations(tenant_id,expires_at) WHERE grant_id IS NULL AND slot_held=1;
CREATE INDEX release_apply_scope ON release_apply_operations(product,trust_domain,environment,stream_id) WHERE grant_id IS NULL AND slot_held=1;
CREATE TABLE release_apply_previews (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, preview_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
 payload TEXT NOT NULL CHECK(json_valid(payload) AND json_type(payload)='object' AND length(CAST(payload AS BLOB))<=8192),
 envelope TEXT NOT NULL CHECK(json_valid(envelope) AND json_type(envelope)='object' AND length(CAST(envelope AS BLOB))<=16384),
 response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(created_at>=0), expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,preview_id), UNIQUE(tenant_id,preview_id), UNIQUE(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES release_apply_operations(tenant_id,operation_id,device_id,case_id)
);
CREATE TABLE release_apply_acceptances (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, accept_id TEXT NOT NULL, operation_id TEXT NOT NULL, preview_id TEXT NOT NULL, case_id TEXT NOT NULL, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 local_change_receipt_id TEXT NOT NULL, local_change_receipt_hash TEXT NOT NULL CHECK(length(local_change_receipt_hash)=64 AND local_change_receipt_hash NOT GLOB '*[^0-9a-f]*'),
 local_change_receipt TEXT NOT NULL CHECK(json_valid(local_change_receipt) AND json_type(local_change_receipt)='object' AND length(CAST(local_change_receipt AS BLOB))<=8192),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 acceptance TEXT NOT NULL CHECK(json_valid(acceptance) AND json_type(acceptance)='object' AND length(CAST(acceptance AS BLOB))<=8192),
 response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(created_at>=0), expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,accept_id), UNIQUE(tenant_id,operation_id), UNIQUE(tenant_id,device_id,local_change_receipt_id),
 FOREIGN KEY(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id) REFERENCES release_apply_previews(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id)
);
CREATE TABLE release_apply_admissions (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, admission_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 receipt_id TEXT NOT NULL, owner_generation TEXT NOT NULL CHECK(length(owner_generation)=32 AND owner_generation NOT GLOB '*[^0-9a-f]*'),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'), body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 admission TEXT NOT NULL CHECK(json_valid(admission) AND json_type(admission)='object' AND length(CAST(admission AS BLOB))<=8192),
 response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,device_id,admission_id), UNIQUE(tenant_id,operation_id), UNIQUE(tenant_id,device_id,receipt_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES release_apply_operations(tenant_id,operation_id,device_id,case_id)
);
CREATE TABLE release_apply_requests (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, request_id TEXT NOT NULL, case_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('plan_report','preview','accept','poll','admit','grant','report','status')),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'), operation_id TEXT, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 commit_id TEXT NOT NULL, created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,device_id,request_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES release_apply_operations(tenant_id,operation_id,device_id,case_id)
);
CREATE TABLE release_apply_admin_requests (
 tenant_id TEXT NOT NULL, request_id TEXT NOT NULL, case_id TEXT NOT NULL, operation_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('propose','approve','revoke')), body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 commit_id TEXT NOT NULL, created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,request_id), FOREIGN KEY(tenant_id,operation_id) REFERENCES release_apply_operations(tenant_id,operation_id)
);
CREATE TABLE release_apply_reports (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, report_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 receipt_id TEXT NOT NULL, admission_id TEXT NOT NULL, grant_id TEXT NOT NULL, body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 report_hash TEXT NOT NULL CHECK(length(report_hash)=64 AND report_hash NOT GLOB '*[^0-9a-f]*'),
 report TEXT NOT NULL CHECK(json_valid(report) AND json_type(report)='object' AND length(CAST(report AS BLOB))<=16384),
 sequence INTEGER NOT NULL CHECK(typeof(sequence)='integer' AND sequence>=1),
 reported_state TEXT NOT NULL CHECK(reported_state IN ('running','succeeded','failed','unknown')), adopted_state TEXT NOT NULL CHECK(adopted_state IN ('running','succeeded','failed','unknown')),
 disposition TEXT NOT NULL CHECK(disposition IN ('advanced','history')), observed_at INTEGER NOT NULL CHECK(observed_at>=0), created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,device_id,report_id), UNIQUE(tenant_id,operation_id,sequence), UNIQUE(tenant_id,operation_id,report_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES release_apply_operations(tenant_id,operation_id,device_id,case_id),
 CHECK(COALESCE(json_extract(report,'$.report_id')=report_id AND json_extract(report,'$.operation_id')=operation_id AND json_extract(report,'$.receipt_id')=receipt_id
  AND json_extract(report,'$.grant_id')=grant_id AND json_extract(report,'$.sequence')=sequence AND json_extract(report,'$.state')=reported_state
  AND json_extract(report,'$.observed_at')=observed_at,0))
);
CREATE TABLE release_apply_integrity_holds (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, hold_id TEXT NOT NULL, operation_id TEXT NOT NULL, case_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL, realm_epoch TEXT NOT NULL,
 payload_hash TEXT NOT NULL, receipt_id TEXT NOT NULL, admission_id TEXT NOT NULL, grant_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence>=1), incoming_hash TEXT NOT NULL CHECK(length(incoming_hash)=64 AND incoming_hash NOT GLOB '*[^0-9a-f]*'),
 reason TEXT NOT NULL CHECK(reason IN ('SEQUENCE_CONFLICT','FACT_CONFLICT','TERMINAL_CONFLICT','PRESTART_CONFLICT')), created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,device_id), UNIQUE(tenant_id,hold_id),
 FOREIGN KEY(tenant_id,operation_id,device_id,case_id) REFERENCES release_apply_operations(tenant_id,operation_id,device_id,case_id)
);

CREATE TRIGGER release_apply_operation_identity BEFORE UPDATE ON release_apply_operations
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.operation_id IS NOT OLD.operation_id OR NEW.case_id IS NOT OLD.case_id
 OR NEW.installation_id IS NOT OLD.installation_id OR NEW.environment IS NOT OLD.environment OR NEW.device_id IS NOT OLD.device_id
 OR NEW.key_id IS NOT OLD.key_id OR NEW.claim_id IS NOT OLD.claim_id OR NEW.realm_epoch IS NOT OLD.realm_epoch
 OR NEW.policy_epoch IS NOT OLD.policy_epoch OR NEW.device_epoch IS NOT OLD.device_epoch OR NEW.case_epoch IS NOT OLD.case_epoch
 OR NEW.local_consent_epoch IS NOT OLD.local_consent_epoch OR NEW.product IS NOT OLD.product OR NEW.trust_domain IS NOT OLD.trust_domain
 OR NEW.stream_id IS NOT OLD.stream_id OR NEW.trust_digest IS NOT OLD.trust_digest OR NEW.root_version IS NOT OLD.root_version
 OR NEW.metadata_epoch IS NOT OLD.metadata_epoch OR NEW.release_id IS NOT OLD.release_id OR NEW.manifest_digest IS NOT OLD.manifest_digest
 OR NEW.target_code_seq IS NOT OLD.target_code_seq OR NEW.plan_id IS NOT OLD.plan_id OR NEW.plan_hash IS NOT OLD.plan_hash
 OR NEW.plan_report_id IS NOT OLD.plan_report_id OR NEW.window_starts_at IS NOT OLD.window_starts_at OR NEW.window_ends_at IS NOT OLD.window_ends_at
 OR NEW.apply_authority_revision IS NOT OLD.apply_authority_revision OR NEW.apply_authority_hash IS NOT OLD.apply_authority_hash
 OR NEW.device_registration_id IS NOT OLD.device_registration_id OR NEW.verified_result_supported IS NOT OLD.verified_result_supported
 OR NEW.proposal_id IS NOT OLD.proposal_id OR NEW.request_hash IS NOT OLD.request_hash OR NEW.requested_by IS NOT OLD.requested_by
 OR NEW.requester_issuer IS NOT OLD.requester_issuer OR NEW.requester_subject IS NOT OLD.requester_subject
 OR NEW.intent IS NOT OLD.intent OR NEW.intent_hash IS NOT OLD.intent_hash OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
 OR (OLD.approval_id IS NOT NULL AND (NEW.approval_id IS NOT OLD.approval_id OR NEW.approval_request_hash IS NOT OLD.approval_request_hash OR NEW.approval_hash IS NOT OLD.approval_hash
   OR NEW.approval IS NOT OLD.approval OR NEW.approver_issuer IS NOT OLD.approver_issuer OR NEW.approver_subject IS NOT OLD.approver_subject OR NEW.change_consent_id IS NOT OLD.change_consent_id))
 OR (OLD.preview_id IS NOT NULL AND (NEW.preview_id IS NOT OLD.preview_id OR NEW.preview_payload_hash IS NOT OLD.preview_payload_hash))
 OR (OLD.accept_id IS NOT NULL AND (NEW.accept_id IS NOT OLD.accept_id OR NEW.local_change_receipt_id IS NOT OLD.local_change_receipt_id
   OR NEW.local_change_receipt_hash IS NOT OLD.local_change_receipt_hash OR NEW.payload IS NOT OLD.payload OR NEW.payload_hash IS NOT OLD.payload_hash OR NEW.envelope IS NOT OLD.envelope))
 OR (OLD.receipt_id IS NOT NULL AND (NEW.receipt_id IS NOT OLD.receipt_id OR NEW.admission_id IS NOT OLD.admission_id OR NEW.owner_generation IS NOT OLD.owner_generation))
 OR (OLD.grant_id IS NOT NULL AND (NEW.grant_id IS NOT OLD.grant_id OR NEW.grant_request_id IS NOT OLD.grant_request_id OR NEW.grant_payload IS NOT OLD.grant_payload
   OR NEW.grant_hash IS NOT OLD.grant_hash OR NEW.grant_envelope IS NOT OLD.grant_envelope OR NEW.grant_expires_at IS NOT OLD.grant_expires_at))
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IDENTITY'); END;
-- Monotonic state: revision/time forward, slot never re-held, released_prestart never cleared, no return to pregrant, terminals fixed, known facts null->value only.
CREATE TRIGGER release_apply_operation_state BEFORE UPDATE ON release_apply_operations
WHEN NEW.state_revision<OLD.state_revision OR NEW.updated_at<OLD.updated_at OR NEW.slot_held>OLD.slot_held OR NEW.released_prestart<OLD.released_prestart
 OR (OLD.observed_at IS NOT NULL AND (NEW.observed_at IS NULL OR NEW.observed_at<OLD.observed_at))
 OR (OLD.state IN ('succeeded','failed','canceled','expired','stale') AND (NEW.state IS NOT OLD.state OR NEW.forward_report_id IS NOT OLD.forward_report_id))
 OR (OLD.grant_id IS NOT NULL AND NEW.state IN ('proposed','approved','queued','locally_admitted','canceled','expired','stale'))
 OR (OLD.state='unknown' AND NEW.state='running')
 OR EXISTS(SELECT 1 FROM json_each(OLD.known_facts) f WHERE f.value IS NOT NULL AND json_extract(NEW.known_facts,'$.'||f.key) IS NOT f.value)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_STATE'); END;
CREATE TRIGGER release_apply_grant_binding BEFORE UPDATE ON release_apply_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM release_apply_admissions n WHERE n.tenant_id=NEW.tenant_id AND n.device_id=NEW.device_id AND n.operation_id=NEW.operation_id
 AND n.case_id=NEW.case_id AND n.admission_id=NEW.admission_id AND n.receipt_id=NEW.receipt_id AND n.owner_generation=NEW.owner_generation AND n.payload_hash=NEW.payload_hash
 AND json_extract(NEW.grant_payload,'$.operation_id')=NEW.operation_id AND json_extract(NEW.grant_payload,'$.payload_hash')=NEW.payload_hash
 AND json_extract(NEW.grant_payload,'$.receipt_id')=NEW.receipt_id AND json_extract(NEW.grant_payload,'$.admission_id')=NEW.admission_id
 AND json_extract(NEW.grant_payload,'$.owner_generation')=NEW.owner_generation AND json_extract(NEW.grant_payload,'$.grant_id')=NEW.grant_id
 AND json_extract(NEW.grant_payload,'$.grant_request_id')=NEW.grant_request_id AND json_extract(NEW.grant_payload,'$.expires_at')=NEW.grant_expires_at
 AND json_extract(NEW.grant_payload,'$.trust_digest')=NEW.trust_digest AND json_extract(NEW.grant_payload,'$.plan_hash')=NEW.plan_hash)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_GRANT_BINDING'); END;
CREATE TRIGGER release_apply_forward_binding BEFORE UPDATE ON release_apply_operations
WHEN NEW.forward_report_id IS NOT NULL AND NEW.forward_report_id IS NOT OLD.forward_report_id AND NOT EXISTS(
 SELECT 1 FROM release_apply_reports r WHERE r.tenant_id=NEW.tenant_id AND r.device_id=NEW.device_id AND r.operation_id=NEW.operation_id AND r.case_id=NEW.case_id
 AND r.report_id=NEW.forward_report_id AND r.report_hash=NEW.forward_report_hash AND r.disposition='advanced' AND r.receipt_id=NEW.receipt_id
 AND r.admission_id=NEW.admission_id AND r.grant_id=NEW.grant_id AND r.adopted_state=NEW.state AND r.sequence=NEW.state_revision AND r.observed_at=NEW.observed_at)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_FORWARD'); END;
CREATE TRIGGER release_apply_report_binding BEFORE INSERT ON release_apply_reports
WHEN NOT EXISTS(SELECT 1 FROM release_apply_operations o JOIN release_apply_admissions n ON n.tenant_id=o.tenant_id AND n.operation_id=o.operation_id
 WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.operation_id=NEW.operation_id AND o.case_id=NEW.case_id AND o.grant_id=NEW.grant_id
 AND o.receipt_id=NEW.receipt_id AND o.admission_id=NEW.admission_id AND n.admission_id=NEW.admission_id AND json_extract(NEW.report,'$.payload_hash')=o.payload_hash)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_REPORT_BINDING'); END;
CREATE TRIGGER release_apply_hold_binding BEFORE INSERT ON release_apply_integrity_holds
WHEN NOT EXISTS(SELECT 1 FROM release_apply_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.operation_id=NEW.operation_id
 AND o.case_id=NEW.case_id AND o.installation_id=NEW.installation_id AND o.environment=NEW.environment AND o.realm_epoch=NEW.realm_epoch
 AND o.payload_hash=NEW.payload_hash AND o.receipt_id=NEW.receipt_id AND o.admission_id=NEW.admission_id AND o.grant_id=NEW.grant_id)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_HOLD_BINDING'); END;
CREATE TRIGGER release_apply_authority_monotonic BEFORE UPDATE ON release_apply_authority
WHEN NEW.singleton IS NOT OLD.singleton OR NEW.policy_revision<=OLD.policy_revision OR NEW.updated_at<OLD.updated_at
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_AUTHORITY'); END;
CREATE TRIGGER release_apply_authority_retained BEFORE DELETE ON release_apply_authority BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_operations_retained BEFORE DELETE ON release_apply_operations BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_authority_receipts_immutable BEFORE UPDATE ON release_apply_authority_receipts BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_authority_receipts_retained BEFORE DELETE ON release_apply_authority_receipts BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_plan_reports_immutable BEFORE UPDATE ON release_apply_plan_reports BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_plan_reports_retained BEFORE DELETE ON release_apply_plan_reports BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_previews_immutable BEFORE UPDATE ON release_apply_previews BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_previews_retained BEFORE DELETE ON release_apply_previews BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_acceptances_immutable BEFORE UPDATE ON release_apply_acceptances BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_acceptances_retained BEFORE DELETE ON release_apply_acceptances BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_admissions_immutable BEFORE UPDATE ON release_apply_admissions BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_admissions_retained BEFORE DELETE ON release_apply_admissions BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_requests_immutable BEFORE UPDATE ON release_apply_requests BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_requests_retained BEFORE DELETE ON release_apply_requests BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_admin_requests_immutable BEFORE UPDATE ON release_apply_admin_requests BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_admin_requests_retained BEFORE DELETE ON release_apply_admin_requests BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_reports_immutable BEFORE UPDATE ON release_apply_reports BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_reports_retained BEFORE DELETE ON release_apply_reports BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;
CREATE TRIGGER release_apply_holds_immutable BEFORE UPDATE ON release_apply_integrity_holds BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_IMMUTABLE'); END;
CREATE TRIGGER release_apply_holds_retained BEFORE DELETE ON release_apply_integrity_holds BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_RETAINED'); END;

-- Pregrant reservations end on case close/epoch change or a new apply authority. A Trust change is refused at the grant CAS
-- (RELEASE_TRUST_STALE) and the reservation ends at its expiry (design §5); no trigger is put on the R5a tables.
CREATE TRIGGER release_apply_case_invalidates_unconsumed AFTER UPDATE OF state,case_epoch ON support_cases
WHEN NEW.state!='open' OR NEW.case_epoch!=OLD.case_epoch
BEGIN
 UPDATE release_apply_operations SET state=CASE WHEN NEW.state='expired' THEN 'expired' ELSE 'canceled' END,slot_held=0,updated_at=MAX(updated_at,unixepoch()*1000)
 WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id AND grant_id IS NULL AND state IN ('proposed','approved','queued','locally_admitted');
END;
CREATE TRIGGER release_apply_authority_invalidates AFTER UPDATE ON release_apply_authority
BEGIN
 UPDATE release_apply_operations SET state='canceled',slot_held=0,updated_at=MAX(updated_at,unixepoch()*1000)
 WHERE grant_id IS NULL AND state IN ('proposed','approved','queued','locally_admitted')
 AND (realm_epoch!=NEW.realm_epoch OR apply_authority_revision!=NEW.policy_revision OR apply_authority_hash!=NEW.policy_hash);
END;

-- Four families, one unresolved slot per device and at most 20 operations per case (design §5).
CREATE TRIGGER release_apply_cross_insert BEFORE INSERT ON release_apply_operations
WHEN NEW.slot_held=1 AND (EXISTS(SELECT 1 FROM support_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown'))
 OR EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown'))
 OR EXISTS(SELECT 1 FROM support_config_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1))
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER release_apply_case_limit BEFORE INSERT ON release_apply_operations
WHEN (SELECT COUNT(*) FROM support_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)
 +(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM release_apply_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)>=20
BEGIN SELECT RAISE(ABORT,'SUPPORT_CASE_OPERATION_LIMIT'); END;
CREATE TRIGGER release_apply_hold_insert BEFORE INSERT ON release_apply_operations
WHEN EXISTS(SELECT 1 FROM release_apply_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
 OR EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_INTEGRITY_HOLD'); END;
CREATE TRIGGER release_apply_hold_grant BEFORE UPDATE ON release_apply_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL AND (EXISTS(SELECT 1 FROM release_apply_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
 OR EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id))
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_operations_release_apply_cross_insert BEFORE INSERT ON support_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown') AND EXISTS(SELECT 1 FROM release_apply_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1)
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_operations_release_apply_cross_update BEFORE UPDATE ON support_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown') AND EXISTS(SELECT 1 FROM release_apply_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1)
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_operations_release_apply_limit BEFORE INSERT ON support_operations
WHEN (SELECT COUNT(*) FROM support_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)
 +(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM release_apply_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)>=20
BEGIN SELECT RAISE(ABORT,'SUPPORT_CASE_OPERATION_LIMIT'); END;
CREATE TRIGGER support_operations_release_apply_hold_insert BEFORE INSERT ON support_operations
WHEN EXISTS(SELECT 1 FROM release_apply_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_operations_release_apply_hold_grant BEFORE UPDATE ON support_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL AND EXISTS(SELECT 1 FROM release_apply_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_restart_operations_release_apply_cross_insert BEFORE INSERT ON support_restart_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown') AND EXISTS(SELECT 1 FROM release_apply_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1)
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_restart_operations_release_apply_cross_update BEFORE UPDATE ON support_restart_operations
WHEN NEW.state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown') AND EXISTS(SELECT 1 FROM release_apply_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1)
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_restart_operations_release_apply_limit BEFORE INSERT ON support_restart_operations
WHEN (SELECT COUNT(*) FROM support_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)
 +(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM release_apply_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)>=20
BEGIN SELECT RAISE(ABORT,'SUPPORT_CASE_OPERATION_LIMIT'); END;
CREATE TRIGGER support_restart_operations_release_apply_hold_insert BEFORE INSERT ON support_restart_operations
WHEN EXISTS(SELECT 1 FROM release_apply_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_restart_operations_release_apply_hold_grant BEFORE UPDATE ON support_restart_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL AND EXISTS(SELECT 1 FROM release_apply_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_config_operations_release_apply_cross_insert BEFORE INSERT ON support_config_operations
WHEN NEW.slot_held=1 AND EXISTS(SELECT 1 FROM release_apply_operations o WHERE o.tenant_id=NEW.tenant_id AND o.device_id=NEW.device_id AND o.slot_held=1)
BEGIN SELECT RAISE(ABORT,'SUPPORT_DEVICE_UNRESOLVED'); END;
CREATE TRIGGER support_config_operations_release_apply_limit BEFORE INSERT ON support_config_operations
WHEN (SELECT COUNT(*) FROM support_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)
 +(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)+(SELECT COUNT(*) FROM release_apply_operations WHERE tenant_id=NEW.tenant_id AND case_id=NEW.case_id)>=20
BEGIN SELECT RAISE(ABORT,'SUPPORT_CASE_OPERATION_LIMIT'); END;
CREATE TRIGGER support_config_operations_release_apply_hold_insert BEFORE INSERT ON support_config_operations
WHEN EXISTS(SELECT 1 FROM release_apply_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_INTEGRITY_HOLD'); END;
CREATE TRIGGER support_config_operations_release_apply_hold_grant BEFORE UPDATE ON support_config_operations
WHEN OLD.grant_id IS NULL AND NEW.grant_id IS NOT NULL AND EXISTS(SELECT 1 FROM release_apply_integrity_holds h WHERE h.tenant_id=NEW.tenant_id AND h.device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'RELEASE_APPLY_INTEGRITY_HOLD'); END;
