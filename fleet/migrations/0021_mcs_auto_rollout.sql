-- mcs-auto v3 永続化(第2群): rollout/assignment/operation/attempt/slot/outcome/health。
-- 設計正本 contracts/mcs-auto/v3/sql/SCHEMA_DESIGN.md。freeze後のUPDATE禁止はhandler側CASで担保する。
CREATE TABLE mcs_rollouts (
 rollout_id TEXT PRIMARY KEY NOT NULL CHECK(length(rollout_id)=36),
 product TEXT NOT NULL CHECK(product='hermes-mcs'), trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 publication_id TEXT NOT NULL REFERENCES mcs_auto_publications(publication_id),
 target_release_id TEXT NOT NULL CHECK(length(target_release_id)=64 AND target_release_id NOT GLOB '*[^0-9a-f]*'),
 rollout_policy_id TEXT NOT NULL, rollout_policy_revision INTEGER NOT NULL CHECK(rollout_policy_revision>=1),
 rollout_policy_sha256 TEXT NOT NULL CHECK(length(rollout_policy_sha256)=64 AND rollout_policy_sha256 NOT GLOB '*[^0-9a-f]*'),
 cohort_id TEXT NOT NULL CHECK(length(cohort_id)=36), cohort_sha256 TEXT CHECK(cohort_sha256 IS NULL OR (length(cohort_sha256)=64 AND cohort_sha256 NOT GLOB '*[^0-9a-f]*')),
 cohort_sealed INTEGER NOT NULL CHECK(cohort_sealed IN (0,1)),
 cohort_size INTEGER NOT NULL CHECK(typeof(cohort_size)='integer' AND cohort_size>=0),
 current_stage TEXT NOT NULL CHECK(current_stage IN ('self','pilot','pct10','pct50','general','paused','completed','cancelled')),
 status TEXT NOT NULL CHECK(status IN ('draft','active','paused','completed','cancelled')),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 authorization_epoch INTEGER NOT NULL CHECK(typeof(authorization_epoch)='integer' AND authorization_epoch>=1),
 allocation_epoch INTEGER NOT NULL CHECK(typeof(allocation_epoch)='integer' AND allocation_epoch>=1),
 health_revision INTEGER NOT NULL CHECK(typeof(health_revision)='integer' AND health_revision>=1),
 freeze_at INTEGER CHECK(freeze_at IS NULL OR typeof(freeze_at)='integer'),
 pause_reason TEXT CHECK(pause_reason IS NULL OR length(pause_reason)<=128),
 requires_manual_advance INTEGER NOT NULL CHECK(requires_manual_advance IN (0,1)),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0), updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0)
);
CREATE UNIQUE INDEX mcs_rollouts_active_scope ON mcs_rollouts(product,trust_domain,environment,stream_id) WHERE status='active';
CREATE TABLE mcs_rollout_tenants (
 rollout_id TEXT NOT NULL REFERENCES mcs_rollouts(rollout_id), tenant_id TEXT NOT NULL,
 pilot INTEGER NOT NULL CHECK(pilot IN (0,1)), rank INTEGER NOT NULL CHECK(typeof(rank)='integer' AND rank>=0),
 rank_sha256 TEXT NOT NULL CHECK(length(rank_sha256)=64 AND rank_sha256 NOT GLOB '*[^0-9a-f]*'),
 PRIMARY KEY(rollout_id,tenant_id), UNIQUE(rollout_id,rank)
);
CREATE TABLE mcs_rollout_devices (
 rollout_id TEXT NOT NULL, tenant_id TEXT NOT NULL, installation_id TEXT NOT NULL, device_id TEXT NOT NULL,
 product TEXT NOT NULL CHECK(product='hermes-mcs'), trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 realm_epoch TEXT NOT NULL,
 scope TEXT NOT NULL CHECK(json_valid(scope) AND json_type(scope)='object'),
 profile_sha256 TEXT NOT NULL CHECK(length(profile_sha256)=64 AND profile_sha256 NOT GLOB '*[^0-9a-f]*'),
 consent_sha256 TEXT CHECK(consent_sha256 IS NULL OR (length(consent_sha256)=64 AND consent_sha256 NOT GLOB '*[^0-9a-f]*')),
 qualification_sha256 TEXT CHECK(qualification_sha256 IS NULL OR (length(qualification_sha256)=64 AND qualification_sha256 NOT GLOB '*[^0-9a-f]*')),
 device_rank INTEGER NOT NULL CHECK(typeof(device_rank)='integer' AND device_rank>=0),
 eligibility_sha256 TEXT NOT NULL CHECK(length(eligibility_sha256)=64 AND eligibility_sha256 NOT GLOB '*[^0-9a-f]*'),
 PRIMARY KEY(rollout_id,tenant_id,installation_id,device_id)
);
CREATE TABLE mcs_rollout_waves (
 rollout_id TEXT NOT NULL, stage TEXT NOT NULL CHECK(stage IN ('self','pilot','pct10','pct50','general')),
 wave_index INTEGER NOT NULL CHECK(typeof(wave_index)='integer' AND wave_index>=0),
 member_set_sha256 TEXT NOT NULL CHECK(length(member_set_sha256)=64 AND member_set_sha256 NOT GLOB '*[^0-9a-f]*'),
 state TEXT NOT NULL CHECK(state IN ('forming','active','soaking','completed','paused')),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 soak_until INTEGER CHECK(soak_until IS NULL OR typeof(soak_until)='integer'),
 PRIMARY KEY(rollout_id,stage,wave_index)
);
CREATE TABLE mcs_rollout_assignments (
 assignment_id TEXT PRIMARY KEY NOT NULL CHECK(length(assignment_id)=36),
 rollout_id TEXT NOT NULL REFERENCES mcs_rollouts(rollout_id),
 tenant_id TEXT NOT NULL, installation_id TEXT NOT NULL, device_id TEXT NOT NULL,
 product TEXT NOT NULL CHECK(product='hermes-mcs'), trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 target_release_id TEXT NOT NULL CHECK(length(target_release_id)=64 AND target_release_id NOT GLOB '*[^0-9a-f]*'),
 profile_sha256 TEXT NOT NULL CHECK(length(profile_sha256)=64 AND profile_sha256 NOT GLOB '*[^0-9a-f]*'),
 assigned_stage TEXT NOT NULL CHECK(assigned_stage IN ('self','pilot','pct10','pct50','general')),
 wave_index INTEGER NOT NULL CHECK(typeof(wave_index)='integer' AND wave_index>=0),
 cohort_sha256 TEXT NOT NULL CHECK(length(cohort_sha256)=64 AND cohort_sha256 NOT GLOB '*[^0-9a-f]*'),
 rollout_policy_sha256 TEXT NOT NULL CHECK(length(rollout_policy_sha256)=64 AND rollout_policy_sha256 NOT GLOB '*[^0-9a-f]*'),
 allocation_epoch INTEGER NOT NULL CHECK(typeof(allocation_epoch)='integer' AND allocation_epoch>=1),
 assigned_at INTEGER NOT NULL CHECK(typeof(assigned_at)='integer' AND assigned_at>=0),
 start_by INTEGER CHECK(start_by IS NULL OR typeof(start_by)='integer'),
 status TEXT NOT NULL CHECK(status IN ('assigned','in_progress','completed','cancelled')),
 current_operation_id TEXT,
 UNIQUE(rollout_id,tenant_id,installation_id,device_id,profile_sha256)
);
CREATE TABLE mcs_auto_operations (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, operation_id TEXT NOT NULL CHECK(length(operation_id)=36),
 product TEXT NOT NULL CHECK(product='hermes-mcs'), trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 installation_id TEXT NOT NULL, realm_epoch TEXT NOT NULL,
 assignment_id TEXT, rollout_id TEXT, assigned_stage TEXT,
 target_release_id TEXT NOT NULL CHECK(length(target_release_id)=64 AND target_release_id NOT GLOB '*[^0-9a-f]*'),
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
 start_request_id TEXT, grant_id TEXT, grant_sha256 TEXT CHECK(grant_sha256 IS NULL OR (length(grant_sha256)=64 AND grant_sha256 NOT GLOB '*[^0-9a-f]*')),
 phase TEXT NOT NULL CHECK(phase IN ('signing_reserved','grant_issued','started','reported','verified','unknown','cancelled','released_prestart')),
 slot_held INTEGER NOT NULL CHECK(slot_held IN (0,1)),
 execution_revision INTEGER NOT NULL CHECK(typeof(execution_revision)='integer' AND execution_revision>=1),
 prepare_nonce TEXT CHECK(prepare_nonce IS NULL OR length(prepare_nonce)=64),
 grant_envelope TEXT CHECK(grant_envelope IS NULL OR (json_valid(grant_envelope) AND json_type(grant_envelope)='object' AND length(CAST(grant_envelope AS BLOB))<=16384)),
 issued_at INTEGER CHECK(issued_at IS NULL OR typeof(issued_at)='integer'), expires_at INTEGER CHECK(expires_at IS NULL OR typeof(expires_at)='integer'),
 known_facts TEXT CHECK(known_facts IS NULL OR (json_valid(known_facts) AND json_type(known_facts)='object' AND length(CAST(known_facts AS BLOB))<=8192)),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0), updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0),
 PRIMARY KEY(tenant_id,device_id,operation_id)
);
CREATE UNIQUE INDEX mcs_auto_operations_slot ON mcs_auto_operations(tenant_id,device_id) WHERE slot_held=1;
CREATE TABLE mcs_auto_start_requests (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, request_id TEXT NOT NULL CHECK(length(request_id)=36),
 operation_id TEXT NOT NULL CHECK(length(operation_id)=36),
 request_raw TEXT NOT NULL CHECK(json_valid(request_raw) AND json_type(request_raw)='object' AND length(CAST(request_raw AS BLOB))<=16384),
 request_sha256 TEXT NOT NULL CHECK(length(request_sha256)=64 AND request_sha256 NOT GLOB '*[^0-9a-f]*'),
 grant_raw TEXT CHECK(grant_raw IS NULL OR (json_valid(grant_raw) AND json_type(grant_raw)='object' AND length(CAST(grant_raw AS BLOB))<=16384)),
 response_sha256 TEXT CHECK(response_sha256 IS NULL OR (length(response_sha256)=64 AND response_sha256 NOT GLOB '*[^0-9a-f]*')),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(tenant_id,device_id,request_id), UNIQUE(tenant_id,device_id,operation_id)
);
CREATE TABLE mcs_auto_attempts (
 tenant_id TEXT NOT NULL, installation_id TEXT NOT NULL, device_id TEXT NOT NULL, attempt_key TEXT NOT NULL CHECK(length(attempt_key)=64),
 operation_id TEXT NOT NULL CHECK(length(operation_id)=36),
 target_release_id TEXT NOT NULL CHECK(length(target_release_id)=64 AND target_release_id NOT GLOB '*[^0-9a-f]*'),
 profile_sha256 TEXT NOT NULL CHECK(length(profile_sha256)=64 AND profile_sha256 NOT GLOB '*[^0-9a-f]*'),
 source_schema TEXT NOT NULL, target_schema TEXT NOT NULL, data_contract_sha256 TEXT NOT NULL CHECK(length(data_contract_sha256)=64 AND data_contract_sha256 NOT GLOB '*[^0-9a-f]*'),
 config_contract_sha256 TEXT NOT NULL CHECK(length(config_contract_sha256)=64 AND config_contract_sha256 NOT GLOB '*[^0-9a-f]*'),
 state TEXT NOT NULL CHECK(state IN ('reserved','consumed','spent','unknown','terminal')),
 reserved_at INTEGER NOT NULL CHECK(typeof(reserved_at)='integer' AND reserved_at>=0),
 terminal_at INTEGER CHECK(terminal_at IS NULL OR typeof(terminal_at)='integer'),
 PRIMARY KEY(tenant_id,installation_id,device_id,attempt_key)
);
CREATE TABLE mcs_auto_tenant_slots (
 tenant_id TEXT NOT NULL, environment TEXT NOT NULL,
 holder_operation_id TEXT NOT NULL CHECK(length(holder_operation_id)=36), holder_device_id TEXT NOT NULL,
 holder_assignment_id TEXT, acquired_at INTEGER NOT NULL CHECK(typeof(acquired_at)='integer' AND acquired_at>=0),
 PRIMARY KEY(tenant_id,environment)
);
CREATE TABLE mcs_auto_outcomes (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, report_id TEXT NOT NULL CHECK(length(report_id)=36),
 operation_id TEXT NOT NULL CHECK(length(operation_id)=36), report_sequence INTEGER NOT NULL CHECK(typeof(report_sequence)='integer' AND report_sequence>=1),
 report_raw TEXT NOT NULL CHECK(json_valid(report_raw) AND json_type(report_raw)='object' AND length(CAST(report_raw AS BLOB))<=16384),
 report_sha256 TEXT NOT NULL CHECK(length(report_sha256)=64 AND report_sha256 NOT GLOB '*[^0-9a-f]*'),
 grant_id TEXT NOT NULL, issued_grant_sha256 TEXT NOT NULL CHECK(length(issued_grant_sha256)=64 AND issued_grant_sha256 NOT GLOB '*[^0-9a-f]*'),
 received_at INTEGER NOT NULL CHECK(typeof(received_at)='integer' AND received_at>=0),
 adopted_state TEXT CHECK(adopted_state IS NULL OR adopted_state IN ('verified','unknown','cancelled_no_effect')),
 ack_evidence_sha256 TEXT CHECK(ack_evidence_sha256 IS NULL OR (length(ack_evidence_sha256)=64 AND ack_evidence_sha256 NOT GLOB '*[^0-9a-f]*')),
 PRIMARY KEY(tenant_id,device_id,report_id), UNIQUE(tenant_id,device_id,operation_id,report_sequence)
);
CREATE TABLE mcs_auto_abort_receipts (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, request_id TEXT NOT NULL CHECK(length(request_id)=36),
 operation_id TEXT NOT NULL, grant_id TEXT, prepare_nonce TEXT,
 receipt_id TEXT NOT NULL, receipt_raw TEXT NOT NULL CHECK(json_valid(receipt_raw) AND json_type(receipt_raw)='object' AND length(CAST(receipt_raw AS BLOB))<=16384),
 receipt_sha256 TEXT NOT NULL CHECK(length(receipt_sha256)=64 AND receipt_sha256 NOT GLOB '*[^0-9a-f]*'),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(tenant_id,device_id,request_id)
);
CREATE TABLE mcs_auto_health_heads (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, operation_id TEXT NOT NULL CHECK(length(operation_id)=36),
 latest_sequence INTEGER NOT NULL CHECK(typeof(latest_sequence)='integer' AND latest_sequence>=1),
 observation_sha256 TEXT NOT NULL CHECK(length(observation_sha256)=64 AND observation_sha256 NOT GLOB '*[^0-9a-f]*'),
 boot_id TEXT NOT NULL, runtime_generation INTEGER NOT NULL CHECK(typeof(runtime_generation)='integer' AND runtime_generation>=1),
 observed_at INTEGER NOT NULL CHECK(typeof(observed_at)='integer' AND observed_at>=0),
 received_at INTEGER NOT NULL CHECK(typeof(received_at)='integer' AND received_at>=0),
 healthy_since INTEGER CHECK(healthy_since IS NULL OR typeof(healthy_since)='integer'),
 status TEXT NOT NULL CHECK(status IN ('healthy','degraded','gap','unknown')),
 last_report_receipt_sha256 TEXT CHECK(last_report_receipt_sha256 IS NULL OR (length(last_report_receipt_sha256)=64 AND last_report_receipt_sha256 NOT GLOB '*[^0-9a-f]*')),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 PRIMARY KEY(tenant_id,device_id,operation_id)
);
CREATE TABLE mcs_rollout_health_evidence (
 rollout_id TEXT NOT NULL REFERENCES mcs_rollouts(rollout_id), stage TEXT NOT NULL,
 evidence_id TEXT NOT NULL CHECK(length(evidence_id)=36),
 aggregate_sha256 TEXT NOT NULL CHECK(length(aggregate_sha256)=64 AND aggregate_sha256 NOT GLOB '*[^0-9a-f]*'),
 coverage TEXT NOT NULL CHECK(json_valid(coverage) AND json_type(coverage)='object' AND length(CAST(coverage AS BLOB))<=8192),
 observed_from INTEGER NOT NULL, observed_until INTEGER NOT NULL CHECK(observed_until>=observed_from),
 counts TEXT NOT NULL CHECK(json_valid(counts) AND json_type(counts)='object' AND length(CAST(counts AS BLOB))<=4096),
 health_revision INTEGER NOT NULL CHECK(health_revision>=1),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(rollout_id,stage,evidence_id)
);
CREATE TABLE mcs_rollout_previews (
 preview_id TEXT PRIMARY KEY NOT NULL CHECK(length(preview_id)=36),
 rollout_id TEXT NOT NULL REFERENCES mcs_rollouts(rollout_id),
 action TEXT NOT NULL CHECK(action IN ('advance','pause','resume','cancel','exclude_unstarted')),
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 payload TEXT NOT NULL CHECK(json_valid(payload) AND json_type(payload)='object' AND length(CAST(payload AS BLOB))<=8192),
 payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
 expected_revision INTEGER NOT NULL CHECK(expected_revision>=1),
 expected_health_revision INTEGER NOT NULL CHECK(expected_health_revision>=1),
 expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>=0),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0)
);
CREATE TABLE mcs_rollout_actions (
 action_id TEXT PRIMARY KEY NOT NULL CHECK(length(action_id)=36),
 rollout_id TEXT NOT NULL REFERENCES mcs_rollouts(rollout_id),
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 auth_binding TEXT NOT NULL CHECK(json_valid(auth_binding) AND json_type(auth_binding)='object' AND length(CAST(auth_binding AS BLOB))<=4096),
 input_sha256 TEXT NOT NULL CHECK(length(input_sha256)=64 AND input_sha256 NOT GLOB '*[^0-9a-f]*'),
 preview_id TEXT, preview_sha256 TEXT CHECK(preview_sha256 IS NULL OR (length(preview_sha256)=64 AND preview_sha256 NOT GLOB '*[^0-9a-f]*')),
 before_epoch INTEGER NOT NULL CHECK(before_epoch>=1), after_epoch INTEGER NOT NULL CHECK(after_epoch>=1),
 reason TEXT NOT NULL CHECK(length(reason)<=256),
 receipt TEXT NOT NULL CHECK(json_valid(receipt) AND json_type(receipt)='object' AND length(CAST(receipt AS BLOB))<=8192),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0)
);
