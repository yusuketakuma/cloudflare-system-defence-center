-- C7: RolloutView/契約enumへスキーマCHECKを揃える。
-- statusは契約の7値(draft|active|awaiting_approval|paused|cancelling|cancelled|completed)、
-- stageは5値(self|pilot|pct10|pct50|general)に限定する。旧CHECKはpaused/completed/cancelledを
-- stage側へ混在させ、awaiting_approval/cancellingをstatus側から欠いていた。
-- assignmentへdeferred_no_grant/excluded_before_grantを追加する(exclude-unstarted用)。
-- SQLiteはCHECK変更にtable再構築が必要。子表のFK参照名を書き換えないよう
-- foreign_keys=OFFで旧表を退避名へrenameしてから新表を正名で作る。
PRAGMA foreign_keys=OFF;
PRAGMA legacy_alter_table=ON;
ALTER TABLE mcs_rollouts RENAME TO mcs_rollouts_legacy;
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
 current_stage TEXT NOT NULL CHECK(current_stage IN ('self','pilot','pct10','pct50','general')),
 status TEXT NOT NULL CHECK(status IN ('draft','active','awaiting_approval','paused','cancelling','cancelled','completed')),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 authorization_epoch INTEGER NOT NULL CHECK(typeof(authorization_epoch)='integer' AND authorization_epoch>=1),
 allocation_epoch INTEGER NOT NULL CHECK(typeof(allocation_epoch)='integer' AND allocation_epoch>=1),
 health_revision INTEGER NOT NULL CHECK(typeof(health_revision)='integer' AND health_revision>=1),
 freeze_at INTEGER CHECK(freeze_at IS NULL OR typeof(freeze_at)='integer'),
 pause_reason TEXT CHECK(pause_reason IS NULL OR length(pause_reason)<=128),
 pre_pause_status TEXT CHECK(pre_pause_status IS NULL OR pre_pause_status IN ('active','awaiting_approval')),
 requires_manual_advance INTEGER NOT NULL CHECK(requires_manual_advance IN (0,1)),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0), updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0),
 request_id TEXT CHECK(request_id IS NULL OR length(request_id)=36),
 create_request_raw TEXT CHECK(create_request_raw IS NULL OR (json_valid(create_request_raw) AND json_type(create_request_raw)='object' AND length(CAST(create_request_raw AS BLOB))<=16384))
);
INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,publication_id,target_release_id,
 rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,cohort_id,cohort_sha256,cohort_sealed,cohort_size,
 current_stage,status,revision,authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,
 requires_manual_advance,created_at,updated_at,request_id,create_request_raw)
 SELECT rollout_id,product,trust_domain,environment,stream_id,publication_id,target_release_id,
 rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,cohort_id,cohort_sha256,cohort_sealed,cohort_size,
 current_stage,status,revision,authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,
 requires_manual_advance,created_at,updated_at,request_id,create_request_raw FROM mcs_rollouts_legacy;
DROP TABLE mcs_rollouts_legacy;
CREATE UNIQUE INDEX mcs_rollouts_active_scope ON mcs_rollouts(product,trust_domain,environment,stream_id) WHERE status='active';
CREATE UNIQUE INDEX mcs_rollouts_request_id ON mcs_rollouts(request_id) WHERE request_id IS NOT NULL;

ALTER TABLE mcs_rollout_assignments RENAME TO mcs_rollout_assignments_legacy;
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
 status TEXT NOT NULL CHECK(status IN ('assigned','in_progress','completed','cancelled','deferred_no_grant','excluded_before_grant')),
 current_operation_id TEXT,
 UNIQUE(rollout_id,tenant_id,installation_id,device_id,profile_sha256)
);
INSERT INTO mcs_rollout_assignments SELECT * FROM mcs_rollout_assignments_legacy;
DROP TABLE mcs_rollout_assignments_legacy;
PRAGMA legacy_alter_table=OFF;

-- preview.actionへactivate_selfを追加する(契約enumは6値)。
ALTER TABLE mcs_rollout_previews RENAME TO mcs_rollout_previews_legacy;
CREATE TABLE mcs_rollout_previews (
 preview_id TEXT PRIMARY KEY NOT NULL CHECK(length(preview_id)=36),
 rollout_id TEXT NOT NULL REFERENCES mcs_rollouts(rollout_id),
 action TEXT NOT NULL CHECK(action IN ('activate_self','advance','pause','resume','cancel','exclude_unstarted')),
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 payload TEXT NOT NULL CHECK(json_valid(payload) AND json_type(payload)='object' AND length(CAST(payload AS BLOB))<=8192),
 payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
 expected_revision INTEGER NOT NULL CHECK(expected_revision>=1),
 expected_health_revision INTEGER NOT NULL CHECK(expected_health_revision>=1),
 expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>=0),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0)
);
INSERT INTO mcs_rollout_previews SELECT * FROM mcs_rollout_previews_legacy;
DROP TABLE mcs_rollout_previews_legacy;
PRAGMA foreign_keys=ON;
