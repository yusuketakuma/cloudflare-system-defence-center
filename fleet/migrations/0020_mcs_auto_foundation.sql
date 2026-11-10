-- mcs-auto v3 永続化(第1群): stream/publication/artifact/policy/enrollment。
-- 設計正本 contracts/mcs-auto/v3/sql/SCHEMA_DESIGN.md。既存table/migrationは変更しない。
-- scope列は product,trust_domain,environment,stream_id。UTC msはINTEGER、JSONは検証済みCJSON TEXT。
CREATE TABLE mcs_auto_streams (
 product TEXT NOT NULL CHECK(product='hermes-mcs'), trust_domain TEXT NOT NULL CHECK(length(trust_domain) BETWEEN 1 AND 128),
 environment TEXT NOT NULL CHECK(length(environment) BETWEEN 1 AND 128), stream_id TEXT NOT NULL CHECK(length(stream_id) BETWEEN 1 AND 128),
 next_code_seq INTEGER NOT NULL CHECK(typeof(next_code_seq)='integer' AND next_code_seq>=1),
 highest_reserved INTEGER NOT NULL CHECK(typeof(highest_reserved)='integer' AND highest_reserved>=0),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1), updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0),
 PRIMARY KEY(product,trust_domain,environment,stream_id)
);
CREATE TABLE mcs_auto_publications (
 publication_id TEXT PRIMARY KEY NOT NULL CHECK(length(publication_id)=36),
 product TEXT NOT NULL CHECK(product='hermes-mcs'), trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 repo_id INTEGER NOT NULL CHECK(typeof(repo_id)='integer' AND repo_id>0), tag TEXT NOT NULL CHECK(length(tag) BETWEEN 1 AND 64),
 tag_oid TEXT NOT NULL CHECK(length(tag_oid)=40 AND tag_oid NOT GLOB '*[^0-9a-f]*'),
 source_commit TEXT NOT NULL CHECK(length(source_commit)=40 AND source_commit NOT GLOB '*[^0-9a-f]*'),
 request_id TEXT NOT NULL CHECK(length(request_id)=36), request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
 publisher_policy_sha256 TEXT NOT NULL CHECK(length(publisher_policy_sha256)=64 AND publisher_policy_sha256 NOT GLOB '*[^0-9a-f]*'),
 publisher_identity TEXT NOT NULL CHECK(length(publisher_identity) BETWEEN 1 AND 256),
 acceptance_sha256 TEXT NOT NULL CHECK(length(acceptance_sha256)=64 AND acceptance_sha256 NOT GLOB '*[^0-9a-f]*'),
 phase TEXT NOT NULL CHECK(phase IN ('reserved','packaged','draft_created','assets_complete','published_unverified','registered','conflict')),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 fencing_token INTEGER NOT NULL CHECK(typeof(fencing_token)='integer' AND fencing_token>=1),
 code_seq INTEGER NOT NULL CHECK(typeof(code_seq)='integer' AND code_seq>=1),
 core_digest TEXT NOT NULL CHECK(length(core_digest)=64 AND core_digest NOT GLOB '*[^0-9a-f]*'),
 target_digest TEXT NOT NULL CHECK(length(target_digest)=64 AND target_digest NOT GLOB '*[^0-9a-f]*'),
 asset_set_sha256 TEXT NOT NULL CHECK(length(asset_set_sha256)=64 AND asset_set_sha256 NOT GLOB '*[^0-9a-f]*'),
 github_release_id INTEGER CHECK(github_release_id IS NULL OR (typeof(github_release_id)='integer' AND github_release_id>0)),
 lease_expires_at INTEGER NOT NULL CHECK(typeof(lease_expires_at)='integer' AND lease_expires_at>=0),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0), updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0),
 UNIQUE(repo_id,tag), UNIQUE(request_id), UNIQUE(product,trust_domain,environment,stream_id,code_seq)
);
CREATE TABLE mcs_auto_publication_records (
 publication_id TEXT PRIMARY KEY NOT NULL REFERENCES mcs_auto_publications(publication_id),
 repo_id INTEGER NOT NULL CHECK(typeof(repo_id)='integer' AND repo_id>0),
 github_release_id INTEGER NOT NULL CHECK(typeof(github_release_id)='integer' AND github_release_id>0),
 record_raw TEXT NOT NULL CHECK(json_valid(record_raw) AND json_type(record_raw)='object' AND length(CAST(record_raw AS BLOB))<=16384),
 record_sha256 TEXT NOT NULL CHECK(length(record_sha256)=64 AND record_sha256 NOT GLOB '*[^0-9a-f]*'),
 registered_at INTEGER NOT NULL CHECK(typeof(registered_at)='integer' AND registered_at>=0),
 suspend_epoch INTEGER NOT NULL CHECK(typeof(suspend_epoch)='integer' AND suspend_epoch>=0),
 UNIQUE(repo_id,github_release_id)
);
CREATE TABLE mcs_auto_objects (
 publication_id TEXT NOT NULL REFERENCES mcs_auto_publications(publication_id),
 object_sha256 TEXT NOT NULL CHECK(length(object_sha256)=64 AND object_sha256 NOT GLOB '*[^0-9a-f]*'),
 manifest_raw TEXT NOT NULL CHECK(json_valid(manifest_raw) AND json_type(manifest_raw)='object' AND length(CAST(manifest_raw AS BLOB))<=16384),
 manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
 size INTEGER NOT NULL CHECK(typeof(size)='integer' AND size>=0 AND size<=268435456),
 status TEXT NOT NULL CHECK(status IN ('incomplete','ready')),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 evidence_sha256 TEXT CHECK(evidence_sha256 IS NULL OR (length(evidence_sha256)=64 AND evidence_sha256 NOT GLOB '*[^0-9a-f]*')),
 retention_class TEXT NOT NULL CHECK(retention_class IN ('release','evidence')),
 PRIMARY KEY(publication_id,object_sha256)
);
CREATE TABLE mcs_auto_chunks (
 publication_id TEXT NOT NULL, object_sha256 TEXT NOT NULL,
 chunk_index INTEGER NOT NULL CHECK(typeof(chunk_index)='integer' AND chunk_index>=0 AND chunk_index<=15),
 chunk_sha256 TEXT NOT NULL CHECK(length(chunk_sha256)=64 AND chunk_sha256 NOT GLOB '*[^0-9a-f]*'),
 size INTEGER NOT NULL CHECK(typeof(size)='integer' AND size>0 AND size<=16777216),
 r2_key TEXT NOT NULL CHECK(length(r2_key) BETWEEN 1 AND 512),
 uploaded INTEGER NOT NULL CHECK(uploaded IN (0,1)),
 PRIMARY KEY(publication_id,object_sha256,chunk_index),
 FOREIGN KEY(publication_id,object_sha256) REFERENCES mcs_auto_objects(publication_id,object_sha256)
);
CREATE TABLE mcs_auto_policy_versions (
 policy_id TEXT NOT NULL CHECK(length(policy_id)=36), policy_revision INTEGER NOT NULL CHECK(typeof(policy_revision)='integer' AND policy_revision>=1),
 policy_raw TEXT NOT NULL CHECK(json_valid(policy_raw) AND json_type(policy_raw)='object' AND length(CAST(policy_raw AS BLOB))<=16384),
 policy_sha256 TEXT NOT NULL CHECK(length(policy_sha256)=64 AND policy_sha256 NOT GLOB '*[^0-9a-f]*'),
 approved_actor_ref TEXT NOT NULL CHECK(length(approved_actor_ref)=64 AND approved_actor_ref NOT GLOB '*[^0-9a-f]*'),
 approval_receipt_sha256 TEXT NOT NULL CHECK(length(approval_receipt_sha256)=64 AND approval_receipt_sha256 NOT GLOB '*[^0-9a-f]*'),
 valid_from INTEGER NOT NULL CHECK(typeof(valid_from)='integer' AND valid_from>=0),
 valid_until INTEGER CHECK(valid_until IS NULL OR (typeof(valid_until)='integer' AND valid_until>valid_from)),
 active INTEGER NOT NULL CHECK(active IN (0,1)),
 PRIMARY KEY(policy_id,policy_revision), UNIQUE(policy_sha256)
);
CREATE TABLE mcs_auto_enrollments (
 tenant_id TEXT NOT NULL, installation_id TEXT NOT NULL, device_id TEXT NOT NULL, realm_epoch TEXT NOT NULL,
 product TEXT NOT NULL CHECK(product='hermes-mcs'), trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 consent_id TEXT CHECK(consent_id IS NULL OR length(consent_id)=36), consent_sha256 TEXT CHECK(consent_sha256 IS NULL OR (length(consent_sha256)=64 AND consent_sha256 NOT GLOB '*[^0-9a-f]*')),
 consent_raw TEXT CHECK(consent_raw IS NULL OR (json_valid(consent_raw) AND json_type(consent_raw)='object' AND length(CAST(consent_raw AS BLOB))<=16384)),
 profile_sha256 TEXT CHECK(profile_sha256 IS NULL OR (length(profile_sha256)=64 AND profile_sha256 NOT GLOB '*[^0-9a-f]*')),
 local_consent_epoch INTEGER NOT NULL CHECK(typeof(local_consent_epoch)='integer' AND local_consent_epoch>=1),
 central_policy_epoch INTEGER NOT NULL CHECK(typeof(central_policy_epoch)='integer' AND central_policy_epoch>=1),
 state TEXT NOT NULL CHECK(state IN ('pending','active','revoked')),
 qualification_id TEXT, qualification_sha256 TEXT CHECK(qualification_sha256 IS NULL OR (length(qualification_sha256)=64 AND qualification_sha256 NOT GLOB '*[^0-9a-f]*')),
 pilot_opt_in INTEGER NOT NULL CHECK(pilot_opt_in IN (0,1)),
 enrollment_revision INTEGER NOT NULL CHECK(typeof(enrollment_revision)='integer' AND enrollment_revision>=1),
 expires_at INTEGER CHECK(expires_at IS NULL OR typeof(expires_at)='integer'),
 updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0),
 PRIMARY KEY(tenant_id,installation_id,device_id,realm_epoch)
);
CREATE TABLE mcs_auto_enrollment_proposals (
 tenant_id TEXT NOT NULL, proposal_id TEXT NOT NULL CHECK(length(proposal_id)=36),
 request_id TEXT NOT NULL CHECK(length(request_id)=36),
 proposal_raw TEXT NOT NULL CHECK(json_valid(proposal_raw) AND json_type(proposal_raw)='object' AND length(CAST(proposal_raw AS BLOB))<=16384),
 proposal_sha256 TEXT NOT NULL CHECK(length(proposal_sha256)=64 AND proposal_sha256 NOT GLOB '*[^0-9a-f]*'),
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 scope TEXT NOT NULL CHECK(json_valid(scope) AND json_type(scope)='object'),
 profile_sha256 TEXT NOT NULL CHECK(length(profile_sha256)=64 AND profile_sha256 NOT GLOB '*[^0-9a-f]*'),
 rollout_policy_sha256 TEXT NOT NULL CHECK(length(rollout_policy_sha256)=64 AND rollout_policy_sha256 NOT GLOB '*[^0-9a-f]*'),
 expected_enrollment_revision INTEGER NOT NULL CHECK(typeof(expected_enrollment_revision)='integer' AND expected_enrollment_revision>=0),
 expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>=0),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(tenant_id,proposal_id), UNIQUE(tenant_id,request_id)
);
CREATE TABLE mcs_auto_enrollment_receipts (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, request_id TEXT NOT NULL CHECK(length(request_id)=36),
 kind TEXT NOT NULL CHECK(kind IN ('preview','confirm','revoke')),
 body_sha256 TEXT NOT NULL CHECK(length(body_sha256)=64 AND body_sha256 NOT GLOB '*[^0-9a-f]*'),
 scope TEXT NOT NULL CHECK(json_valid(scope) AND json_type(scope)='object'),
 consent_receipt_sha256 TEXT CHECK(consent_receipt_sha256 IS NULL OR (length(consent_receipt_sha256)=64 AND consent_receipt_sha256 NOT GLOB '*[^0-9a-f]*')),
 response_raw TEXT NOT NULL CHECK(json_valid(response_raw) AND json_type(response_raw)='object' AND length(CAST(response_raw AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(tenant_id,device_id,request_id,kind)
);
