-- mcs-auto v3: RolloutPolicyのpreview→approve/revokeを結ぶdurable記録。
-- policy_versionsはglobal正本、previews/actionsはtenant帰属の操作証跡。
CREATE TABLE mcs_auto_policy_previews (
 preview_id TEXT PRIMARY KEY NOT NULL CHECK(length(preview_id)=36),
 action TEXT NOT NULL CHECK(action IN ('approve','revoke')),
 policy_id TEXT NOT NULL CHECK(length(policy_id)=36),
 policy_sha256 TEXT NOT NULL CHECK(length(policy_sha256)=64 AND policy_sha256 NOT GLOB '*[^0-9a-f]*'),
 policy_revision INTEGER NOT NULL CHECK(typeof(policy_revision)='integer' AND policy_revision>=1),
 policy_raw TEXT NOT NULL CHECK(json_valid(policy_raw) AND json_type(policy_raw)='object' AND length(CAST(policy_raw AS BLOB))<=16384),
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 expected_policy_revision INTEGER NOT NULL CHECK(typeof(expected_policy_revision)='integer' AND expected_policy_revision>=0),
 preview_raw TEXT NOT NULL CHECK(json_valid(preview_raw) AND json_type(preview_raw)='object' AND length(CAST(preview_raw AS BLOB))<=16384),
 expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>=0),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0)
);
CREATE TABLE mcs_auto_policy_actions (
 tenant_id TEXT NOT NULL, request_id TEXT NOT NULL CHECK(length(request_id)=36),
 action TEXT NOT NULL CHECK(action IN ('approve','revoke')),
 policy_id TEXT NOT NULL CHECK(length(policy_id)=36),
 policy_sha256 TEXT NOT NULL CHECK(length(policy_sha256)=64 AND policy_sha256 NOT GLOB '*[^0-9a-f]*'),
 preview_id TEXT NOT NULL CHECK(length(preview_id)=36),
 body_sha256 TEXT NOT NULL CHECK(length(body_sha256)=64 AND body_sha256 NOT GLOB '*[^0-9a-f]*'),
 receipt_raw TEXT NOT NULL CHECK(json_valid(receipt_raw) AND json_type(receipt_raw)='object' AND length(CAST(receipt_raw AS BLOB))<=8192),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(tenant_id,request_id)
);
