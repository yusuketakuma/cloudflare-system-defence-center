-- mcs-auto v3 永続化(第3群): rollout create requestのdurable記録。
-- pilot_tenants選択とrequest_id冪等をcreate時点で固定するため、
-- RolloutCreateRequest全体をcreate_request_rawへ保存する。
ALTER TABLE mcs_rollouts ADD COLUMN request_id TEXT CHECK(request_id IS NULL OR length(request_id)=36);
ALTER TABLE mcs_rollouts ADD COLUMN create_request_raw TEXT CHECK(create_request_raw IS NULL OR (json_valid(create_request_raw) AND json_type(create_request_raw)='object' AND length(CAST(create_request_raw AS BLOB))<=16384));
CREATE UNIQUE INDEX mcs_rollouts_request_id ON mcs_rollouts(request_id) WHERE request_id IS NOT NULL;
-- CohortDevice.early_adopterはfreeze時のstanding consent由来で、stage判定まで保持する。
ALTER TABLE mcs_rollout_devices ADD COLUMN early_adopter INTEGER NOT NULL DEFAULT 0 CHECK(early_adopter IN (0,1));
