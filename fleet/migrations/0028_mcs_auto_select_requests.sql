-- C6 select: /v3/mcs/releases/select のrequest/body dedupe。
-- request_commits(24h)を越えて同request_idの保存応答を返す。selectはreadだが
-- SEM12「request_id/nonce/profileを保存要求に一致」のためrequest行を耐久化する。
CREATE TABLE mcs_auto_select_requests (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, request_id TEXT NOT NULL CHECK(length(request_id)=36),
 request_raw TEXT NOT NULL CHECK(json_valid(request_raw) AND json_type(request_raw)='object' AND length(CAST(request_raw AS BLOB))<=16384),
 request_sha256 TEXT NOT NULL CHECK(length(request_sha256)=64 AND request_sha256 NOT GLOB '*[^0-9a-f]*'),
 response_raw TEXT NOT NULL CHECK(json_valid(response_raw) AND json_type(response_raw)='object' AND length(CAST(response_raw AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(tenant_id,device_id,request_id)
);
