-- 運営側テナント管理(内部admin API)の冪等要求記録。
-- self scope の operator_owner が発行する /admin/v1/tenancy/ mutation の
-- request_id+request_hash を dedupe し、同一hash再送へ保存済みresultを返す。
-- 対象tenantや結果本文は response JSON に保持し、contracts/ の公開schemaには含めない。
CREATE TABLE tenancy_admin_requests (
 tenant_id TEXT NOT NULL,
 request_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('tenants','installations','members','grants','grants/revoke','contracts/lifecycle')),
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 response TEXT NOT NULL CHECK(json_valid(response) AND json_type(response)='object' AND length(CAST(response AS BLOB))<=16384),
 commit_id TEXT NOT NULL,
 created_at INTEGER NOT NULL CHECK(created_at>=0),
 PRIMARY KEY(tenant_id,request_id)
);
CREATE INDEX tenancy_admin_requests_kind ON tenancy_admin_requests(tenant_id,kind,created_at);
