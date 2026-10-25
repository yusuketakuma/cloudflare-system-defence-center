CREATE TABLE support_consent_previews (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, preview_id TEXT NOT NULL,
 case_id TEXT NOT NULL, key_id TEXT NOT NULL, claim_id TEXT NOT NULL,
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
 payload TEXT NOT NULL CHECK(json_valid(payload)), response TEXT NOT NULL CHECK(json_valid(response)),
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,preview_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id)
);
CREATE INDEX support_preview_case ON support_consent_previews(tenant_id,device_id,case_id);
