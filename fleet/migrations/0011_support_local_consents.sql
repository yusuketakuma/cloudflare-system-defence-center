CREATE TABLE support_local_consents (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, accept_id TEXT NOT NULL,
 preview_id TEXT NOT NULL, case_id TEXT NOT NULL, case_epoch INTEGER NOT NULL CHECK(case_epoch>=1),
 local_consent_epoch INTEGER NOT NULL CHECK(local_consent_epoch>=1), device_epoch INTEGER NOT NULL CHECK(device_epoch>=1),
 key_id TEXT NOT NULL, claim_id TEXT NOT NULL, local_receipt_id TEXT NOT NULL,
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 binding_hash TEXT NOT NULL CHECK(length(binding_hash)=64 AND binding_hash NOT GLOB '*[^0-9a-f]*'),
 operator_refs TEXT NOT NULL CHECK(json_valid(operator_refs)), response TEXT NOT NULL CHECK(json_valid(response)),
 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,device_id,accept_id), UNIQUE(tenant_id,device_id,case_id,local_consent_epoch),
 UNIQUE(tenant_id,device_id,local_receipt_id),
 FOREIGN KEY(tenant_id,device_id,preview_id) REFERENCES support_consent_previews(tenant_id,device_id,preview_id)
);
