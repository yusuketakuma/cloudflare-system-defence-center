-- CEN02/07: global rollout/policy操作用の新permission 'release.rollout.manage' を
-- admin_scope_grants のCHECKへ追加する。既存行はそのまま引き継ぎ、自動付与はしない。
-- SQLiteはCHECK変更にtable再構築が必要なため、複製→改名で行う。
CREATE TABLE admin_scope_grants_v3 (
 tenant_id TEXT NOT NULL, grant_id TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 scope_kind TEXT NOT NULL CHECK(scope_kind IN ('installation','device')), device_id TEXT,
 permission TEXT NOT NULL CHECK(permission IN ('fleet.read','fleet.manage','inventory.read','inventory.manage','audit.read','export.read','notification.send','support.read','support.operate','lifecycle.manage','release.rollout.manage')),
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), realm_epoch TEXT NOT NULL,
 not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, created_at INTEGER NOT NULL,
 CHECK(scope_kind='installation' AND device_id IS NULL OR scope_kind='device' AND device_id IS NOT NULL),
 CHECK(expires_at>not_before),
 PRIMARY KEY(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,issuer,subject) REFERENCES admin_memberships(tenant_id,issuer,subject),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
INSERT INTO admin_scope_grants_v3 SELECT * FROM admin_scope_grants;
DROP TABLE admin_scope_grants;
ALTER TABLE admin_scope_grants_v3 RENAME TO admin_scope_grants;
CREATE INDEX admin_grant_subject ON admin_scope_grants(tenant_id,issuer,subject,permission,expires_at);
