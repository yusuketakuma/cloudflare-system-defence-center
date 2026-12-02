-- 全顧客の稼働状態だけを読む global permission 'fleet.health.read' を admin_scope_grants のCHECKへ追加する（ADR-0017）。
-- 0024（release.rollout.manage）と同じ方法: SQLiteはCHECK変更にtable再構築が必要なため、複製→改名で行う。
-- 既存行はそのまま引き継ぎ、自動付与はしない。grantは tenant_id='self' の行として、運用者が明示的に発行する。
CREATE TABLE admin_scope_grants_v4 (
 tenant_id TEXT NOT NULL, grant_id TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 scope_kind TEXT NOT NULL CHECK(scope_kind IN ('installation','device')), device_id TEXT,
 permission TEXT NOT NULL CHECK(permission IN ('fleet.read','fleet.manage','inventory.read','inventory.manage','audit.read','export.read','notification.send','support.read','support.operate','lifecycle.manage','release.rollout.manage','fleet.health.read')),
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), realm_epoch TEXT NOT NULL,
 not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, created_at INTEGER NOT NULL,
 CHECK(scope_kind='installation' AND device_id IS NULL OR scope_kind='device' AND device_id IS NOT NULL),
 CHECK(expires_at>not_before),
 CHECK(permission!='fleet.health.read' OR tenant_id='self' AND scope_kind='installation'),
 PRIMARY KEY(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,issuer,subject) REFERENCES admin_memberships(tenant_id,issuer,subject),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
INSERT INTO admin_scope_grants_v4 SELECT * FROM admin_scope_grants;
DROP TABLE admin_scope_grants;
ALTER TABLE admin_scope_grants_v4 RENAME TO admin_scope_grants;
CREATE INDEX admin_grant_subject ON admin_scope_grants(tenant_id,issuer,subject,permission,expires_at);
