-- D1 supplies the transaction. Keep foreign_keys ON; every existing relation is NO ACTION.
PRAGMA defer_foreign_keys=ON;
CREATE TABLE _sdc_0005_assert(ok INTEGER NOT NULL CHECK(ok=1));
INSERT INTO _sdc_0005_assert SELECT foreign_keys FROM pragma_foreign_keys;
INSERT INTO _sdc_0005_assert SELECT CASE WHEN
 NOT EXISTS(SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view'))
 AND NOT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND tbl_name IN ('tenants','installations','admin_memberships') AND sql IS NOT NULL)
 -- D1 refuses pragma_foreign_key_list on its internal _cf_KV table (SQLITE_AUTH); every user table is still scanned.
 AND NOT EXISTS(SELECT 1 FROM sqlite_master m JOIN pragma_foreign_key_list(m.name) f WHERE m.type='table' AND m.name!='_cf_KV'
   AND f."table" IN ('tenants','installations','admin_memberships') AND (f.on_delete!='NO ACTION' OR f.on_update!='NO ACTION'))
 AND NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)
 THEN 1 ELSE 0 END;
CREATE TABLE _sdc_0005_tenants AS SELECT * FROM tenants;
CREATE TABLE _sdc_0005_installations AS SELECT * FROM installations;
CREATE TABLE _sdc_0005_memberships AS SELECT * FROM admin_memberships;
DROP TABLE admin_memberships;
DROP TABLE installations;
DROP TABLE tenants;
CREATE TABLE tenants (
 tenant_id TEXT PRIMARY KEY CHECK(length(tenant_id) BETWEEN 1 AND 64)
);
CREATE TABLE installations (
 tenant_id TEXT NOT NULL, installation_id TEXT NOT NULL CHECK(length(installation_id) BETWEEN 1 AND 64),
 environment TEXT NOT NULL, display_name TEXT NOT NULL,
 PRIMARY KEY(tenant_id,installation_id), UNIQUE(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
CREATE TABLE admin_memberships (
 tenant_id TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('operator_owner','tenant_admin','support_operator','auditor')),
 active INTEGER NOT NULL CHECK(active IN (0,1)),
 CHECK(role!='operator_owner' OR tenant_id='self'),
 PRIMARY KEY(tenant_id,issuer,subject), FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
INSERT INTO tenants SELECT * FROM _sdc_0005_tenants;
INSERT INTO installations SELECT * FROM _sdc_0005_installations;
INSERT INTO admin_memberships SELECT * FROM _sdc_0005_memberships;
INSERT INTO _sdc_0005_assert SELECT CASE WHEN
 (SELECT COUNT(*) FROM tenants)=(SELECT COUNT(*) FROM _sdc_0005_tenants)
 AND NOT EXISTS(SELECT tenant_id FROM tenants EXCEPT SELECT tenant_id FROM _sdc_0005_tenants)
 AND NOT EXISTS(SELECT tenant_id FROM _sdc_0005_tenants EXCEPT SELECT tenant_id FROM tenants)
 AND (SELECT COUNT(*) FROM installations)=(SELECT COUNT(*) FROM _sdc_0005_installations)
 AND NOT EXISTS(SELECT tenant_id,installation_id,environment,display_name FROM installations EXCEPT SELECT tenant_id,installation_id,environment,display_name FROM _sdc_0005_installations)
 AND NOT EXISTS(SELECT tenant_id,installation_id,environment,display_name FROM _sdc_0005_installations EXCEPT SELECT tenant_id,installation_id,environment,display_name FROM installations)
 AND (SELECT COUNT(*) FROM admin_memberships)=(SELECT COUNT(*) FROM _sdc_0005_memberships)
 AND NOT EXISTS(SELECT tenant_id,issuer,subject,role,active FROM admin_memberships EXCEPT SELECT tenant_id,issuer,subject,role,active FROM _sdc_0005_memberships)
 AND NOT EXISTS(SELECT tenant_id,issuer,subject,role,active FROM _sdc_0005_memberships EXCEPT SELECT tenant_id,issuer,subject,role,active FROM admin_memberships)
 THEN 1 ELSE 0 END;
DROP TABLE _sdc_0005_memberships;
DROP TABLE _sdc_0005_installations;
DROP TABLE _sdc_0005_tenants;
ALTER TABLE device_credentials ADD COLUMN realm_epoch TEXT;
ALTER TABLE enrollments ADD COLUMN realm_epoch TEXT;

CREATE TABLE realm_settings (
 realm_id INTEGER PRIMARY KEY CHECK(realm_id=1), realm_epoch TEXT,
 initialized INTEGER NOT NULL CHECK(initialized IN (0,1)),
 quarantine INTEGER NOT NULL CHECK(quarantine IN (0,1)), activated_at INTEGER,
 CHECK(initialized=0 AND realm_epoch IS NULL OR initialized=1 AND realm_epoch IS NOT NULL AND length(realm_epoch) BETWEEN 1 AND 128)
);
INSERT INTO realm_settings VALUES(1,NULL,0,1,NULL);

CREATE TABLE tenant_contracts (
 tenant_id TEXT PRIMARY KEY, state TEXT NOT NULL DEFAULT 'draft' CHECK(state IN ('draft','active','stopping','revoked','retention','deleted')),
 consent_revision TEXT, consent_scope TEXT, consented_at INTEGER, consent_expires_at INTEGER,
 administrator_ref TEXT, maintenance_ref TEXT, notification_ref TEXT, incident_ref TEXT,
 stop_ref TEXT, return_delete_ref TEXT, backup_ref TEXT,
 monthly_cost_limit_minor INTEGER CHECK(monthly_cost_limit_minor>=0),
 currency TEXT NOT NULL DEFAULT 'JPY' CHECK(currency IN ('JPY','USD')),
 policy_epoch INTEGER NOT NULL DEFAULT 1 CHECK(policy_epoch>=1), consent_epoch INTEGER NOT NULL DEFAULT 1 CHECK(consent_epoch>=1),
 heartbeat_days INTEGER NOT NULL DEFAULT 30 CHECK(heartbeat_days BETWEEN 0 AND 3650),
 inventory_days INTEGER NOT NULL DEFAULT 30 CHECK(inventory_days BETWEEN 0 AND 3650),
 audit_days INTEGER NOT NULL DEFAULT 180 CHECK(audit_days BETWEEN 0 AND 3650),
 finding_days INTEGER NOT NULL DEFAULT 180 CHECK(finding_days BETWEEN 0 AND 3650),
 diagnostic_days INTEGER NOT NULL DEFAULT 7 CHECK(diagnostic_days BETWEEN 0 AND 3650),
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, stopped_at INTEGER, revoked_at INTEGER, retention_until INTEGER,
 CHECK(state!='active' OR (COALESCE(length(consent_revision),0)>0 AND COALESCE(length(consent_scope),0)>0 AND consented_at IS NOT NULL AND consent_expires_at IS NOT NULL AND consent_expires_at>consented_at AND monthly_cost_limit_minor IS NOT NULL
   AND COALESCE(length(administrator_ref),0)>0 AND COALESCE(length(maintenance_ref),0)>0 AND COALESCE(length(notification_ref),0)>0 AND COALESCE(length(incident_ref),0)>0
   AND COALESCE(length(stop_ref),0)>0 AND COALESCE(length(return_delete_ref),0)>0 AND COALESCE(length(backup_ref),0)>0)),
 FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
CREATE TABLE admin_scope_grants (
 tenant_id TEXT NOT NULL, grant_id TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
 installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 scope_kind TEXT NOT NULL CHECK(scope_kind IN ('installation','device')), device_id TEXT,
 permission TEXT NOT NULL CHECK(permission IN ('fleet.read','fleet.manage','inventory.read','inventory.manage','audit.read','export.read','notification.send','support.read','support.operate','lifecycle.manage')),
 policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=1), realm_epoch TEXT NOT NULL,
 not_before INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, created_at INTEGER NOT NULL,
 CHECK(scope_kind='installation' AND device_id IS NULL OR scope_kind='device' AND device_id IS NOT NULL),
 CHECK(expires_at>not_before),
 PRIMARY KEY(tenant_id,grant_id),
 FOREIGN KEY(tenant_id,issuer,subject) REFERENCES admin_memberships(tenant_id,issuer,subject),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE INDEX admin_grant_subject ON admin_scope_grants(tenant_id,issuer,subject,permission,expires_at);
CREATE INDEX credential_device_scope ON device_credentials(device_id,key_id);
CREATE INDEX device_scope_identity ON devices(device_id);
ALTER TABLE devices ADD COLUMN last_state_hash TEXT;
CREATE TABLE heartbeat_transitions (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, transition_id TEXT NOT NULL, event_id TEXT NOT NULL,
 observed_at INTEGER NOT NULL, received_at INTEGER NOT NULL, summary TEXT NOT NULL, state_hash TEXT NOT NULL,
 PRIMARY KEY(tenant_id,device_id,transition_id), UNIQUE(tenant_id,device_id,event_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE INDEX heartbeat_transition_retention ON heartbeat_transitions(tenant_id,received_at);
ALTER TABLE vulnerability_findings ADD COLUMN resolved_at INTEGER;
UPDATE vulnerability_findings SET resolved_at=updated_at
 WHERE CASE WHEN json_valid(finding) THEN json_extract(finding,'$.resolution') ELSE NULL END IN ('fixed_verified','accepted_risk','withdrawn');
INSERT INTO _sdc_0005_assert SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check) THEN 1 ELSE 0 END;
DROP TABLE _sdc_0005_assert;
