CREATE TABLE inventory_policies (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, consent_revision TEXT NOT NULL,
 public_packages TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), epoch INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,device_id), FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TABLE inventory_snapshots (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, snapshot_id TEXT NOT NULL,
 snapshot_hash TEXT NOT NULL, page_count INTEGER NOT NULL CHECK(page_count BETWEEN 1 AND 32),
 metadata TEXT NOT NULL, fetched_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
 policy_epoch INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('receiving','complete','partial','rejected')),
 snapshot TEXT, PRIMARY KEY(tenant_id,device_id,snapshot_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TABLE inventory_pages (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, snapshot_id TEXT NOT NULL, page INTEGER NOT NULL,
 body_hash TEXT NOT NULL, content TEXT NOT NULL, PRIMARY KEY(tenant_id,device_id,snapshot_id,page),
 FOREIGN KEY(tenant_id,device_id,snapshot_id) REFERENCES inventory_snapshots(tenant_id,device_id,snapshot_id)
);
CREATE INDEX inventory_latest ON inventory_snapshots(tenant_id,device_id,fetched_at DESC);
CREATE TABLE intelligence_status (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, source TEXT NOT NULL CHECK(source IN ('OSV','KEV')),
 attempted_at INTEGER NOT NULL, fetched_at INTEGER, hash TEXT, source_revision TEXT,
 health TEXT NOT NULL CHECK(health IN ('fresh','stale','partial','unavailable')), inventory_hash TEXT,
 PRIMARY KEY(tenant_id,device_id,source), FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TABLE vulnerability_findings (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, finding_id TEXT NOT NULL,
 finding TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(tenant_id,device_id,finding_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
