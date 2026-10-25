CREATE TABLE request_limits (
 tenant_id TEXT PRIMARY KEY, fleet_day INTEGER NOT NULL CHECK(fleet_day>0),
 device_day INTEGER NOT NULL CHECK(device_day>0), fleet_month INTEGER NOT NULL CHECK(fleet_month>0),
 FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
CREATE TABLE admission_usage (
 tenant_id TEXT NOT NULL, resource TEXT NOT NULL, bucket TEXT NOT NULL, count INTEGER NOT NULL CHECK(count>=0),
 PRIMARY KEY(tenant_id,resource,bucket), FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
);
