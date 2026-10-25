import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { NOW, fleetDatabase, fleetEnv } from './support.js';
import { adminScopeGuard, tenantRealmGuard, lookupMembership, resolveDeviceScope, credentialRealmGuard } from '../fleet/tenancy.js';

const migration=readFileSync(new URL('../fleet/migrations/0005_tenancy.sql',import.meta.url),'utf8');
const sql=(db,text,...args)=>db.sqlite.prepare(text).run(...args);
const ISSUER='https://synthetic.cloudflareaccess.com';
const actor=(subject='synthetic-support')=>({issuer:ISSUER,subject,expiresAt:NOW+86400000});
const scope=(tenant='tenant-a',installation='installation-a',environment='production')=>({tenant,installation,environment});
function apply(db) {
  if(!db.sqlite.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='realm_settings'").get())db.sqlite.exec(`BEGIN;\n${migration}\nCOMMIT;`);
}
async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());apply(db);let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1'};
  sql(db,"UPDATE realm_settings SET realm_epoch=?,initialized=1,quarantine=0,activated_at=? WHERE realm_id=1",env.REALM_EPOCH,now);
  const devices={};
  for(const [tenant,installation]of [['tenant-a','installation-a'],['tenant-b','installation-b']]) {
    sql(db,'INSERT INTO tenants VALUES(?)',tenant);
    sql(db,"INSERT INTO installations VALUES(?,?,'production','Synthetic installation')",tenant,installation);
    sql(db,`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','synthetic-consent-1','versions-process-public-inventory-v1',?,?,'synthetic_admin_ref','synthetic_maintenance_ref','synthetic_notification_ref','synthetic_incident_ref','synthetic_stop_ref','synthetic_return_ref','synthetic_backup_ref',0,?,?)`,tenant,now-1,now+86400000,now,now);
    for(const [subject,role]of [['synthetic-support','support_operator'],['synthetic-admin','tenant_admin'],['synthetic-auditor','auditor']])sql(db,'INSERT INTO admin_memberships VALUES(?,?,?,?,1)',tenant,ISSUER,subject,role);
    const device=crypto.randomUUID(),key=crypto.randomUUID();devices[tenant]={device_id:device,key_id:key};
    sql(db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'production','Synthetic device','active',?)",tenant,device,installation,now);
    sql(db,"INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active','synthetic-ciphertext','synthetic-kek','synthetic-fingerprint',?,?)",tenant,device,key,now,env.REALM_EPOCH);
  }
  const grant=({tenant='tenant-a',installation='installation-a',environment='production',device=devices[tenant].device_id,permission='fleet.read',subject='synthetic-support',kind='device',expires=now+3600000,realm=env.REALM_EPOCH,policy=1}={})=>{
    const id=crypto.randomUUID();sql(db,`INSERT INTO admin_scope_grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?)`,
      tenant,id,ISSUER,subject,installation,environment,kind,kind==='device'?device:null,permission,policy,realm,now-1,expires,now);return id;
  };
  const permits=(s,identity,options={})=>{const guard=adminScopeGuard(env,s,identity,options);
    if(options.resourceAlias)return db.sqlite.prepare(`SELECT ${options.resourceAlias}.device_id FROM devices ${options.resourceAlias} WHERE ${guard.sql} ORDER BY ${options.resourceAlias}.device_id`).all(...guard.args).map(r=>r.device_id);
    return db.sqlite.prepare(`SELECT CASE WHEN (${guard.sql}) THEN 1 ELSE 0 END AS permitted`).get(...guard.args).permitted===1;
  };
  return {db,env,devices,grant,permits,advance:ms=>{now+=ms;}};
}

test('R3 T31 source device credential determines tenant scope and rejects ambiguous device identifiers',async t=>{
  const x=await setup(t),id=x.devices['tenant-a'];
  assert.deepEqual(await resolveDeviceScope(x.db,id,x.env),{...scope(),device:id.device_id});
  await assert.rejects(resolveDeviceScope(x.db,{...id,tenant_id:'tenant-b',key_id:crypto.randomUUID()},x.env),/SCOPE_DENIED/);
  sql(x.db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-b',?,'installation-b','production','Synthetic duplicate','pending',?)",id.device_id,NOW);
  await assert.rejects(resolveDeviceScope(x.db,id,x.env),/SCOPE_DENIED/);
});

test('R3 T31 current membership alone cannot grant support unrestricted customer access',async t=>{
  const x=await setup(t);x.grant();
  assert.equal(x.permits(scope(),actor(),{device:x.devices['tenant-a'].device_id}),true);
  assert.equal(x.permits(scope('tenant-b','installation-b'),actor(),{device:x.devices['tenant-b'].device_id}),false);
  assert.equal(await lookupMembership(x.db,scope(),actor(),x.env,{device:x.devices['tenant-a'].device_id}),'support_operator');
  await assert.rejects(lookupMembership(x.db,scope('tenant-b','installation-b'),actor(),x.env,{device:x.devices['tenant-b'].device_id}),/SCOPE_DENIED/);
});

test('R3 T31 device and environment scope are required within the same tenant',async t=>{
  const x=await setup(t);x.grant();
  const another=crypto.randomUUID(),testDevice=crypto.randomUUID();
  sql(x.db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-a',?,'installation-a','production','Synthetic second','pending',?)",another,NOW);
  sql(x.db,"INSERT INTO installations VALUES('tenant-a','installation-test','test','Synthetic test')");
  sql(x.db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-a',?,'installation-test','test','Synthetic test','pending',?)",testDevice,NOW);
  assert.equal(x.permits(scope(),actor(),{device:another}),false);
  assert.equal(x.permits(scope('tenant-a','installation-test','test'),actor(),{device:testDevice}),false);
  assert.deepEqual(x.permits(scope(),actor(),{resourceAlias:'d'}),[x.devices['tenant-a'].device_id]);
  assert.equal(x.permits(scope(),actor()),false);
  assert.throws(()=>adminScopeGuard(x.env,scope(),actor(),{resourceAlias:'d OR 1=1'}),/SCOPE_DENIED/);
});

test('R3 T31 explicit installation grant permits only its installation rows and permission',async t=>{
  const x=await setup(t);x.grant({kind:'installation',permission:'inventory.read'});
  assert.equal(x.permits(scope(),actor(),{permission:'inventory.read'}),true);
  assert.equal(x.permits(scope(),actor(),{permission:'fleet.read'}),false);
  assert.deepEqual(x.permits(scope(),actor(),{permission:'inventory.read',resourceAlias:'d'}),[x.devices['tenant-a'].device_id]);
});

test('R3 T31 tenant admin remains tenant scoped and auditors cannot mutate with a mistaken grant',async t=>{
  const x=await setup(t);x.grant({subject:'synthetic-admin',permission:'inventory.manage'});x.grant({subject:'synthetic-auditor',permission:'fleet.manage'});
  assert.equal(x.permits(scope(),actor('synthetic-admin'),{permission:'inventory.manage',device:x.devices['tenant-a'].device_id}),true);
  assert.equal(x.permits(scope('tenant-b','installation-b'),actor('synthetic-admin'),{permission:'inventory.manage',device:x.devices['tenant-b'].device_id}),false);
  assert.equal(x.permits(scope(),actor('synthetic-auditor'),{permission:'fleet.manage',device:x.devices['tenant-a'].device_id}),false);
  x.grant({subject:'synthetic-auditor',permission:'audit.read'});
  assert.equal(x.permits(scope(),actor('synthetic-auditor'),{permission:'audit.read',device:x.devices['tenant-a'].device_id}),true);
  x.grant({permission:'lifecycle.manage'});
  assert.equal(x.permits(scope(),actor(),{permission:'lifecycle.manage',device:x.devices['tenant-a'].device_id}),false);
});

test('R3 T31 current SQL guards stop a grant revoked between read and mutation batch',async t=>{
  const x=await setup(t),id=x.grant(),device=x.devices['tenant-a'].device_id;
  const guard=adminScopeGuard(x.env,scope(),actor(),{device});assert.equal(x.permits(scope(),actor(),{device}),true);
  x.db.beforeBatch=async()=>sql(x.db,'UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id=?',NOW,id);
  const result=await x.db.batch([x.db.prepare(`UPDATE devices SET alias='changed' WHERE tenant_id=? AND device_id=? AND (${guard.sql})`).bind('tenant-a',device,...guard.args)]);
  assert.equal(result[0].meta.changes,0);assert.equal(x.db.sqlite.prepare('SELECT alias FROM devices WHERE device_id=?').get(device).alias,'Synthetic device');
});

test('R3 T31 scope grant membership JWT consent and contract epochs are checked at execution time',async t=>{
  const x=await setup(t),id=x.grant(),device=x.devices['tenant-a'].device_id;
  assert.equal(x.permits(scope(),{...actor(),expiresAt:NOW-1},{device}),false);
  x.advance(3600001);assert.equal(x.permits(scope(),actor(),{device}),false);
  sql(x.db,'UPDATE admin_scope_grants SET expires_at=? WHERE grant_id=?',NOW+7200000,id);
  sql(x.db,"UPDATE tenant_contracts SET policy_epoch=2 WHERE tenant_id='tenant-a'");assert.equal(x.permits(scope(),actor(),{device}),false);
  sql(x.db,'UPDATE admin_scope_grants SET policy_epoch=2 WHERE grant_id=?',id);assert.equal(x.permits(scope(),actor(),{device}),true);
  sql(x.db,"UPDATE admin_memberships SET active=0 WHERE tenant_id='tenant-a' AND subject='synthetic-support'");assert.equal(x.permits(scope(),actor(),{device}),false);
});

test('R3 T33 restored old realm credentials grants and quarantine cannot regain access',async t=>{
  const x=await setup(t);x.grant();const device=x.devices['tenant-a'].device_id;
  sql(x.db,'UPDATE realm_settings SET quarantine=1 WHERE realm_id=1');assert.equal(x.permits(scope(),actor(),{device}),false);
  await assert.rejects(resolveDeviceScope(x.db,x.devices['tenant-a'],x.env),/SCOPE_DENIED/);
  sql(x.db,"UPDATE realm_settings SET quarantine=0,realm_epoch='synthetic-realm-2' WHERE realm_id=1");
  assert.equal(x.permits(scope(),actor(),{device}),false);
  x.env.REALM_EPOCH='synthetic-realm-2';assert.equal(x.permits(scope(),actor(),{device}),false);
  await assert.rejects(resolveDeviceScope(x.db,x.devices['tenant-a'],x.env),/SCOPE_DENIED/);
  const guard=credentialRealmGuard(x.env,scope());assert.ok(guard.sql.includes('c.realm_epoch=?'));
});

test('R3 T33 legacy self is allowed only while the database realm remains uninitialized',async t=>{
  const db=fleetDatabase();t.after(()=>db.close());apply(db);const env=fleetEnv(db),s={tenant:'self',installation:'self',environment:'synthetic'},owner=actor('synthetic-owner');
  assert.equal(await lookupMembership(db,s,owner,env),'operator_owner');
  sql(db,"UPDATE realm_settings SET initialized=1,realm_epoch='synthetic-realm-1',quarantine=0 WHERE realm_id=1");
  await assert.rejects(lookupMembership(db,s,owner,env),/SCOPE_DENIED/);
  env.REALM_EPOCH='synthetic-realm-1';assert.equal(await lookupMembership(db,s,owner,env),'operator_owner');
  sql(db,'UPDATE realm_settings SET quarantine=1 WHERE realm_id=1');await assert.rejects(lookupMembership(db,s,owner,env),/SCOPE_DENIED/);
});

test('R3 T33 customer switch and missing external epoch fail closed without elevating self owner',async t=>{
  const x=await setup(t);x.grant();
  assert.throws(()=>tenantRealmGuard({...x.env,CUSTOMER_ENABLED:'false'},scope()),/SCOPE_DENIED/);
  assert.throws(()=>tenantRealmGuard({...x.env,REALM_EPOCH:undefined},scope()),/SCOPE_DENIED/);
  assert.equal(x.permits(scope(),actor('synthetic-owner'),{device:x.devices['tenant-a'].device_id}),false);
  assert.throws(()=>sql(x.db,"INSERT INTO admin_memberships VALUES('tenant-a',?,'synthetic-owner','operator_owner',1)",ISSUER),/CHECK/);
  assert.throws(()=>sql(x.db,"UPDATE admin_memberships SET role='unknown' WHERE tenant_id='tenant-a'"),/CHECK/);
});

test('R3 T34 unapproved customer contract cannot activate and stopping blocks normal reads',async t=>{
  const x=await setup(t);x.grant({subject:'synthetic-admin',permission:'lifecycle.manage'});x.grant({subject:'synthetic-admin'});
  sql(x.db,"UPDATE tenant_contracts SET state='stopping',policy_epoch=2 WHERE tenant_id='tenant-a'");
  sql(x.db,"UPDATE admin_scope_grants SET policy_epoch=2 WHERE tenant_id='tenant-a'");
  assert.equal(x.permits(scope(),actor('synthetic-admin'),{device:x.devices['tenant-a'].device_id}),false);
  assert.equal(x.permits(scope(),actor('synthetic-admin'),{device:x.devices['tenant-a'].device_id,permission:'lifecycle.manage'}),true);
  sql(x.db,"INSERT INTO tenants VALUES('tenant-draft')");
  assert.throws(()=>sql(x.db,"INSERT INTO tenant_contracts(tenant_id,state,created_at,updated_at) VALUES('tenant-draft','active',?,?)",NOW,NOW),/CHECK/);
});

function oldDatabase() {
  const db=new DatabaseSync(':memory:');
  for(const file of ['0001_fleet.sql','0002_request_limits.sql','0003_observation_axes.sql','0004_inventory.sql'])db.exec(readFileSync(new URL('../fleet/migrations/'+file,import.meta.url),'utf8'));
  db.exec("INSERT INTO tenants VALUES('self'); INSERT INTO installations VALUES('self','self','synthetic','Synthetic'); INSERT INTO admin_memberships VALUES('self','https://synthetic.invalid','synthetic-owner','operator_owner',1); INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self','synthetic-device','self','synthetic','Synthetic','active',1);");
  db.prepare("INSERT INTO vulnerability_findings VALUES('self','synthetic-device',?,?,1)").run('open',JSON.stringify({resolution:'open'}));
  db.prepare("INSERT INTO vulnerability_findings VALUES('self','synthetic-device',?,?,1)").run('fixed',JSON.stringify({resolution:'fixed_verified'}));
  return db;
}

test('R3 migration preserves every existing column and row with foreign keys always on',t=>{
  const db=oldDatabase();t.after(()=>db.close());
  const tables=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all().map(r=>r.name);
  const before=tables.map(table=>({table,columns:db.prepare(`PRAGMA table_info(${table})`).all().map(r=>r.name),rows:db.prepare(`SELECT * FROM ${table}`).all()}));
  db.exec(`BEGIN;\n${migration}\nCOMMIT;`);
  for(const item of before)assert.deepEqual(db.prepare(`SELECT ${item.columns.join(',')} FROM ${item.table}`).all(),item.rows);
  assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys,1);assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[]);
  assert.equal(db.prepare("SELECT resolved_at FROM vulnerability_findings WHERE finding_id='fixed'").get().resolved_at,1);
  assert.equal(db.prepare("SELECT resolved_at FROM vulnerability_findings WHERE finding_id='open'").get().resolved_at,null);
  db.exec("INSERT INTO tenants VALUES('synthetic-new-tenant')");
  assert.equal(db.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE name LIKE '_sdc_0005_%'").get().n,0);
});

test('R3 migration FK violation rolls DDL and rows back together',t=>{
  const db=oldDatabase();t.after(()=>db.close());db.exec(`BEGIN;\n${migration}`);
  db.exec("INSERT INTO installations VALUES('missing-tenant','synthetic-installation','synthetic','Synthetic')");
  assert.throws(()=>db.exec('COMMIT'),/FOREIGN KEY/);db.exec('ROLLBACK');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM devices').get().n,1);assert.equal(db.prepare('SELECT COUNT(*) n FROM admin_memberships').get().n,1);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE name='realm_settings'").get().n,0);
  assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys,1);assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[]);
});

test('R3 migration refuses unexpected views triggers parent indexes and cascading references',t=>{
  for(const extra of ["CREATE VIEW unknown_view AS SELECT * FROM tenants", "CREATE TRIGGER unknown_trigger AFTER INSERT ON tenants BEGIN SELECT 1; END",
    "CREATE INDEX unknown_parent_index ON installations(display_name)", "CREATE TABLE unknown_child(tenant_id TEXT REFERENCES tenants(tenant_id) ON DELETE CASCADE)"]) {
    const db=oldDatabase();t.after(()=>db.close());db.exec(extra);db.exec('BEGIN');
    assert.throws(()=>db.exec(migration),/CHECK/);db.exec('ROLLBACK');
    assert.equal(db.prepare('SELECT COUNT(*) n FROM devices').get().n,1);assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[]);
  }
});

test('R3 migration skips only the D1 internal _cf_KV table and still refuses every similarly named user table',t=>{
  // On D1, pragma_foreign_key_list over the internal _cf_KV is not authorized; a cascading reference here proves it is not scanned.
  const internal=oldDatabase();t.after(()=>internal.close());
  internal.exec("CREATE TABLE _cf_KV(key TEXT PRIMARY KEY, tenant_id TEXT REFERENCES tenants(tenant_id) ON DELETE CASCADE)");
  internal.exec(`BEGIN;\n${migration}\nCOMMIT;`);
  assert.equal(internal.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE name='realm_settings'").get().n,1);
  assert.equal(internal.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE name LIKE '_sdc_0005_%'").get().n,0);
  for(const name of ['_cf_kv','_cf_KV2','cf_KV','x_cf_KV']) {
    const db=oldDatabase();t.after(()=>db.close());
    db.exec(`CREATE TABLE "${name}"(tenant_id TEXT REFERENCES tenants(tenant_id) ON DELETE CASCADE)`);db.exec('BEGIN');
    assert.throws(()=>db.exec(migration),/CHECK/,name);db.exec('ROLLBACK');
    assert.equal(db.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE name='realm_settings'").get().n,0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM devices').get().n,1);assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[]);
  }
});

test('R3 migration injected failure after parent DROP restores the original graph on rollback',t=>{
  const db=oldDatabase();t.after(()=>db.close());const prefix=migration.slice(0,migration.indexOf('CREATE TABLE tenants ('));
  db.exec(`BEGIN;\n${prefix}`);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE name='tenants'").get().n,0);
  assert.throws(()=>db.exec('INSERT INTO _sdc_0005_assert VALUES(0)'),/CHECK/);db.exec('ROLLBACK');
  assert.equal(db.prepare('SELECT tenant_id FROM tenants').get().tenant_id,'self');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM installations').get().n,1);assert.equal(db.prepare('SELECT COUNT(*) n FROM devices').get().n,1);
  assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys,1);assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(),[]);
});
