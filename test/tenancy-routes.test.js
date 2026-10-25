import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, fleetHeartbeat } from './support.js';
import { createIngest, CUSTOMER_CONSENT } from '../fleet/ingest.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { digest } from '../src/security.js';
import { canonicalInventory } from '../fleet/inventory.js';

async function setup(t,{activeDevice=true}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  if(!db.sqlite.prepare("SELECT 1 FROM sqlite_master WHERE name='global_request_limits'").get())db.sqlite.exec(readFileSync(new URL('../fleet/migrations/0006_lifecycle.sql',import.meta.url),'utf8'));
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,1000,10000)');
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1'};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=?').run(env.REALM_EPOCH,now);
  const identities={};
  for(const tenant of ['tenant-a','tenant-b']) {
    const installation='installation-'+tenant.at(-1),s={tenant,installation,environment:env.ENVIRONMENT};
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);
    db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run(tenant,installation,s.environment,'Synthetic customer');
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active',?,'version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,CUSTOMER_CONSENT,now-1,now+86400000,now,now);
    db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(tenant);
    if(tenant==='tenant-a'&&!activeDevice)continue;
    const id={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};identities[tenant]=id;
    db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,?,'Synthetic','active',?)").run(tenant,id.device_id,installation,s.environment,now);
    db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)").run(tenant,id.device_id,id.key_id,await encryptKey(env,s,id.device_id,id.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),now,env.REALM_EPOCH);
  }
  const ingest=createIngest(()=>now);
  const send=async(path,body,id=identities['tenant-a'],options={})=>ingest.fetch(await fleetRequest(path,body,id,{now,...options}),env);
  return {db,env,ingest,identities,send,advance:ms=>{now+=ms;}};
}

test('R3 authenticated device requests derive tenant from registered credentials and ignore forged tenant headers',async t=>{
  const x=await setup(t),body=fleetHeartbeat(),request=await fleetRequest('/v2/heartbeats',body,x.identities['tenant-a']);
  request.headers.set('x-sdc-tenant','tenant-b');
  const r=await x.ingest.fetch(request,x.env);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));
  assert.equal(x.db.sqlite.prepare("SELECT highest_sequence FROM devices WHERE tenant_id='tenant-a'").get().highest_sequence,1);
  assert.equal(x.db.sqlite.prepare("SELECT highest_sequence FROM devices WHERE tenant_id='tenant-b'").get().highest_sequence,0);
  assert.equal((await x.send('/v2/heartbeats',{...fleetHeartbeat({sequence:2}),tenant_id:'tenant-b'})).status,400);
});

test('R3 revoked customer consent and device state races do not leave successful receipts',async t=>{
  const x=await setup(t);
  x.db.beforeBatch=async()=>x.db.sqlite.exec("UPDATE tenant_contracts SET state='stopping',policy_epoch=policy_epoch+1 WHERE tenant_id='tenant-a'");
  assert.notEqual((await x.send('/v2/heartbeats',fleetHeartbeat())).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM heartbeat_transitions').get().n,0);
});

test('R3 external realm changes quarantine old device credentials instead of falling back to self',async t=>{
  const x=await setup(t);x.env.REALM_EPOCH='synthetic-realm-2';
  assert.notEqual((await x.send('/v2/heartbeats',fleetHeartbeat())).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);
  delete x.env.REALM_EPOCH;x.env.CUSTOMER_ENABLED='false';
  assert.notEqual((await x.send('/v2/heartbeats',fleetHeartbeat())).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM request_commits').get().n,0);
});

test('R3 global admission limits count both tenants atomically and leave device suspension available',async t=>{
  const x=await setup(t);x.db.sqlite.exec('UPDATE global_request_limits SET day_limit=1');
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat())).status,200);
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),x.identities['tenant-b'])).status,429);
  assert.equal((await x.send('/v2/device/suspend',{},x.identities['tenant-b'])).status,200);
  assert.equal(x.db.sqlite.prepare("SELECT count FROM global_admission_usage WHERE bucket=?").get(new Date(NOW).toISOString().slice(0,10)).count,1);
});

test('R3 missing global limits fail closed without a successful customer request',async t=>{
  const x=await setup(t);x.db.sqlite.exec('DELETE FROM global_request_limits');
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat())).status,503);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);
});

test('R3 inventory shares the global ceiling without using the reserved heartbeat tenant counter',async t=>{
  const x=await setup(t);x.env.INVENTORY_ENABLED='true';const device=x.identities['tenant-a'].device_id;
  x.db.sqlite.prepare("INSERT INTO inventory_policies VALUES('tenant-a',?,'sdc-public-inventory-v1','[\"synthetic-public\"]',1,1)").run(device);
  const vector=JSON.parse(readFileSync(new URL('../contracts/fleet/inventory-vector.json',import.meta.url),'utf8'));
  const snap={...vector.snapshot,fetched_at:NOW},schema_version='sdc.inventory.page.v1';
  const {schema_version:ignored,...fields}=snap;
  const body={...fields,schema_version,snapshot_id:crypto.randomUUID(),snapshot_hash:await digest(canonicalInventory(snap)),page:1,page_count:1};
  assert.equal((await x.send('/v2/inventory/pages',body)).status,200);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM admission_usage WHERE tenant_id='tenant-a' AND resource='fleet'").get().n,0);
  x.db.sqlite.exec('UPDATE global_request_limits SET day_limit=1');
  assert.equal((await x.send('/v2/inventory/pages',body)).status,429);
  assert.equal((await x.send('/v2/device/suspend',{})).status,200);
});

test('R3 new customer enrollment requires Keychain mode and the separate customer consent',async t=>{
  const x=await setup(t,{activeDevice:false}),token='s'.repeat(43),enrollment=crypto.randomUUID(),claim_id=crypto.randomUUID();
  x.db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,consent_revision,realm_epoch)
    VALUES('tenant-a',?,'installation-a','synthetic','Synthetic',?,?,?,'issued',?,?)`).run(enrollment,await digest(token),NOW,NOW+900000,CUSTOMER_CONSENT,x.env.REALM_EPOCH);
  const body={claim_id,token,key:KEY,connector_version:'0.1.0'};
  assert.equal((await x.send('/v2/enrollments/claim',body,null)).status,400);
  assert.equal((await x.send('/v2/enrollments/claim',{...body,credential_storage:'file'},null)).status,400);
  const claimed=await x.send('/v2/enrollments/claim',{...body,credential_storage:'keychain'},null);
  assert.equal(claimed.status,202,JSON.stringify(await claimed.clone().json()));const id=await claimed.json();
  x.db.sqlite.prepare("UPDATE enrollments SET state='admin_approved' WHERE enrollment_id=?").run(enrollment);
  assert.equal((await x.send('/v2/enrollments/confirm',{claim_id,consent_revision:'sdc-self-monitoring-v1'},id)).status,400);
  const accepted=await x.send('/v2/enrollments/confirm',{claim_id,consent_revision:CUSTOMER_CONSENT},id);
  assert.equal(accepted.status,200,JSON.stringify(await accepted.clone().json()));const result=await accepted.json();
  assert.equal(result.consent_revision,CUSTOMER_CONSENT);assert.equal(result.data_scope,'version-process-status-only');assert.equal(result.state,'active');
  assert.equal(x.db.sqlite.prepare('SELECT realm_epoch FROM device_credentials WHERE device_id=?').get(id.device_id).realm_epoch,x.env.REALM_EPOCH);
});

test('R3 heartbeat history stores state changes once and duplicate receipts never create transitions',async t=>{
  const x=await setup(t);
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat())).status,200);
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat({sequence:2}))).status,200);
  const changed=fleetHeartbeat({sequence:3,runtime:{mode:'standalone',mcs_process:'stopped',loaded_commit:null}});
  assert.equal((await x.send('/v2/heartbeats',changed)).status,200);assert.equal((await x.send('/v2/heartbeats',changed)).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM heartbeat_transitions').get().n,2);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM heartbeat_transitions WHERE tenant_id='tenant-b'").get().n,0);
});
