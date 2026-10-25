import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv } from './support.js';
import { createIngest } from '../fleet/ingest.js';
import { FleetRepository } from '../fleet/repository.js';
import { tenantRealmGuard, adminScopeGuard } from '../fleet/tenancy.js';
import { cleanupInventory } from '../fleet/inventory.js';
import { requestTenantStop } from '../fleet/retention.js';
import { setNotificationPolicy, NOTIFICATION_CONSENT } from '../fleet/notifications.js';

const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const sql=(db,text,...args)=>db.sqlite.prepare(text).run(...args);
const failure=code=>error=>error.code===code;
async function setup(t,{otherEnvironment='synthetic'}={}) {
  const db=fleetDatabase();t.after(()=>db.close());const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1'};
  sql(db,'UPDATE realm_settings SET realm_epoch=?,initialized=1,quarantine=0 WHERE realm_id=1',env.REALM_EPOCH);
  const add=(tenant,environment='synthetic')=>{
    const installation=tenant+'-installation',device=crypto.randomUUID();
    sql(db,'INSERT INTO tenants VALUES(?)',tenant);sql(db,"INSERT INTO installations VALUES(?,?,?,'Synthetic installation')",tenant,installation,environment);
    sql(db,`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','synthetic-consent','versions-only',?,?,'synthetic_admin','synthetic_maintenance','synthetic_notification','synthetic_incident','synthetic_stop','synthetic_return','synthetic_backup',0,?,?)`,tenant,NOW-1,NOW+30*DAY,NOW,NOW);
    sql(db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,?,'Synthetic device','active',?)",tenant,device,installation,environment,NOW);
    sql(db,"INSERT INTO admin_memberships VALUES(?,?,'synthetic-admin','tenant_admin',1)",tenant,ISSUER);
    sql(db,"INSERT INTO admin_scope_grants VALUES(?,?,?,'synthetic-admin',?,?,'installation',NULL,'lifecycle.manage',1,?,?,?,NULL,?)",tenant,crypto.randomUUID(),ISSUER,installation,environment,env.REALM_EPOCH,NOW-1,NOW+30*DAY,NOW);
    sql(db,"INSERT INTO inventory_policies VALUES(?,?,'sdc-public-inventory-v1','[\"synthetic-public\"]',1,1)",tenant,device);
    const s={tenant,installation,environment},repo=new FleetRepository(db,()=>NOW,{tenant,globalLimits:true});return {s,repo,device};
  };
  const a=add('tenant-a'),b=add('tenant-b',otherEnvironment);
  const stop=target=>requestTenantStop({stop_id:crypto.randomUUID(),confirm_tenant:target.s.tenant,reason_code:'CONSENT_WITHDRAWN',return_delete_ref:null,delete_after:null},env,target.s,target.repo,
    {issuer:ISSUER,subject:'synthetic-admin',expiresAt:NOW+30*DAY,csrfExpiresAt:NOW+900000},crypto.randomUUID(),NOW);
  const nonce=target=>sql(db,'INSERT INTO nonces VALUES(?,?,?,?,?)',target.s.tenant,target.device,'synthetic-nonce','synthetic-request',NOW-1);
  return {db,env,a,b,add,stop,nonce};
}
function restrictions(events=[]) {
  return {capabilities:{exclusiveWriter:true,tenantScoped:true,authoritativeAbsence:true,tracksInFlightAdds:true,stableReceipts:true},
    async releaseOwned(request){events.push('release:'+request.tenant);return {...request,receipt_id:'synthetic-receipt'};},
    async inspectOwned(request){events.push('inspect:'+request.tenant);return {...request,complete:true,authoritative:true,all_adds_terminal:true,owned_remaining:0,proof_hash:'a'.repeat(64)};}};
}
async function notificationPolicy(x,target) {
  x.env.NOTIFICATIONS_ENABLED='true';
  sql(x.db,'INSERT OR IGNORE INTO global_request_limits VALUES(1,10000,100000)');
  sql(x.db,'INSERT OR IGNORE INTO request_limits VALUES(?,10000,10000,100000)',target.s.tenant);
  sql(x.db,"INSERT INTO admin_scope_grants VALUES(?,?,?,'synthetic-admin',?,?,'device',?,'notification.send',1,?,?,?,NULL,?)",target.s.tenant,crypto.randomUUID(),ISSUER,target.s.installation,target.s.environment,target.device,x.env.REALM_EPOCH,NOW-1,NOW+30*DAY,NOW);
  const targetId=crypto.randomUUID();
  sql(x.db,'INSERT INTO notification_targets VALUES(?,?,?,?,?,?,?,1)',target.s.tenant,targetId,target.s.installation,target.s.environment,target.device,'synthetic_notification','synthetic_alternate');
  const admin={issuer:ISSUER,subject:'synthetic-admin',expiresAt:NOW+30*DAY,csrfExpiresAt:NOW+900000};
  admin.guard=adminScopeGuard(x.env,target.s,admin,{permission:'notification.send',device:target.device});
  const result=await setNotificationPolicy({device_id:target.device,target_id:targetId,enabled:true,consent_revision:NOTIFICATION_CONSENT},x.env,target.s,target.repo,admin,crypto.randomUUID(),NOW);
  assert.equal(result.status,200);
  const findingId=crypto.randomUUID().replaceAll('-','').padEnd(64,'0');
  sql(x.db,'INSERT INTO vulnerability_findings(tenant_id,device_id,finding_id,finding,updated_at) VALUES(?,?,?,?,?)',target.s.tenant,target.device,findingId,
    JSON.stringify({resolution:'open',version_match:'affected',exposure:'unknown',intel_health:'fresh',kev_health:'fresh',known_exploited:false,kind:'vulnerability'}),NOW);
}
const notifierCapabilities={tenantScoped:true,stableReceipts:true,inspectable:true};
const notifierReply=(request,status='accepted')=>({...Object.fromEntries(['notice_id','payload_hash','tenant','device_id','installation','environment','target_id'].map(key=>[key,request[key]])),status,receipt_id:'synthetic-notification-receipt'});

test('R3 scheduler preserves legacy self nonce receipt enrollment and key expiry cleanup',async t=>{
  const db=fleetDatabase();t.after(()=>db.close());const env=fleetEnv(db),device=crypto.randomUUID(),key=crypto.randomUUID();
  sql(db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic pending','pending',?)",device,NOW);
  sql(db,"INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,expires_at) VALUES('self',?,?,1,'pending','synthetic','synthetic','synthetic',?,?)",device,key,NOW-10000,NOW-1);
  sql(db,"INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,device_id,key_id,pending_expires_at,consent_revision) VALUES('self',?,'self','synthetic','Synthetic pending','synthetic-token',?,?,'claimed',?,?,?,'synthetic-consent')",crypto.randomUUID(),NOW-10000,NOW-1,device,key,NOW-1);
  sql(db,"INSERT INTO nonces VALUES('self',?,'synthetic-nonce','synthetic-request',?)",device,NOW-1);
  sql(db,"INSERT INTO ingest_receipts VALUES('self',?,'synthetic-event',1,'synthetic-hash',?,?)",device,NOW-10000,NOW-1);
  assert.equal((await createIngest(()=>NOW).scheduled({},env)).code,'complete');
  assert.equal(db.sqlite.prepare('SELECT COUNT(*) n FROM nonces').get().n,0);assert.equal(db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);
  assert.equal(db.sqlite.prepare('SELECT state FROM devices').get().state,'revoked');assert.equal(db.sqlite.prepare('SELECT status FROM device_credentials').get().status,'revoked');
  assert.equal(db.sqlite.prepare('SELECT state FROM enrollments').get().state,'expired');
});

test('R3 scheduler reconciles every customer stop before any normal cleanup or feed work',async t=>{
  const x=await setup(t);await x.stop(x.a);await x.stop(x.b);const events=[],base=x.db.batch.bind(x.db);
  x.db.batch=async statements=>{if(statements.some(statement=>statement.sql.includes('DELETE FROM nonces')))events.push('cleanup');return base(statements);};
  await createIngest(()=>NOW,async()=>{events.push('feed');throw new Error('SYNTHETIC_UPSTREAM');},{restrictions:restrictions(events)}).scheduled({},x.env);
  assert.ok(events.indexOf('release:tenant-a')<events.indexOf('cleanup'));assert.ok(events.indexOf('release:tenant-b')<events.indexOf('cleanup'));
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM tenant_release_requests WHERE state='confirmed_absent'").get().n,2);
});

test('R3 scheduler never adopts an env restrictions object and retains unknown without an injected adapter',async t=>{
  const x=await setup(t);await x.stop(x.a);let calls=0;x.env.RESTRICTIONS=restrictions();x.env.RESTRICTIONS.releaseOwned=async()=>{calls++;};
  await createIngest(()=>NOW).scheduled({},x.env);
  const row=x.db.sqlite.prepare("SELECT state,dispatch_started_at FROM tenant_release_requests WHERE tenant_id='tenant-a'").get();
  assert.equal(row.state,'unknown');assert.equal(row.dispatch_started_at,null);assert.equal(calls,0);
});

test('R3 scheduler feed failure still releases first and continues another tenant cleanup with fixed cron error',async t=>{
  // Optional intelligence needs an explicit global budget before the failure boundary is exercised.
  const x=await setup(t);await x.stop(x.b);x.nonce(x.a);x.nonce(x.b);x.env.INVENTORY_ENABLED='true';x.env.INTELLIGENCE_ENABLED='true';
  sql(x.db,'INSERT INTO global_request_limits VALUES(1,1000,10000)');
  sql(x.db,"INSERT INTO inventory_snapshots VALUES('tenant-a',?,?,?,1,'{}',?,?,1,'complete',?)",x.a.device,crypto.randomUUID(),'b'.repeat(64),NOW,NOW,JSON.stringify({hash:'b'.repeat(64),complete:true,fetched_at:NOW,source_revision:'a'.repeat(40),runtime:{mode:'hermes',python_version:'3.14.0'},packages:[{ecosystem:'PyPI',name:'synthetic-public',version:'1.0.0',public:true}],lock_discrepancies:[],lock_complete:false}));
  const events=[];let thrown;
  try {await createIngest(()=>NOW,async()=>{events.push('feed');return new Response('SYNTHETIC_PRIVATE_UPSTREAM',{status:503});},{restrictions:restrictions(events)}).scheduled({},x.env);}catch(error){thrown=error;}
  assert.equal(thrown?.code,'SCHEDULER_INCOMPLETE');assert.equal(thrown?.message,'SCHEDULER_INCOMPLETE');assert.ok(events.indexOf('release:tenant-b')<events.indexOf('feed'));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM nonces').get().n,0);assert.equal(x.db.sqlite.prepare("SELECT state FROM tenant_release_requests WHERE tenant_id='tenant-b'").get().state,'confirmed_absent');
});

test('R3 cleanup and inventory cleanup lose a realm restore race inside their mutation batch',async t=>{
  for(const kind of ['transient','inventory'])for(const change of ['quarantine','epoch']) {
    const x=await setup(t);x.nonce(x.a);
    sql(x.db,"INSERT INTO inventory_snapshots VALUES('tenant-a',?,?,?,1,'{}',?,?,1,'receiving',NULL)",x.a.device,crypto.randomUUID(),'b'.repeat(64),NOW-2*DAY,NOW-2*DAY);
    const guard=tenantRealmGuard(x.env,x.a.s,{lifecycle:true});
    x.db.beforeBatch=async()=>sql(x.db,change==='quarantine'?'UPDATE realm_settings SET quarantine=1':"UPDATE realm_settings SET realm_epoch='synthetic-restored-realm'");
    await assert.rejects(kind==='transient'?x.a.repo.cleanup('tenant-a',NOW,{scope:x.a.s,guard}):cleanupInventory(x.a.s,x.a.repo,{guard}),failure('STATE_CONFLICT'));
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM nonces WHERE tenant_id='tenant-a'").get().n,1);
    assert.equal(x.db.sqlite.prepare("SELECT state FROM inventory_snapshots WHERE tenant_id='tenant-a'").get().state,'receiving');
  }
});

test('R3 scheduler storage failure for one tenant leaves other tenants progressing and records aggregate failure',async t=>{
  const x=await setup(t);x.nonce(x.a);x.nonce(x.b);const batch=x.db.batch.bind(x.db);let failed=false;
  x.db.batch=async statements=>{if(!failed&&statements[0].args.includes('tenant-a')&&statements.some(s=>s.sql.includes('DELETE FROM nonces'))){failed=true;throw new Error('SYNTHETIC_PRIVATE_STORAGE');}return batch(statements);};
  await assert.rejects(createIngest(()=>NOW).scheduled({},x.env),failure('SCHEDULER_INCOMPLETE'));
  assert.equal(failed,true);assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM nonces WHERE tenant_id='tenant-a'").get().n,1);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM nonces WHERE tenant_id='tenant-b'").get().n,0);
});

test('R3 scheduler selects registered environment only and retention preserves latest partial plus last complete',async t=>{
  const x=await setup(t,{otherEnvironment:'other'});x.nonce(x.a);x.nonce(x.b);
  const ids={old:crypto.randomUUID(),complete:crypto.randomUUID(),partial:crypto.randomUUID()};
  for(const [name,age,state]of [['old',40,'complete'],['complete',35,'complete'],['partial',31,'partial']]) {
    sql(x.db,"INSERT INTO inventory_snapshots VALUES('tenant-a',?,?,?,1,'{}',?,?,1,?,'{}')",x.a.device,ids[name],'b'.repeat(64),NOW-age*DAY,NOW-age*DAY,state);
    sql(x.db,"INSERT INTO inventory_pages VALUES('tenant-a',?,?,1,'synthetic-body-hash','{}')",x.a.device,ids[name]);
  }
  const result=await createIngest(()=>NOW).scheduled({},x.env);assert.equal(result.scopes,2);
  const kept=x.db.sqlite.prepare("SELECT snapshot_id FROM inventory_snapshots WHERE tenant_id='tenant-a' ORDER BY snapshot_id").all().map(r=>r.snapshot_id);
  assert.deepEqual(kept,[ids.complete,ids.partial].sort());assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM nonces WHERE tenant_id='tenant-b'").get().n,1);
});

test('R3 scheduler explicitly refuses more than its initial 100 registered scope limit',async t=>{
  const x=await setup(t);for(let index=0;index<98;index++)x.add('synthetic-extra-'+index);
  await assert.rejects(createIngest(()=>NOW).scheduled({},x.env),failure('SCHEDULER_SCOPE_LIMIT'));
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM request_commits").get().n,0);
});

test('R3 scheduler pending release overflow cannot be reported as a successful truncated sweep',async t=>{
  const x=await setup(t);await x.stop(x.a);
  for(let index=0;index<100;index++) {
    const stop=crypto.randomUUID(),request=crypto.randomUUID();
    sql(x.db,`INSERT INTO tenant_stops(tenant_id,stop_id,payload_hash,installation_id,environment,issuer,subject,reason_code,policy_epoch,realm_epoch,release_request_id,state,created_at)
      SELECT tenant_id,?,payload_hash,installation_id,environment,issuer,subject,reason_code,policy_epoch,realm_epoch,?,'stopping',created_at FROM tenant_stops WHERE tenant_id='tenant-a' ORDER BY stop_id LIMIT 1`,stop,request);
    sql(x.db,`INSERT INTO tenant_release_requests(tenant_id,request_id,stop_id,request_hash,installation_id,environment,policy_epoch,realm_epoch,state,mode,created_at,updated_at)
      SELECT tenant_id,?,?,request_hash,installation_id,environment,policy_epoch,realm_epoch,'pending','active',created_at,updated_at FROM tenant_release_requests WHERE tenant_id='tenant-a' ORDER BY request_id LIMIT 1`,request,stop);
  }
  await assert.rejects(createIngest(()=>NOW).scheduled({},x.env),failure('SCHEDULER_INCOMPLETE'));
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM tenant_release_requests WHERE tenant_id='tenant-a'").get().n,101);
});

test('R3 scheduler notification failure preserves release priority and other tenant delivery',async t=>{
  const x=await setup(t),stopped=x.add('tenant-c');await x.stop(stopped);await notificationPolicy(x,x.a);await notificationPolicy(x,x.b);x.nonce(x.a);x.nonce(x.b);
  const events=[],notifier={capabilities:notifierCapabilities,
    async dispatch(request){events.push('notify:'+request.tenant);if(request.tenant==='tenant-a')throw new Error('SYNTHETIC_PRIVATE_NOTICE_FAILURE');return notifierReply(request);},
    async inspect(request){return notifierReply(request,'unknown');}};
  let caught;try {await createIngest(()=>NOW,undefined,{restrictions:restrictions(events),notifier}).scheduled({},x.env);}catch(error){caught=error;}
  assert.equal(caught?.code,'SCHEDULER_INCOMPLETE');assert.equal(caught?.message,'SCHEDULER_INCOMPLETE');
  assert.ok(events.indexOf('release:tenant-c')>=0);assert.ok(events.indexOf('release:tenant-c')<events.indexOf('notify:tenant-a'));assert.ok(events.includes('notify:tenant-b'));
  assert.equal(x.db.sqlite.prepare("SELECT state FROM notification_outbox WHERE tenant_id='tenant-a'").get().state,'unknown');
  assert.equal(x.db.sqlite.prepare("SELECT state FROM notification_outbox WHERE tenant_id='tenant-b'").get().state,'accepted');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM nonces').get().n,0);
});

test('R3 scheduler reconciles unknown notifications with new sending disabled and never redispatches',async t=>{
  const x=await setup(t);await notificationPolicy(x,x.a);let sends=0,inspects=0,now=NOW;
  const notifier={capabilities:notifierCapabilities,async dispatch(){sends++;throw new Error('SYNTHETIC_RESPONSE_LOSS');},async inspect(request){inspects++;return notifierReply(request);}};
  await assert.rejects(createIngest(()=>now,undefined,{notifier}).scheduled({},x.env),failure('SCHEDULER_INCOMPLETE'));
  assert.equal(sends,1);assert.equal(x.db.sqlite.prepare("SELECT state FROM notification_outbox WHERE tenant_id='tenant-a'").get().state,'unknown');
  x.env.NOTIFICATIONS_ENABLED='false';now+=6*3600000;x.db.clock=()=>now;
  assert.equal((await createIngest(()=>now,undefined,{notifier}).scheduled({},x.env)).code,'complete');
  assert.equal(sends,1);assert.equal(inspects,1);assert.equal(x.db.sqlite.prepare("SELECT state FROM notification_outbox WHERE tenant_id='tenant-a'").get().state,'accepted');
});

test('R3 scheduler reports unavailable notification delivery and never adopts an env adapter',async t=>{
  const x=await setup(t);await notificationPolicy(x,x.a);let calls=0;
  x.env.NOTIFIER={capabilities:notifierCapabilities,async dispatch(request){calls++;return notifierReply(request);},async inspect(request){calls++;return notifierReply(request);}};
  await assert.rejects(createIngest(()=>NOW).scheduled({},x.env),failure('SCHEDULER_INCOMPLETE'));
  assert.equal(calls,0);assert.equal(x.db.sqlite.prepare("SELECT state,last_code FROM notification_outbox WHERE tenant_id='tenant-a'").get().state,'pending');
  assert.equal(x.db.sqlite.prepare("SELECT last_code FROM notification_outbox WHERE tenant_id='tenant-a'").get().last_code,'DELIVERY_UNAVAILABLE');
});
