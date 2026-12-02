import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, fleetDatabase, fleetEnv } from './support.js';
import { FleetRepository } from '../fleet/repository.js';
import { requestTenantStop, reconcileTenantStop, runRetention, quarantineRealm } from '../fleet/retention.js';

const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const migration=readFileSync(new URL('../fleet/migrations/0006_lifecycle.sql',import.meta.url),'utf8');
const sql=(db,text,...args)=>db.sqlite.prepare(text).run(...args);
const row=(db,text,...args)=>db.sqlite.prepare(text).get(...args);
const count=(db,table,tenant)=>row(db,`SELECT COUNT(*) n FROM ${table} WHERE tenant_id=?`,tenant).n;
const failure=(code,status)=>error=>error.code===code&&(status===undefined||error.status===status);

async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());
  if(!row(db,"SELECT 1 AS ready FROM sqlite_master WHERE name='tenant_stops'"))db.sqlite.exec(migration);
  let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1'};
  sql(db,'UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=? WHERE realm_id=1',env.REALM_EPOCH,now);
  const tenants={};
  for(const tenant of ['tenant-a','tenant-b']) {
    const installation=tenant+'-installation',device=crypto.randomUUID(),key=crypto.randomUUID();
    sql(db,'INSERT INTO tenants VALUES(?)',tenant);
    sql(db,"INSERT INTO installations VALUES(?,?,'production','Synthetic installation')",tenant,installation);
    sql(db,`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,
      administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','synthetic-consent','versions-only',?,?,'synthetic_admin','synthetic_maintenance','synthetic_notification','synthetic_incident','synthetic_stop','synthetic_return','synthetic_backup',0,?,?)`,tenant,now-1,now+30*DAY,now,now);
    for(const [subject,role]of [['synthetic-admin','tenant_admin'],['synthetic-other-admin','tenant_admin'],['synthetic-support','support_operator']])sql(db,'INSERT INTO admin_memberships VALUES(?,?,?,?,1)',tenant,ISSUER,subject,role);
    sql(db,`INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,highest_sequence,snapshot,created_at)
      VALUES(?,?,?,'production','Synthetic device','active',9,'{"schema_version":"synthetic"}',?)`,tenant,device,installation,now);
    sql(db,`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
      VALUES(?,?,?,1,'active','synthetic_ciphertext','synthetic_kek','synthetic_fingerprint',?,?)`,tenant,device,key,now,env.REALM_EPOCH);
    sql(db,"INSERT INTO inventory_policies VALUES(?,?,'sdc-public-inventory-v1','[\"synthetic-public\"]',1,1)",tenant,device);
    const enrollment=crypto.randomUUID();
    sql(db,`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,consent_revision,realm_epoch)
      VALUES(?,?,?,'production','Synthetic pending',?,?,?,'issued','synthetic-consent',?)`,tenant,enrollment,installation,'synthetic_token_'+tenant,now,now+DAY,env.REALM_EPOCH);
    const grant=crypto.randomUUID();
    sql(db,`INSERT INTO admin_scope_grants VALUES(?,?,?,'synthetic-admin',?,'production','installation',NULL,'lifecycle.manage',1,?,?,?,NULL,?)`,tenant,grant,ISSUER,installation,env.REALM_EPOCH,now-1,now+30*DAY,now);
    const s={tenant,installation,environment:'production'},repo=new FleetRepository(db,()=>now,{tenant});
    const admin={issuer:ISSUER,subject:'synthetic-admin',expiresAt:now+30*DAY,csrfExpiresAt:now+30*DAY};
    tenants[tenant]={s,repo,admin,device,key,grant};
  }
  const a=tenants['tenant-a'],b=tenants['tenant-b'];
  const body=(changes={})=>({stop_id:crypto.randomUUID(),confirm_tenant:a.s.tenant,reason_code:'CONSENT_WITHDRAWN',return_delete_ref:'synthetic_return',delete_after:now+DAY,...changes});
  const stop=(request=body(),options={})=>requestTenantStop(request,env,options.s??a.s,options.repo??a.repo,options.admin??a.admin,crypto.randomUUID(),now);
  return {db,env,a,b,body,stop,advance:ms=>{now+=ms;},time:()=>now};
}

class Restrictions {
  constructor() {
    this.capabilities={exclusiveWriter:true,tenantScoped:true,authoritativeAbsence:true,tracksInFlightAdds:true,stableReceipts:true};
    this.events=[];this.releaseError=false;this.inspectError=false;this.proof={};
  }
  async releaseOwned(request) {this.events.push('release');if(this.releaseError)throw new Error('SYNTHETIC_PRIVATE_PROVIDER');return {...request,receipt_id:'synthetic_provider_receipt'};}
  async inspectOwned(request) {this.events.push('inspect');if(this.inspectError)throw new Error('SYNTHETIC_PRIVATE_PROVIDER');return {...request,complete:true,authoritative:true,all_adds_terminal:true,owned_remaining:0,proof_hash:'a1'.repeat(32),...this.proof};}
}

test('R3 T34 stopping revokes current capabilities atomically while preserving secret and tombstones',async t=>{
  const x=await setup(t),body=x.body(),result=await x.stop(body);
  assert.equal(result.status,202);assert.equal(result.data.code,'stop_recorded');
  const contract=row(x.db,"SELECT * FROM tenant_contracts WHERE tenant_id='tenant-a'");
  assert.equal(contract.state,'stopping');assert.equal(contract.policy_epoch,2);assert.equal(contract.consent_epoch,2);assert.equal(contract.stopped_at,NOW);
  assert.equal(row(x.db,'SELECT state,highest_sequence FROM devices WHERE device_id=?',x.a.device).state,'suspended');
  const credential=row(x.db,'SELECT status,ciphertext FROM device_credentials WHERE key_id=?',x.a.key);
  assert.equal(credential.status,'revoked');assert.equal(credential.ciphertext,'synthetic_ciphertext');
  assert.equal(row(x.db,"SELECT enabled FROM inventory_policies WHERE tenant_id='tenant-a'").enabled,0);
  assert.equal(row(x.db,'SELECT revoked_at FROM admin_scope_grants WHERE grant_id=?',x.a.grant).revoked_at,NOW);
  assert.equal(row(x.db,"SELECT state FROM enrollments WHERE tenant_id='tenant-a'").state,'expired');
  const release=row(x.db,"SELECT * FROM tenant_release_requests WHERE tenant_id='tenant-a'");
  assert.equal(release.state,'pending');assert.equal(release.dispatch_started_at,null);assert.equal(release.request_id,result.data.release_request_id);
  assert.equal(row(x.db,'SELECT state FROM devices WHERE device_id=?',x.b.device).state,'active');
  assert.equal(row(x.db,"SELECT policy_epoch FROM tenant_contracts WHERE tenant_id='tenant-b'").policy_epoch,1);
});

test('R3 same stop ID returns only its immutable receipt without another epoch change',async t=>{
  const x=await setup(t),body=x.body(),first=await x.stop(body);
  const reordered=Object.fromEntries(Object.entries(body).reverse());
  assert.deepEqual(await x.stop(reordered),first);
  assert.equal(row(x.db,"SELECT policy_epoch FROM tenant_contracts WHERE tenant_id='tenant-a'").policy_epoch,2);
  assert.equal(count(x.db,'tenant_stops','tenant-a'),1);
  await assert.rejects(x.stop({...body,reason_code:'SERVICE_TERMINATED'}),failure('STOP_CONFLICT',409));
  await assert.rejects(x.stop(body,{admin:{...x.a.admin,subject:'synthetic-other-admin'}}),failure('SCOPE_DENIED',403));
  await assert.rejects(x.stop({...body,stop_id:crypto.randomUUID()},{admin:{...x.a.admin,subject:'synthetic-other-admin'}}),failure('SCOPE_DENIED',403));
  sql(x.db,"UPDATE admin_memberships SET active=0 WHERE tenant_id='tenant-a' AND subject='synthetic-admin'");
  await assert.rejects(x.stop(body),failure('SCOPE_DENIED',403));
});

test('R3 concurrent same-ID stopping converges to one durable release request',async t=>{
  const x=await setup(t),body=x.body();let nested;
  x.db.beforeBatch=async()=>{nested=await x.stop(body);};
  assert.deepEqual(await x.stop(body),nested);
  assert.equal(count(x.db,'tenant_release_requests','tenant-a'),1);
  assert.equal(row(x.db,"SELECT policy_epoch FROM tenant_contracts WHERE tenant_id='tenant-a'").policy_epoch,2);
});

test('R3 stop admission rechecks current membership grant and CSRF at the batch boundary',async t=>{
  for(const mutate of [x=>sql(x.db,'UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id=?',NOW,x.a.grant),
    x=>sql(x.db,"UPDATE admin_memberships SET active=0 WHERE tenant_id='tenant-a' AND subject='synthetic-admin'"),x=>x.advance(31*DAY)]) {
    const x=await setup(t);x.db.beforeBatch=async()=>mutate(x);
    await assert.rejects(x.stop());
    assert.equal(count(x.db,'tenant_stops','tenant-a'),0);
    assert.equal(row(x.db,'SELECT status FROM device_credentials WHERE key_id=?',x.a.key).status,'active');
  }
});

test('R3 stop refuses device-only grants support operators and ambiguous installation scope',async t=>{
  const x=await setup(t);
  sql(x.db,"UPDATE admin_scope_grants SET scope_kind='device',device_id=? WHERE grant_id=?",x.a.device,x.a.grant);
  await assert.rejects(x.stop(),failure('SCOPE_DENIED',403));
  await assert.rejects(x.stop(x.body(),{admin:{...x.a.admin,subject:'synthetic-support'}}),failure('SCOPE_DENIED',403));
  sql(x.db,"UPDATE admin_scope_grants SET scope_kind='installation',device_id=NULL WHERE grant_id=?",x.a.grant);
  sql(x.db,"INSERT INTO installations VALUES('tenant-a','another-installation','test','Synthetic second')");
  await assert.rejects(x.stop(),failure('SCOPE_DENIED',403));
  assert.equal(row(x.db,'SELECT state FROM devices WHERE device_id=?',x.a.device).state,'active');
});

test('R3 stop audit failure rolls every state change and release reservation back',async t=>{
  const x=await setup(t);x.db.failSQL=/INSERT INTO audit_events/;
  await assert.rejects(x.stop(),/SYNTHETIC_DB_FAILURE/);
  assert.equal(count(x.db,'tenant_stops','tenant-a'),0);assert.equal(count(x.db,'tenant_release_requests','tenant-a'),0);
  assert.equal(row(x.db,"SELECT state,policy_epoch FROM tenant_contracts WHERE tenant_id='tenant-a'").state,'active');
  assert.equal(row(x.db,'SELECT state FROM devices WHERE device_id=?',x.a.device).state,'active');
});

test('R3 fixed stop controls reject free text wrong targets missing approval and past deadlines',async t=>{
  const x=await setup(t);
  for(const body of [x.body({stop_id:'not-a-uuid'}),x.body({confirm_tenant:'tenant-b'}),x.body({reason_code:'SYNTHETIC_PRIVATE_REASON'}),
    x.body({reason:'SYNTHETIC_PRIVATE_REASON'}),x.body({return_delete_ref:'different_approval'}),x.body({delete_after:NOW-1}),x.body({return_delete_ref:null})])
    await assert.rejects(x.stop(body));
  assert.equal(count(x.db,'tenant_stops','tenant-a'),0);
  assert.equal(row(x.db,'SELECT state FROM devices WHERE device_id=?',x.a.device).state,'active');
});

test('R3 missing restrictions adapter retains unknown and later verified adapter dispatches only once',async t=>{
  const x=await setup(t);await x.stop();await reconcileTenantStop(x.env,x.a.s,x.a.repo);
  let release=row(x.db,"SELECT * FROM tenant_release_requests WHERE tenant_id='tenant-a'");
  assert.equal(release.state,'unknown');assert.equal(release.dispatch_started_at,null);
  assert.equal(row(x.db,"SELECT state FROM tenant_contracts WHERE tenant_id='tenant-a'").state,'stopping');
  const restrictions=new Restrictions();await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});
  release=row(x.db,"SELECT * FROM tenant_release_requests WHERE tenant_id='tenant-a'");
  assert.equal(release.state,'confirmed_absent');assert.equal(release.dispatch_started_at,NOW);assert.equal(release.proof_hash,'a1'.repeat(32));
  assert.deepEqual(restrictions.events,['release','inspect']);
  await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});assert.equal(restrictions.events.length,2);
  assert.equal(row(x.db,"SELECT state FROM tenant_contracts WHERE tenant_id='tenant-a'").state,'retention');
});

test('R3 unknown release never redispatches and late ADD must be terminal before absence',async t=>{
  const x=await setup(t);await x.stop();const restrictions=new Restrictions();restrictions.releaseError=true;restrictions.inspectError=true;
  await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});
  restrictions.inspectError=false;restrictions.proof={all_adds_terminal:false};
  await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});
  assert.equal(row(x.db,"SELECT state FROM tenant_contracts WHERE tenant_id='tenant-a'").state,'stopping');
  restrictions.proof={};await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});
  assert.equal(restrictions.events.filter(v=>v==='release').length,1);
  assert.equal(row(x.db,"SELECT state FROM tenant_contracts WHERE tenant_id='tenant-a'").state,'retention');
  assert.equal(row(x.db,"SELECT provider_receipt FROM tenant_release_requests WHERE tenant_id='tenant-a'").provider_receipt,null);
});

test('R3 incomplete unowned stale or mismatched absence proofs never advance stopping',async t=>{
  for(const proof of [{complete:false},{authoritative:false},{all_adds_terminal:false},{owned_remaining:1},{proof_hash:'bad'},
    {tenant:'tenant-b'},{installation:'another'},{environment:'test'},{policy_epoch:999},{realm_epoch:'stale'},
    {request_hash:'b2'.repeat(32)},{request_id:crypto.randomUUID()},{stop_id:crypto.randomUUID()}]) {
    const x=await setup(t);await x.stop();const restrictions=new Restrictions();restrictions.proof=proof;
    await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});
    assert.equal(row(x.db,"SELECT state FROM tenant_contracts WHERE tenant_id='tenant-a'").state,'stopping');
  }
});

test('R3 incomplete provider capabilities make no release or inspect call',async t=>{
  const x=await setup(t);await x.stop();const restrictions=new Restrictions();restrictions.capabilities.exclusiveWriter=false;
  await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});assert.deepEqual(restrictions.events,[]);
  assert.equal(row(x.db,"SELECT state FROM tenant_release_requests WHERE tenant_id='tenant-a'").state,'unknown');
});

test('R3 concurrent release workers share one dispatch reservation',async t=>{
  const x=await setup(t);await x.stop();const restrictions=new Restrictions();restrictions.proof={owned_remaining:1};
  x.db.beforeBatch=async()=>reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});
  await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});
  assert.equal(restrictions.events.filter(v=>v==='release').length,1);
  assert.equal(row(x.db,"SELECT state FROM tenant_release_requests WHERE tenant_id='tenant-a'").state,'unknown');
});

function snapshot(db,tenant,device,age,state='complete') {
  const id=crypto.randomUUID(),at=NOW-age*DAY;
  sql(db,'INSERT INTO inventory_snapshots VALUES(?,?,?,?,1,?,?,?,1,?,?)',tenant,device,id,'a1'.repeat(32),'{}',at,at,state,'{}');
  sql(db,"INSERT INTO inventory_pages VALUES(?,?,?,1,'synthetic_hash','{}')",tenant,device,id);
  return id;
}

test('R3 retention uses DB time preserves latest and last complete inventory and never deletes open findings',async t=>{
  const x=await setup(t),old=snapshot(x.db,'tenant-a',x.a.device,50),complete=snapshot(x.db,'tenant-a',x.a.device,40),partial=snapshot(x.db,'tenant-a',x.a.device,35,'partial');
  snapshot(x.db,'tenant-a',x.a.device,1,'rejected');const other=snapshot(x.db,'tenant-b',x.b.device,100);
  for(const [tenant,device]of [['tenant-a',x.a.device],['tenant-b',x.b.device]]) {
    sql(x.db,'INSERT INTO heartbeat_transitions VALUES(?,?,?,?,?,?,?,?)',tenant,device,crypto.randomUUID(),crypto.randomUUID(),NOW-40*DAY,NOW-40*DAY,'{}','synthetic_hash');
    sql(x.db,'INSERT INTO contact_gaps VALUES(?,?,?,?,?)',tenant,device,crypto.randomUUID(),NOW-41*DAY,NOW-40*DAY);
    sql(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at) VALUES(?,?,'system','synthetic','SYNTHETIC_EVENT','synthetic',NULL,'ok',?)",tenant,crypto.randomUUID(),NOW-181*DAY);
    for(const [id,resolution,resolved]of [['fixed','fixed_verified',NOW-181*DAY],['open','open',null],['reopened','open',NOW-181*DAY],['recent','withdrawn',NOW-179*DAY]])
      sql(x.db,'INSERT INTO vulnerability_findings VALUES(?,?,?,?,?,?)',tenant,device,id,JSON.stringify({resolution}),NOW-181*DAY,resolved);
  }
  const futureClockRepo=new FleetRepository(x.db,()=>NOW+1000*DAY,{tenant:'tenant-a'});
  const result=await runRetention(x.env,x.a.s,futureClockRepo);assert.equal(result.destroyed,false);
  assert.equal(row(x.db,'SELECT COUNT(*) n FROM inventory_snapshots WHERE snapshot_id=?',old).n,0);
  assert.equal(row(x.db,'SELECT COUNT(*) n FROM inventory_pages WHERE snapshot_id=?',old).n,0);
  for(const id of [complete,partial,other])assert.equal(row(x.db,'SELECT COUNT(*) n FROM inventory_snapshots WHERE snapshot_id=?',id).n,1);
  assert.equal(row(x.db,'SELECT fetched_at FROM inventory_snapshots WHERE snapshot_id=?',complete).fetched_at,NOW-40*DAY);
  assert.equal(count(x.db,'heartbeat_transitions','tenant-a'),0);assert.equal(count(x.db,'heartbeat_transitions','tenant-b'),1);
  assert.equal(count(x.db,'contact_gaps','tenant-a'),0);assert.equal(count(x.db,'contact_gaps','tenant-b'),1);
  assert.equal(count(x.db,'audit_events','tenant-a'),0);assert.equal(count(x.db,'audit_events','tenant-b'),1);
  assert.equal(count(x.db,'vulnerability_findings','tenant-a'),3);assert.equal(count(x.db,'vulnerability_findings','tenant-b'),4);
  assert.equal(row(x.db,"SELECT COUNT(*) n FROM vulnerability_findings WHERE tenant_id='tenant-a' AND finding_id='open'").n,1);
});

test('R3 self audit default is ninety days while customer contract overrides remain authoritative',async t=>{
  const x=await setup(t);
  for(const tenant of ['self','tenant-a'])sql(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at) VALUES(?,?,'system','synthetic','SYNTHETIC_EVENT','synthetic',NULL,'ok',?)",tenant,crypto.randomUUID(),NOW-91*DAY);
  await runRetention(x.env,{tenant:'self',installation:'self',environment:'synthetic'},new FleetRepository(x.db));
  assert.equal(count(x.db,'audit_events','self'),0);assert.equal(count(x.db,'audit_events','tenant-a'),1);
  sql(x.db,"UPDATE tenant_contracts SET audit_days=60 WHERE tenant_id='tenant-a'");
  await runRetention(x.env,x.a.s,x.a.repo);assert.equal(count(x.db,'audit_events','tenant-a'),0);
});

test('R3 unknown restrictions block secret destruction even after an approved deadline',async t=>{
  const x=await setup(t);await x.stop();x.advance(2*DAY);await reconcileTenantStop(x.env,x.a.s,x.a.repo);
  assert.equal((await runRetention(x.env,x.a.s,x.a.repo)).destroyed,false);
  assert.equal(row(x.db,'SELECT ciphertext FROM device_credentials WHERE key_id=?',x.a.key).ciphertext,'synthetic_ciphertext');
});

test('R3 approved destruction follows release confirmation and keeps device key epoch and sequence tombstones',async t=>{
  const x=await setup(t),body=x.body();await x.stop(body);snapshot(x.db,'tenant-a',x.a.device,0);
  sql(x.db,'INSERT INTO contact_gaps VALUES(?,?,?,?,?)','tenant-a',x.a.device,crypto.randomUUID(),NOW-2*DAY,NOW-DAY);
  const restrictions=new Restrictions();await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions});
  assert.equal((await runRetention(x.env,x.a.s,x.a.repo)).destroyed,false);
  x.advance(DAY);assert.equal((await runRetention(x.env,x.a.s,x.a.repo)).destroyed,true);
  const device=row(x.db,'SELECT * FROM devices WHERE device_id=?',x.a.device),credential=row(x.db,'SELECT * FROM device_credentials WHERE key_id=?',x.a.key);
  assert.equal(device.state,'revoked');assert.equal(device.highest_sequence,9);assert.equal(device.policy_epoch,2);assert.equal(device.snapshot,null);assert.equal(device.alias,'removed');
  assert.equal(credential.status,'revoked');assert.equal(credential.ciphertext,'destroyed');assert.equal(credential.generation,1);
  assert.equal(count(x.db,'inventory_snapshots','tenant-a'),0);assert.equal(count(x.db,'inventory_pages','tenant-a'),0);assert.equal(count(x.db,'contact_gaps','tenant-a'),0);
  assert.equal(row(x.db,"SELECT state FROM tenant_contracts WHERE tenant_id='tenant-a'").state,'deleted');
  assert.equal(row(x.db,'SELECT ciphertext FROM device_credentials WHERE key_id=?',x.b.key).ciphertext,'synthetic_ciphertext');
  assert.equal((await x.stop(body)).data.stop_id,body.stop_id);
});

test('R3 stop-only consent and changed return-delete approval never destroy secrets',async t=>{
  const x=await setup(t);await x.stop(x.body({return_delete_ref:null,delete_after:null}));
  await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions:new Restrictions()});x.advance(2*DAY);
  assert.equal((await runRetention(x.env,x.a.s,x.a.repo)).destroyed,false);
  const y=await setup(t);await y.stop();await reconcileTenantStop(y.env,y.a.s,y.a.repo,{restrictions:new Restrictions()});y.advance(2*DAY);
  sql(y.db,"UPDATE tenant_contracts SET return_delete_ref='changed_approval' WHERE tenant_id='tenant-a'");
  await assert.rejects(runRetention(y.env,y.a.s,y.a.repo),failure('STATE_CONFLICT',409));
  assert.equal(row(y.db,'SELECT ciphertext FROM device_credentials WHERE key_id=?',y.a.key).ciphertext,'synthetic_ciphertext');
});

test('R3 destruction failure rolls object rows secret erasure and tombstone changes back together',async t=>{
  const x=await setup(t);await x.stop();const id=snapshot(x.db,'tenant-a',x.a.device,0);
  await reconcileTenantStop(x.env,x.a.s,x.a.repo,{restrictions:new Restrictions()});x.advance(DAY);
  x.db.failSQL=/UPDATE device_credentials SET status='revoked',ciphertext=/;
  await assert.rejects(runRetention(x.env,x.a.s,x.a.repo),/SYNTHETIC_DB_FAILURE/);
  assert.equal(row(x.db,'SELECT COUNT(*) n FROM inventory_snapshots WHERE snapshot_id=?',id).n,1);
  assert.equal(row(x.db,'SELECT COUNT(*) n FROM inventory_pages WHERE snapshot_id=?',id).n,1);
  assert.equal(row(x.db,'SELECT ciphertext FROM device_credentials WHERE key_id=?',x.a.key).ciphertext,'synthetic_ciphertext');
  assert.equal(row(x.db,"SELECT state FROM tenant_contracts WHERE tenant_id='tenant-a'").state,'retention');
  assert.equal((await runRetention(x.env,x.a.s,x.a.repo)).destroyed,true);
});

test('R3 T33 restore requires external new epoch then quarantines every tenant without deleting secrets',async t=>{
  const x=await setup(t);await x.stop();const approval_id=crypto.randomUUID(),options={expected_epoch:x.env.REALM_EPOCH,new_epoch:'synthetic-realm-2',approval_id};
  await assert.rejects(quarantineRealm(x.env,new FleetRepository(x.db),options),failure('REALM_BASELINE_REQUIRED',403));
  x.env.REALM_EPOCH=options.new_epoch;const repo=new FleetRepository(x.db);
  assert.deepEqual(await quarantineRealm(x.env,repo,options),{code:'quarantined',approval_id,realm_epoch:options.new_epoch});
  assert.equal(row(x.db,'SELECT quarantine FROM realm_settings WHERE realm_id=1').quarantine,1);
  for(const tenant of ['tenant-a','tenant-b']) {
    assert.equal(row(x.db,'SELECT state FROM devices WHERE tenant_id=?',tenant).state,'suspended');
    const credential=row(x.db,'SELECT status,ciphertext,realm_epoch FROM device_credentials WHERE tenant_id=?',tenant);
    assert.equal(credential.status,'revoked');assert.equal(credential.ciphertext,'synthetic_ciphertext');assert.equal(credential.realm_epoch,'synthetic-realm-1');
    assert.equal(row(x.db,'SELECT enabled FROM inventory_policies WHERE tenant_id=?',tenant).enabled,0);
  }
  assert.equal(row(x.db,"SELECT mode FROM tenant_release_requests WHERE tenant_id='tenant-a'").mode,'reconcile_only');
  const epochBefore=row(x.db,'SELECT policy_epoch FROM devices WHERE device_id=?',x.b.device).policy_epoch;
  await quarantineRealm(x.env,repo,options);assert.equal(row(x.db,'SELECT policy_epoch FROM devices WHERE device_id=?',x.b.device).policy_epoch,epochBefore);
  await assert.rejects(runRetention(x.env,x.a.s,x.a.repo),failure('STATE_CONFLICT',409));
  await assert.rejects(quarantineRealm(x.env,repo,{...options,expected_epoch:'different_expected'}),failure('RESTORE_CONFLICT',409));
});

test('R3 T33 concurrent identical restore approval is idempotent and revoked tombstones never revive',async t=>{
  const x=await setup(t);sql(x.db,"UPDATE devices SET state='revoked' WHERE device_id=?",x.b.device);
  const options={expected_epoch:x.env.REALM_EPOCH,new_epoch:'synthetic-realm-2',approval_id:crypto.randomUUID()};x.env.REALM_EPOCH=options.new_epoch;
  const repo=new FleetRepository(x.db);let nested;
  x.db.beforeBatch=async()=>{nested=await quarantineRealm(x.env,repo,options);};
  assert.deepEqual(await quarantineRealm(x.env,repo,options),nested);
  assert.equal(row(x.db,'SELECT state,policy_epoch FROM devices WHERE device_id=?',x.b.device).state,'revoked');
  assert.equal(row(x.db,'SELECT policy_epoch FROM devices WHERE device_id=?',x.b.device).policy_epoch,2);
});

test('R3 T33 quarantine failure rolls the epoch credential and approval receipt changes back together',async t=>{
  const x=await setup(t),options={expected_epoch:x.env.REALM_EPOCH,new_epoch:'synthetic-realm-2',approval_id:crypto.randomUUID()};
  x.env.REALM_EPOCH=options.new_epoch;x.db.failSQL=/UPDATE devices SET state=/;
  await assert.rejects(quarantineRealm(x.env,new FleetRepository(x.db),options),/SYNTHETIC_DB_FAILURE/);
  assert.equal(row(x.db,'SELECT realm_epoch FROM realm_settings WHERE realm_id=1').realm_epoch,options.expected_epoch);
  assert.equal(row(x.db,'SELECT COUNT(*) n FROM realm_restore_receipts').n,0);
  assert.equal(row(x.db,'SELECT status FROM device_credentials WHERE key_id=?',x.b.key).status,'active');
});

test('R3 lifecycle migration leaves global quota unset and enforces positive explicit limits',async t=>{
  const x=await setup(t);
  assert.equal(row(x.db,'SELECT COUNT(*) n FROM global_request_limits').n,0);
  assert.throws(()=>sql(x.db,'INSERT INTO global_request_limits VALUES(1,0,100)'),/CHECK/);
  assert.throws(()=>sql(x.db,'INSERT INTO global_request_limits VALUES(1,1.5,100)'),/CHECK/);
  assert.throws(()=>sql(x.db,'INSERT INTO global_request_limits VALUES(2,10,100)'),/CHECK/);
  sql(x.db,'INSERT INTO global_request_limits VALUES(1,10,100)');
  assert.throws(()=>sql(x.db,"INSERT INTO global_admission_usage VALUES('synthetic',-1)"),/CHECK/);
  assert.deepEqual(x.db.sqlite.prepare('PRAGMA foreign_key_check').all(),[]);
});
