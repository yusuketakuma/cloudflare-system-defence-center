import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest } from './support.js';
import { digest } from '../src/security.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { FleetRepository } from '../fleet/repository.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { SUPPORT_CONSENT, canonical } from '../fleet/support/contracts.js';
import { verifySupportEnvelope } from '../fleet/support/signatures.js';
import { createDiagnosticsBroker, diagnosticsAdminMutation } from '../fleet/diagnostics/broker.js';
import { diagnosticsRetentionWrites } from '../fleet/diagnostics/events.js';
import { LIMITS, VERSIONS, hashArtifact, artifactSize, platformFault } from '../fleet/diagnostics/contracts.js';

// Every identity, key, host and event below is synthetic.
const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const base64=v=>Buffer.from(v).toString('base64url');
const keys=crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']).then(async pair=>({
  privateKey:base64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),
  pins:[{kid:'synthetic-preview',spki:base64(await crypto.subtle.exportKey('spki',pair.publicKey)),purposes:['operation','execution-grant','consent-preview'],not_before:NOW-DAY,expires_at:NOW+10*DAY}],
}));
const count=(x,table)=>x.db.sqlite.prepare(`SELECT COUNT(*) n FROM ${table}`).get().n;

async function addTenant(db,env,tenant,installation) {
  db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);db.sqlite.prepare("INSERT INTO installations VALUES(?,?,'synthetic','Synthetic')").run(tenant,installation);
  db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(tenant);
  db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
    VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,NOW-1,NOW+100*DAY,NOW,NOW);
  const s={tenant,installation,environment:'synthetic'},identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()},claim=crypto.randomUUID();
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)").run(tenant,identity.device_id,installation,NOW);
  db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)`)
    .run(tenant,identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,pending_expires_at,consent_revision,realm_epoch)
    VALUES(?,?,?,'synthetic','Synthetic',?,?,?,'active',?,?,?,?,'sdc-consent-v1',?)`).run(tenant,crypto.randomUUID(),installation,await digest(tenant),NOW,NOW+DAY,claim,identity.device_id,identity.key_id,NOW-1,env.REALM_EPOCH);
  const support={issuer:ISSUER,subject:'synthetic-support-'+tenant,expiresAt:NOW+200*DAY,csrfExpiresAt:NOW+200*DAY},admin={...support,subject:'synthetic-admin-'+tenant};
  for(const who of [support,admin]){
    db.sqlite.prepare('INSERT INTO admin_memberships VALUES(?,?,?,?,1)').run(tenant,who.issuer,who.subject,who===admin?'tenant_admin':'support_operator');
    for(const permission of ['support.read','support.operate'])db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
      VALUES(?,?,?,?,?,?,'device',?,?,1,?,?,?,?)`).run(tenant,crypto.randomUUID(),who.issuer,who.subject,installation,'synthetic',identity.device_id,permission,env.REALM_EPOCH,NOW-1,NOW+200*DAY,NOW);
  }
  return {s,identity,claim,support,admin};
}

async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const signing=await keys,env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',DIAGNOSTICS_ENABLED:'true',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-diagnostic-realm',
    SUPPORT_SIGNING_KID:'synthetic-preview',SUPPORT_PRIVATE_KEY:signing.privateKey,SUPPORT_PINNED_KEYS:JSON.stringify(signing.pins)};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,10000,100000)');
  const a=await addTenant(db,env,'tenant-a','installation-a'),b=await addTenant(db,env,'tenant-b','installation-b');
  const broker=createDiagnosticsBroker(()=>now),support=createSupportBroker(()=>now);
  const x={db,env,a,b,signing,now:()=>now,advance:ms=>{now+=ms;}};
  x.admin=(path,body,who=a.admin,tenant=a)=>diagnosticsAdminMutation('/admin/v1/diagnostics/'+path,body,env,tenant.s,new FleetRepository(db,()=>now,{tenant:tenant.s.tenant}),who,crypto.randomUUID(),now);
  x.support=(path,body,who=a.admin)=>supportAdminMutation('/admin/v1/support/'+path,body,env,a.s,new FleetRepository(db,()=>now,{tenant:a.s.tenant}),who,crypto.randomUUID(),now);
  x.send=async(path,body,options={})=>broker.fetch(await fleetRequest('/v2/diagnostics/'+path,body,options.identity??a.identity,{now,host:'support.invalid',...options}),options.env??env);
  x.supportSend=async(path,body)=>support.fetch(await fleetRequest('/v2/support/'+path,body,a.identity,{now,host:'support.invalid'}),env);
  x.grant=(changes={},who=a.admin,tenant=a)=>x.admin('consents/grant',{consent_id:crypto.randomUUID(),device_id:tenant.identity.device_id,expires_at:now+30*DAY,...changes},who,tenant);
  x.event=(changes={})=>({component:'notification',stage:'send',code:'TIMEOUT',severity:'error',bucket_start:now-now%LIMITS.bucket_ms,count:3,...changes});
  x.batch=(changes={})=>({schema_version:VERSIONS.batch,batch_id:crypto.randomUUID(),consent_epoch:1,events:[x.event()],dropped_events:0,partial:false,...changes});
  x.status=batch_ids=>x.send('events/status',{schema_version:VERSIONS.statusRequest,batch_ids});
  return x;
}
const json=async r=>{const {request_id,...v}=await r.json();return v;};

test('ERR diagnostics stay off until enabled and a current admin grant exists; device credentials cannot grant',async t=>{
  const x=await setup(t);
  const off=await x.send('events/report',x.batch(),{env:{...x.env,DIAGNOSTICS_ENABLED:'false'}});assert.equal(off.status,403);
  let r=await x.send('events/report',x.batch());assert.equal(r.status,403);assert.equal((await r.json()).code,'DIAGNOSTIC_CONSENT_REQUIRED');
  assert.equal((await x.send('consents/grant',{consent_id:crypto.randomUUID(),device_id:x.a.identity.device_id,expires_at:NOW+DAY})).status,400);
  await assert.rejects(x.grant({},x.a.support),e=>e.status===403);
  await assert.rejects(x.grant({},{...x.a.admin,csrfExpiresAt:undefined}),e=>e.code==='CSRF_DENIED');
  await assert.rejects(x.grant({expires_at:NOW+91*DAY}),e=>e.status===400);
  assert.equal(count(x,'diagnostic_event_consents'),0);
  const granted=await x.grant();assert.equal(granted.consent.consent_epoch,1);assert.equal(granted.consent.active,true);
  assert.deepEqual(granted.scope.excluded.includes('raw_logs'),true);
  r=await x.send('events/report',x.batch());assert.equal(r.status,200,JSON.stringify(await r.clone().json()));
  assert.equal(count(x,'diagnostic_events'),1);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM heartbeat_transitions').get().n,0);
});

test('ERR batch replay is byte-exact, changed bytes under one ID are 409, and ACK loss is resolved by status',async t=>{
  const x=await setup(t);await x.grant();const body=x.batch({events:[x.event(),x.event({code:'UNKNOWN',stage:'unknown',count:1})],dropped_events:7,partial:true});
  // A post-commit failure reconciles to the stored receipt; a response lost in transit is resolved by status below.
  x.db.afterCommit=()=>{throw new Error('SYNTHETIC_ACK_LOSS');};
  assert.equal((await x.send('events/report',body)).status,200);
  let s=await json(await x.status([body.batch_id,crypto.randomUUID()]));
  assert.deepEqual(s.batches.map(b=>b.state),['accepted','unknown']);assert.equal(s.consent.state,'active');
  const usage=()=>x.db.sqlite.prepare("SELECT count FROM admission_usage WHERE resource LIKE 'diag-events%' ORDER BY resource").all().map(r=>r.count);
  assert.deepEqual(usage(),[1,1]);
  const first=await json(await x.send('events/report',body)),second=await json(await x.send('events/report',body));
  const defs=JSON.parse(readFileSync(new URL('../contracts/diagnostics/diagnostics.schema.json',import.meta.url),'utf8')).$defs,keys=v=>Object.keys(v).sort();
  assert.deepEqual(keys(first),keys(defs.Receipt.properties));assert.deepEqual(keys(s),keys(defs.Status.properties));
  assert.deepEqual(first,second);assert.equal(first.event_count,2);assert.equal(first.dropped_events,7);assert.equal(first.partial,true);
  assert.deepEqual(usage(),[1,1]);assert.equal(count(x,'diagnostic_events'),2);
  let r=await x.send('events/report',body,{raw:JSON.stringify(body,null,1)});assert.equal(r.status,409);assert.equal((await r.json()).code,'DIAGNOSTIC_CONFLICT');
  r=await x.send('events/report',{...body,dropped_events:8});assert.equal(r.status,409);
  const read=await x.admin('events/read',{device_id:x.a.identity.device_id});
  assert.equal(read.events.length,2);assert.deepEqual(Object.keys(read.events[0]).sort(),['batch_id','bucket_start','code','component','count','severity','stage']);
});

test('ERR consent revocation, granter loss, device epoch and realm change all stop acceptance at commit',async t=>{
  for(const change of ['revoke','renew','granter','device','realm','contract']){
    const x=await setup(t),granted=await x.grant(),body=x.batch();
    x.db.beforeBatch=async()=>{
      if(change==='revoke')await x.admin('consents/revoke',{revocation_id:crypto.randomUUID(),consent_id:granted.consent.consent_id});
      if(change==='renew')await x.grant();
      if(change==='granter')x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE subject=? AND permission='support.operate'").run(x.now(),x.a.admin.subject);
      if(change==='device')x.db.sqlite.prepare('UPDATE devices SET policy_epoch=policy_epoch+1 WHERE device_id=?').run(x.a.identity.device_id);
      if(change==='realm')x.db.sqlite.prepare('UPDATE realm_settings SET quarantine=1').run();
      if(change==='contract')x.db.sqlite.prepare("UPDATE tenant_contracts SET policy_epoch=policy_epoch+1 WHERE tenant_id='tenant-a'").run();
    };
    const r=await x.send('events/report',body);assert.notEqual(r.status,200,change);
    assert.equal(count(x,'diagnostic_batches'),0,change);
    if(['revoke','renew','granter'].includes(change))assert.equal((await r.json()).code,'DIAGNOSTIC_CONSENT_REQUIRED',change);
  }
  const x=await setup(t),granted=await x.grant(),revocation={revocation_id:crypto.randomUUID(),consent_id:granted.consent.consent_id};
  const revoked=await x.admin('consents/revoke',revocation);assert.equal(revoked.consent.active,false);
  assert.deepEqual(await x.admin('consents/revoke',revocation),revoked);
  await assert.rejects(x.admin('consents/revoke',{...revocation,revocation_id:crypto.randomUUID()}),e=>e.status===409);
  assert.equal((await json(await x.status([]))).consent.state,'inactive');
  const renewed=await x.grant();assert.equal(renewed.consent.consent_epoch,2);
  const listed=await x.admin('consents/read',{device_id:x.a.identity.device_id},x.a.support);
  assert.deepEqual(listed.consents.map(c=>[c.consent_epoch,c.active,c.revoked_at!==null]),[[2,true,false],[1,false,true]]);assert.equal(listed.scope.max_validity_days,90);
  await assert.rejects(x.admin('consents/read',{device_id:x.a.identity.device_id},x.b.admin,x.b),e=>e.status===403);
  assert.equal((await x.send('events/report',x.batch())).status,403);
  assert.equal((await x.send('events/report',x.batch({consent_epoch:2}))).status,200);
});

test('ERR tenant isolation: another tenant device, admin and consent never cross',async t=>{
  const x=await setup(t);await x.grant();
  assert.equal((await x.send('events/report',x.batch(),{identity:x.b.identity})).status,403);
  await assert.rejects(x.grant({device_id:x.a.identity.device_id},x.b.admin,x.b),e=>e.status===403);
  await assert.rejects(x.admin('events/read',{device_id:x.a.identity.device_id},x.b.admin,x.b),e=>e.status===403);
  await assert.rejects(x.admin('events/read',{device_id:x.b.identity.device_id},x.a.admin,{...x.a,s:x.b.s}),e=>e.status===403);
  await x.grant({},x.b.admin,x.b);
  assert.equal((await x.send('events/report',x.batch(),{identity:x.b.identity})).status,200);
  assert.equal((await x.admin('events/read',{device_id:x.a.identity.device_id})).events.length,0);
});

test('ERR quotas are dedicated per device and tenant and never consume heartbeat budgets',async t=>{
  const x=await setup(t);await x.grant();const day=new Date(NOW).toISOString().slice(0,10);
  x.db.sqlite.prepare('INSERT INTO admission_usage VALUES(?,?,?,?)').run('tenant-a','diag-events:'+x.a.identity.device_id,day,LIMITS.device_batches_day);
  let r=await x.send('events/report',x.batch());assert.equal(r.status,429);assert.equal((await r.json()).code,'REQUEST_LIMIT');
  x.db.sqlite.prepare("UPDATE admission_usage SET count=0 WHERE resource LIKE 'diag-events:%'").run();
  x.db.sqlite.prepare('INSERT INTO admission_usage VALUES(?,?,?,?)').run('tenant-a','diag-events',day,LIMITS.tenant_batches_day);
  assert.equal((await x.send('events/report',x.batch())).status,429);
  x.db.sqlite.prepare("UPDATE admission_usage SET count=0 WHERE resource='diag-events'").run();
  assert.equal((await x.send('events/report',x.batch())).status,200);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM admission_usage WHERE resource='fleet' OR resource=?").get(x.a.identity.device_id).n,0);
  x.db.sqlite.prepare('INSERT INTO admission_usage VALUES(?,?,?,?)').run('tenant-a','diag-status:'+x.a.identity.device_id,day,LIMITS.device_status_day);
  assert.equal((await x.status([])).status,429);
});

test('ERR closed batch rejects free text, paths, URLs, exceptions, unknown fields, duplicates and oversize',async t=>{
  const x=await setup(t);await x.grant();
  const bad=[
    {events:[x.event({code:'/Users/synthetic/secret.log'})]},{events:[x.event({component:'https://synthetic.invalid/x'})]},
    {events:[x.event({stage:'TypeError: synthetic'})]},{events:[{...x.event(),message:'synthetic'}]},{detail:'synthetic'},
    {events:[x.event({bucket_start:NOW+1})]},{events:[x.event({bucket_start:NOW-8*DAY})]},{events:[x.event({bucket_start:NOW+LIMITS.bucket_ms})]},
    {events:[x.event({count:0})]},{events:[x.event({count:LIMITS.count_max+1})]},{events:[]},{events:[x.event(),x.event()]},
    {events:Array.from({length:65},(_,i)=>x.event({bucket_start:NOW-i*LIMITS.bucket_ms}))},
    {dropped_events:-1},{dropped_events:LIMITS.dropped_max+1},{partial:'unknown'},{consent_epoch:0},{schema_version:'sdc.heartbeat.v1'},
  ];
  for(const change of bad){const r=await x.send('events/report',x.batch(change));assert.equal(r.status,400,JSON.stringify(change));}
  const body=x.batch(),duplicate=JSON.stringify(body).replace('"partial":false','"partial":false,"partial":false');
  assert.equal((await x.send('events/report',body,{raw:duplicate})).status,400);
  assert.equal((await x.send('events/report',body,{raw:'﻿'+JSON.stringify(body)})).status,400);
  const max=x.batch({dropped_events:LIMITS.dropped_max,partial:true,events:Array.from({length:64},(_,i)=>x.event({component:'notification',stage:'shutdown',code:'INTEGRITY_FAILURE',severity:'critical',bucket_start:NOW-i*LIMITS.bucket_ms,count:LIMITS.count_max}))});
  assert.ok(new TextEncoder().encode(JSON.stringify(max)).byteLength<=LIMITS.max_body_bytes);
  assert.equal((await x.send('events/report',max)).status,200);
  assert.equal(count(x,'diagnostic_batches'),1);
});

test('ERR content expires after 7 days while 180-day receipt tombstones keep replay and 409 semantics',async t=>{
  const x=await setup(t);await x.grant({expires_at:NOW+89*DAY});const body=x.batch();
  const accepted=await json(await x.send('events/report',body));assert.equal(accepted.content_state,'stored');
  const retain=async()=>new FleetRepository(x.db,x.now,{tenant:'tenant-a'}).commit('tenant-a',crypto.randomUUID(),x.now(),'cleaned','1=1',[],diagnosticsRetentionWrites({tenant:'tenant-a'}));
  x.advance(7*DAY);await retain();
  assert.equal(count(x,'diagnostic_events'),0);assert.equal(count(x,'diagnostic_batches'),1);
  const replay=await json(await x.send('events/report',body));assert.equal(replay.content_state,'expired');assert.equal(replay.accepted_at,accepted.accepted_at);
  assert.equal((await x.send('events/report',{...body,partial:true})).status,409);
  assert.deepEqual((await json(await x.status([body.batch_id]))).batches,[{batch_id:body.batch_id,state:'accepted',content_state:'expired'}]);
  x.advance(DAY);assert.equal((await json(await x.send('events/report',body))).content_state,'expired');
  assert.equal((await x.send('events/report',{...body,partial:true})).status,409);
  assert.equal((await x.send('events/report',x.batch({events:[x.event({bucket_start:NOW})]}))).status,400);
  x.advance(-DAY);
  x.advance(173*DAY);await retain();assert.equal(count(x,'diagnostic_batches'),0);
});

test('ERR event read filters content whose retention ends between its SELECT and the audit commit',async t=>{
  const x=await setup(t);await x.grant();await x.send('events/report',x.batch());
  x.db.beforeBatch=async()=>{x.advance(LIMITS.retention_ms);};
  const read=await x.admin('events/read',{device_id:x.a.identity.device_id});
  assert.deepEqual(read.events,[]);assert.equal(read.batches[0].content_state,'expired');
  x.advance(-LIMITS.retention_ms);const fresh=await x.admin('events/read',{device_id:x.a.identity.device_id});
  assert.equal(fresh.events.length,1);assert.equal(Object.hasOwn(fresh.events[0],'expires_at'),false);
});

test('ERR explicit deletion removes content atomically with audit and keeps the tombstone',async t=>{
  const x=await setup(t);await x.grant();const body=x.batch();await x.send('events/report',body);
  await assert.rejects(x.admin('events/delete',{deletion_id:crypto.randomUUID(),device_id:x.a.identity.device_id},x.a.support),e=>e.status===403);
  assert.equal(count(x,'diagnostic_events'),1);
  const deletion={deletion_id:crypto.randomUUID(),device_id:x.a.identity.device_id};
  const deleted=await x.admin('events/delete',deletion);assert.equal(deleted.code,'diagnostic_events_deleted');
  assert.equal(count(x,'diagnostic_events'),0);assert.equal(x.db.sqlite.prepare('SELECT content_state FROM diagnostic_batches').get().content_state,'deleted');
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='DIAGNOSTIC_EVENTS_DELETED'").get().n,1);
  assert.equal((await json(await x.send('events/report',body))).content_state,'deleted');
  const later=x.batch();assert.equal((await x.send('events/report',later)).status,200);
  assert.deepEqual(await x.admin('events/delete',deletion),deleted);assert.equal(count(x,'diagnostic_events'),1);
  await assert.rejects(x.admin('events/delete',{...deletion,device_id:x.b.identity.device_id}),e=>e.status===403);
  assert.deepEqual((await x.admin('events/deletion',{deletion_id:deletion.deletion_id})).deletion,deleted.deletion);
  await assert.rejects(x.admin('events/deletion',{deletion_id:crypto.randomUUID()}),e=>e.status===403);
  await assert.rejects(x.admin('events/deletion',{deletion_id:deletion.deletion_id},x.b.admin,x.b),e=>e.status===403);
  assert.throws(()=>x.db.sqlite.prepare('UPDATE diagnostic_deletions SET deleted_at=0').run(),/DIAGNOSTIC_IMMUTABLE/);
  const stop=diagnosticsRetentionWrites({tenant:'tenant-a'},{mode:'stop'});
  await new FleetRepository(x.db,x.now,{tenant:'tenant-a'}).commit('tenant-a',crypto.randomUUID(),x.now(),'stopped','1=1',[],stop);
  assert.equal((await x.send('events/report',x.batch())).status,403);
});

test('ERR-05 platform faults reach only an injected fixed-code observer and are unavailable otherwise',async()=>{
  assert.deepEqual(await platformFault(undefined,{component:'ingest',code:'D1_UNAVAILABLE'},NOW),{state:'unavailable'});
  assert.deepEqual(await platformFault(()=>{throw new Error('synthetic');},{component:'ingest',code:'D1_UNAVAILABLE'},NOW),{state:'unavailable'});
  assert.deepEqual(await platformFault(async()=>false,{component:'ingest',code:'D1_UNAVAILABLE'},NOW),{state:'unavailable'});
  assert.deepEqual(await platformFault(()=>true,{component:'ingest',code:'synthetic free text'},NOW),{state:'invalid'});
  const seen=[];
  assert.deepEqual(await platformFault(r=>{seen.push(r);return true;},{component:'console',code:'ACCESS_UNAVAILABLE'},NOW+1234),{state:'delivered'});
  assert.deepEqual(seen,[{schema_version:VERSIONS.platformFault,component:'console',code:'ACCESS_UNAVAILABLE',bucket_start:NOW}]);
  assert.ok(Object.isFrozen(seen[0]));
});

test('ERR-06 case artifact needs an individual digest/size approval on top of the case and local consent',async t=>{
  const x=await setup(t),caseId=crypto.randomUUID(),device=x.a.identity.device_id;
  await x.support('cases/open',{case_id:caseId,device_id:device,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},x.a.support);
  await x.support('cases/consent',{consent_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
  const preview=await x.supportSend('cases/preview',{schema_version:'sdc.support.v1',preview_id:crypto.randomUUID(),case_id:caseId});assert.equal(preview.status,200);
  const p=await verifySupportEnvelope((await preview.json()).preview,{purpose:'consent-preview',keys:x.signing.pins,now:x.now(),
    expected:{tenant:'tenant-a',installation:'installation-a',environment:'synthetic',device_id:device,case_id:caseId,claim_id:x.a.claim,key_id:x.a.identity.key_id}});
  const accepted=await x.supportSend('cases/accept',{schema_version:'sdc.support.v1',accept_id:crypto.randomUUID(),preview_id:p.preview_id,consent_binding_hash:p.consent_binding_hash,local_consent_epoch:1,local_receipt_id:crypto.randomUUID()});
  assert.equal(accepted.status,200);
  const artifact={schema_version:VERSIONS.artifact,case_id:caseId,events:[x.event()],dropped_events:0,partial:false};
  const submit=(changes={})=>({schema_version:VERSIONS.artifactSubmit,artifact_id:crypto.randomUUID(),approval_id:crypto.randomUUID(),case_id:caseId,case_epoch:p.case_epoch,local_consent_epoch:1,artifact_sha256:'',artifact,...changes});
  const sha=await hashArtifact(artifact),unapproved=submit({artifact_sha256:sha});
  let r=await x.send('case-artifacts/submit',unapproved);assert.equal(r.status,403);assert.equal((await r.json()).code,'DIAGNOSTIC_APPROVAL_REQUIRED');
  assert.equal((await x.send('case-artifacts/submit',submit({artifact_sha256:'e'.repeat(64)}))).status,400);
  const approval={approval_id:crypto.randomUUID(),artifact_id:crypto.randomUUID(),case_id:caseId,device_id:device,case_epoch:p.case_epoch,local_consent_epoch:1,artifact_sha256:sha,artifact_size:artifactSize(artifact)};
  await assert.rejects(x.admin('case-artifacts/approve',approval,x.a.support),e=>e.status===403);
  const approved=await x.admin('case-artifacts/approve',approval);assert.equal(approved.approval.consumed_at,null);
  assert.equal((await x.send('case-artifacts/submit',submit({artifact_id:approval.artifact_id,approval_id:approval.approval_id,artifact_sha256:sha,
    artifact:{...artifact,partial:true}}))).status,400);
  const body=submit({artifact_id:approval.artifact_id,approval_id:approval.approval_id,artifact_sha256:sha});
  r=await x.send('case-artifacts/submit',body);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));
  const receipt=await json(r);assert.equal(receipt.content_state,'stored');assert.deepEqual(await json(await x.send('case-artifacts/submit',body)),receipt);
  assert.equal((await x.send('case-artifacts/submit',body,{raw:JSON.stringify(body,null,1)})).status,409);
  const read=await x.admin('case-artifacts/read',{case_id:caseId,device_id:device},x.a.support);
  assert.equal(read.artifacts.length,1);assert.equal(canonical(read.artifacts[0].artifact),canonical(artifact));
  const second={...approval,approval_id:crypto.randomUUID(),artifact_id:crypto.randomUUID()};await x.admin('case-artifacts/approve',second);
  await x.support('cases/close',{close_id:crypto.randomUUID(),case_id:caseId,case_epoch:p.case_epoch,state:'closed',customer_confirmed:false});
  assert.notEqual((await x.send('case-artifacts/submit',submit({artifact_id:second.artifact_id,approval_id:second.approval_id,artifact_sha256:sha}))).status,200);
  assert.equal(count(x,'diagnostic_case_artifacts'),1);
});

test('ERR-05 never-resolving observers time out with an abort signal and the broker still answers',async()=>{
  let signal;const started=Date.now();
  assert.deepEqual(await platformFault((r,o)=>{signal=o.signal;return new Promise(()=>{});},{component:'support',code:'UNEXPECTED'},NOW,{timeoutMs:20}),{state:'unavailable'});
  assert.equal(signal.aborted,true);assert.ok(Date.now()-started<LIMITS.observer_timeout_ms);
  assert.deepEqual(await platformFault(async()=>Promise.reject(new Error('synthetic')),{component:'support',code:'UNEXPECTED'},NOW),{state:'unavailable'});
  assert.equal(LIMITS.observer_timeout_ms,2000);
});

test('ERR shared global admission applies to every diagnostic commit without touching heartbeat budgets',async t=>{
  const x=await setup(t);await x.grant();const day=new Date(NOW).toISOString().slice(0,10);
  x.db.sqlite.prepare('INSERT INTO global_admission_usage VALUES(?,10000) ON CONFLICT(bucket) DO UPDATE SET count=10000').run(day);
  const r=await x.send('events/report',x.batch());assert.equal(r.status,429);assert.equal(count(x,'diagnostic_batches'),0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM admission_usage WHERE resource='fleet'").get().n,0);
  x.db.sqlite.prepare('UPDATE global_admission_usage SET count=0').run();
  assert.equal((await x.send('events/report',x.batch())).status,200);
  assert.ok(x.db.sqlite.prepare('SELECT SUM(count) n FROM global_admission_usage').get().n>=1);
});

test('ERR stored admin results are returned only while the caller still holds current authority, and reads are audited',async t=>{
  const x=await setup(t),body={consent_id:crypto.randomUUID(),device_id:x.a.identity.device_id,expires_at:NOW+30*DAY};
  await x.admin('consents/grant',body);
  await assert.rejects(x.admin('consents/grant',{...body,device_id:x.b.identity.device_id}),e=>e.status===403);
  await assert.rejects(x.admin('consents/grant',{...body,expires_at:NOW+31*DAY}),e=>e.status===409);
  x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE subject=? AND permission='support.operate'").run(NOW,x.a.admin.subject);
  await assert.rejects(x.admin('consents/grant',body),e=>e.status===403);
  await assert.rejects(x.admin('consents/grant',{...body,expires_at:NOW+31*DAY}),e=>e.status===403);
  await x.admin('consents/read',{device_id:x.a.identity.device_id},x.a.support);
  await x.admin('events/read',{device_id:x.a.identity.device_id},x.a.support);
  assert.deepEqual(x.db.sqlite.prepare("SELECT action FROM audit_events WHERE action IN ('DIAGNOSTIC_CONSENTS_VIEWED','DIAGNOSTIC_EVENTS_VIEWED') ORDER BY action").all().map(r=>r.action),['DIAGNOSTIC_CONSENTS_VIEWED','DIAGNOSTIC_EVENTS_VIEWED']);
});

test('ERR self tenant owner can grant and the device report is accepted; a non-owner self member cannot grant',async t=>{
  const x=await setup(t),db=x.db,env=x.env,self={tenant:'self',installation:'self',environment:'synthetic'};
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic','active',?)").run(identity.device_id,NOW);
  db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES('self',?,?,1,'active',?,?,?,?,?)`)
    .run(identity.device_id,identity.key_id,await encryptKey(env,self,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
  const owner={issuer:ISSUER,subject:'synthetic-owner',expiresAt:NOW+200*DAY,csrfExpiresAt:NOW+200*DAY},tenant={s:self,identity};
  db.sqlite.prepare("INSERT INTO admin_memberships VALUES('self',?,'synthetic-viewer','auditor',1)").run(ISSUER);
  await assert.rejects(x.grant({},{...owner,subject:'synthetic-viewer'},tenant),e=>e.status===403);
  const granted=await x.grant({},owner,tenant);assert.equal(granted.consent.active,true);
  assert.equal((await x.send('events/report',x.batch(),{identity})).status,200);
  db.sqlite.prepare("UPDATE admin_memberships SET role='auditor' WHERE tenant_id='self' AND subject='synthetic-owner'").run();
  assert.equal((await x.send('events/report',x.batch(),{identity})).status,403);
});
