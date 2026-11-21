import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, fleetHeartbeat, accessFixture } from './support.js';
import { digest } from '../src/security.js';
import { FleetRepository } from '../fleet/repository.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { csrfToken } from '../fleet/access.js';
import { createConsole } from '../fleet/console.js';
import { createIngest } from '../fleet/ingest.js';
import { runRetention, requestTenantStop, quarantineRealm } from '../fleet/retention.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { SUPPORT_CONSENT, CAPABILITY_REVISION, actorRef } from '../fleet/support/contracts.js';
import { verifySupportEnvelope } from '../fleet/support/signatures.js';

const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const base64=v=>Buffer.from(v).toString('base64url');
const keyPromise=crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']).then(async pair=>({
  privateKey:base64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),
  keys:[{kid:'synthetic-support-1',spki:base64(await crypto.subtle.exportKey('spki',pair.publicKey)),purposes:['operation','execution-grant','consent-preview'],not_before:NOW-DAY,expires_at:NOW+10*DAY}],
}));

async function setup(t,{self=false}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  for(const m of ['0020_mcs_auto_foundation.sql','0021_mcs_auto_rollout.sql'])db.sqlite.exec(readFileSync(new URL('../fleet/migrations/'+m,import.meta.url),'utf8'));
  const signing=await keyPromise,env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-support-realm',
    SUPPORT_SIGNING_KID:'synthetic-support-1',SUPPORT_PRIVATE_KEY:signing.privateKey,SUPPORT_PINNED_KEYS:JSON.stringify(signing.keys)};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,10000,100000)');
  const tenant=self?'self':'tenant-a',installation=self?'self':'installation-a',s={tenant,installation,environment:'synthetic'};
  if(!self){
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);db.sqlite.prepare("INSERT INTO installations VALUES(?,?,'synthetic','Synthetic')").run(tenant,installation);
    db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(tenant);
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,NOW-1,NOW+10*DAY,NOW,NOW);
  }
  const support={issuer:ISSUER,subject:self?'synthetic-owner':'synthetic-support',expiresAt:NOW+10*DAY,csrfExpiresAt:NOW+10*DAY};
  const admin={...support,subject:self?'synthetic-owner':'synthetic-admin'};
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)").run(tenant,identity.device_id,installation,NOW);
  db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)`).run(tenant,identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,pending_expires_at,consent_revision,realm_epoch)
    VALUES(?,?,?,'synthetic','Synthetic',?,?,?,'active',?,?,?,?,'sdc-consent-v1',?)`).run(tenant,crypto.randomUUID(),installation,'f'.repeat(64),NOW,NOW+DAY,crypto.randomUUID(),identity.device_id,identity.key_id,NOW-1,env.REALM_EPOCH);
  if(!self)for(const who of [support,admin]){
    db.sqlite.prepare('INSERT INTO admin_memberships VALUES(?,?,?,?,1)').run(tenant,who.issuer,who.subject,who===admin?'tenant_admin':'support_operator');
    for(const permission of ['support.read','support.operate','lifecycle.manage'])db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,1,?,?,?,?)`).run(tenant,crypto.randomUUID(),who.issuer,who.subject,installation,'synthetic',permission==='lifecycle.manage'?'installation':'device',permission==='lifecycle.manage'?null:identity.device_id,permission,env.REALM_EPOCH,NOW-1,NOW+10*DAY,NOW);
  }
  const repo=new FleetRepository(db,()=>now,{tenant,globalLimits:true}),broker=createSupportBroker(()=>now);
  const x={db,env,s,repo,support,admin,identity,signing,broker,now:()=>now,advance:ms=>{now+=ms;},path:'/admin/v1/support/'};
  x.mutate=(path,body,who=admin)=>supportAdminMutation(x.path+path,body,env,s,repo,who,crypto.randomUUID(),now);
  x.send=async(path,body,options={})=>broker.fetch(await fleetRequest('/v2/support/'+path,body,options.identity??identity,{now,host:'support.invalid',...options}),env);
  x.open=async()=>{const id=crypto.randomUUID();await x.mutate('cases/open',{case_id:id,device_id:identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},support);return id;};
  x.consent=caseId=>x.mutate('cases/consent',{consent_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
  x.accept=async(caseId)=>{
    const preview=await x.send('cases/preview',{schema_version:'sdc.support.v1',preview_id:crypto.randomUUID(),case_id:caseId});assert.equal(preview.status,200,JSON.stringify(await preview.clone().json()));
    const payload=JSON.parse(Buffer.from((await preview.json()).preview.payload,'base64url').toString('utf8'));
    const b={schema_version:'sdc.support.v1',accept_id:crypto.randomUUID(),preview_id:payload.preview_id,consent_binding_hash:payload.consent_binding_hash,local_consent_epoch:payload.local_consent_epoch,local_receipt_id:crypto.randomUUID()};
    const r=await x.send('cases/accept',b);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));return b;
  };
  x.close=caseId=>x.mutate('cases/close',{close_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,state:'closed',customer_confirmed:false});
  x.ready=async()=>{const caseId=await x.open();await x.consent(caseId);await x.accept(caseId);const operationId=crypto.randomUUID();const p=await x.mutate('operations/propose',{operation_id:operationId,case_id:caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},support);await x.mutate('operations/approve',{operation_id:operationId,approval_id:crypto.randomUUID(),intent_hash:p.data.intent_hash});return {caseId,operationId,payloadHash:db.sqlite.prepare('SELECT payload_hash FROM support_operations WHERE operation_id=?').get(operationId).payload_hash};};
  x.poll=caseId=>({schema_version:'sdc.support.v1',poll_id:crypto.randomUUID(),case_id:caseId,capability_revision:CAPABILITY_REVISION,local_consent_epoch:1});
  x.admit=async o=>{await x.send('requests/poll',x.poll(o.caseId));const b={schema_version:'sdc.support.v1',admission_id:crypto.randomUUID(),operation_id:o.operationId,payload_hash:o.payloadHash,receipt_id:crypto.randomUUID(),local_consent_epoch:1,owner_generation:'f'.repeat(32)};const r=await x.send('operations/admit',b);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));return b;};
  x.grant=b=>({schema_version:'sdc.support.v1',grant_request_id:crypto.randomUUID(),operation_id:b.operation_id,payload_hash:b.payload_hash,receipt_id:b.receipt_id,admission_id:b.admission_id});
  x.report=(b,overrides={})=>({schema_version:'sdc.support.v1',report_id:crypto.randomUUID(),operation_id:b.operation_id,payload_hash:b.payload_hash,receipt_id:b.receipt_id,state_revision:1,state:'running',observed_at:now,result:null,...overrides});
  x.diagnostic=()=>({schema_version:'sdc.support.diagnostic-result.v1',diagnostic_id:'runtime.status.v1',generated_at:now,observed_at:null,status:'partial',duration_ms:null,error_code:'SOURCE_UNKNOWN',data:{mode:'hermes',process:'running',installed_commit:null,loaded_commit:null,installed_version:null,loaded_version:null}});
  return x;
}
const noRequestId=value=>{const {request_id,...body}=value;return body;};

for(const self of [false,true])test(`R4a ${self?'self':'customer'} fixed diagnosis requires case consent individual approval admission and one-use grant`,async t=>{
  const x=await setup(t,{self}),o=await x.ready(),poll=x.poll(o.caseId);
  let r=await x.send('requests/poll',poll);assert.equal(r.status,200);const first=await r.json();assert.ok(first.operation);assert.equal(r.headers.get('cache-control'),'no-store');
  const payload=await verifySupportEnvelope(first.operation,{purpose:'operation',keys:x.signing.keys,now:x.now(),expected:{device_id:x.identity.device_id,case_id:o.caseId,audience:x.env.AUDIENCE}});assert.equal(payload.type,'diagnostics.read');
  r=await x.send('requests/poll',poll);assert.deepEqual(noRequestId(await r.json()),noRequestId(first));
  const admitted=await x.admit(o),body=x.grant(admitted);
  r=await x.send('operations/grant',body);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));const grant=await r.json();
  const g=await verifySupportEnvelope(grant.grant,{purpose:'execution-grant',keys:x.signing.keys,now:x.now(),expected:{operation_id:o.operationId,receipt_id:admitted.receipt_id,admission_id:admitted.admission_id,owner_generation:admitted.owner_generation}});assert.ok(g.expires_at-g.issued_at<=30000);
  r=await x.send('operations/grant',body);assert.deepEqual(noRequestId(await r.json()),noRequestId(grant));
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='SUPPORT_GRANT_CONSUMED'").get().n,1);
  const report=x.report(admitted,{state:'succeeded',result:x.diagnostic()});r=await x.send('operations/report',report);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));
  const view=await x.mutate('operations/read',{case_id:o.caseId,device_id:x.identity.device_id},x.support);assert.equal(view.data.operations[0].state,'succeeded');assert.equal(view.data.operations[0].diagnostic.status,'partial');
  assert.equal((await x.send('operations/report',report)).status,200);
  assert.equal((await x.send('operations/report',x.report(admitted,{state_revision:2,state:'failed'}))).status,409);
});

test('R4a heartbeat key cannot collect without current customer consent case grant and individual approval',async t=>{
  const x=await setup(t),caseId=await x.open();
  assert.notEqual((await x.send('requests/poll',x.poll(caseId))).status,200);
  await x.consent(caseId);assert.notEqual((await x.send('requests/poll',x.poll(caseId))).status,200);await x.accept(caseId);const p=await x.send('requests/poll',x.poll(caseId));assert.equal(p.status,200);assert.equal((await p.json()).operation,null);
  const o=await x.mutate('operations/propose',{operation_id:crypto.randomUUID(),case_id:caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},x.support);
  assert.equal((await(await x.send('requests/poll',x.poll(caseId))).json()).operation,null);
  await assert.rejects(x.mutate('operations/approve',{operation_id:o.data.operation_id,approval_id:crypto.randomUUID(),intent_hash:o.data.intent_hash},x.support));
});

test('R4a Console approves without signing keys and Broker never publishes a signature after cancellation wins',async t=>{
  const x=await setup(t),privateKey=x.env.SUPPORT_PRIVATE_KEY;
  const caseId=await x.open();await x.consent(caseId);await x.accept(caseId);delete x.env.SUPPORT_PRIVATE_KEY;
  const proposed=await x.mutate('operations/propose',{operation_id:crypto.randomUUID(),case_id:caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},x.support);
  await x.mutate('operations/approve',{operation_id:proposed.data.operation_id,approval_id:crypto.randomUUID(),intent_hash:proposed.data.intent_hash});
  const o={caseId};assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations').get().state,'approved');
  assert.equal((await x.send('requests/poll',x.poll(o.caseId))).status,503);
  x.env.SUPPORT_PRIVATE_KEY=privateKey;x.db.beforeBatch=()=>x.close(o.caseId);
  const r=await x.send('requests/poll',x.poll(o.caseId));assert.notEqual(r.status,200);assert.equal((await r.json()).operation,undefined);
  const row=x.db.sqlite.prepare('SELECT state,envelope FROM support_operations').get();assert.equal(row.state,'canceled');assert.equal(row.envelope,null);
});

test('R4a foreign device environment case and unknown IDs are denied without identity fallback',async t=>{
  const x=await setup(t),o=await x.ready(),other=crypto.randomUUID();
  const cases=[x.poll(other),{...x.poll(o.caseId),local_consent_epoch:2}];
  for(const b of cases)assert.equal((await x.send('requests/poll',b)).status,403);
  x.env.ENVIRONMENT='other';assert.equal((await x.send('requests/poll',x.poll(o.caseId))).status,403);x.env.ENVIRONMENT='synthetic';
  const b={schema_version:'sdc.support.v1',admission_id:crypto.randomUUID(),operation_id:other,payload_hash:o.payloadHash,receipt_id:crypto.randomUUID(),local_consent_epoch:1,owner_generation:'f'.repeat(32)};
  assert.equal((await x.send('operations/admit',b)).status,403);
});

test('R4a raw body conflicts and different admission receipt grant IDs never create a second start budget',async t=>{
  const x=await setup(t),o=await x.ready(),poll=x.poll(o.caseId);
  assert.equal((await x.send('requests/poll',poll)).status,200);
  assert.equal((await x.send('requests/poll',poll,{raw:JSON.stringify(poll,null,1)})).status,409);
  const admitted=await x.admit(o);assert.equal((await x.send('operations/admit',{...admitted,owner_generation:'a'.repeat(32)})).status,409);
  assert.equal((await x.send('operations/admit',{...admitted,admission_id:crypto.randomUUID(),receipt_id:crypto.randomUUID()})).status,409);
  const grant=x.grant(admitted);assert.equal((await x.send('operations/grant',grant)).status,200);
  assert.equal((await x.send('operations/grant',{...grant,grant_request_id:crypto.randomUUID()})).status,409);
});

test('R4a cancellation and current assignee approver or consent revocation before grant CAS refuses execution bytes',async t=>{
  for(const change of ['case','assignee','approver','consent','deadline']) {
    const x=await setup(t),o=await x.ready(),admitted=await x.admit(o),grant=x.grant(admitted);
    x.db.beforeBatch=async()=>{
      if(change==='case')await x.close(o.caseId);
      if(change==='assignee')x.db.sqlite.prepare("UPDATE support_case_assignees SET revoked_at=? WHERE permission='case.operate'").run(x.now());
      if(change==='approver')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.admin.subject);
      if(change==='consent')x.db.sqlite.prepare('UPDATE support_case_consents SET revoked_at=?').run(x.now());
      if(change==='deadline')x.advance(1800001);
    };
    const r=await x.send('operations/grant',grant);assert.notEqual(r.status,200,change);assert.equal((await r.json()).grant,undefined);
    assert.equal(x.db.sqlite.prepare('SELECT grant_id FROM support_operations WHERE operation_id=?').get(o.operationId).grant_id,null);
  }
});

test('R4a grant deadline is bounded by current actor grant and unchanged on ACK loss or replay',async t=>{
  const x=await setup(t),o=await x.ready(),admitted=await x.admit(o),body=x.grant(admitted);
  x.db.sqlite.prepare("UPDATE admin_scope_grants SET expires_at=? WHERE permission='support.operate' AND subject=?").run(NOW+12000,x.support.subject);
  x.db.sqlite.prepare('UPDATE tenant_contracts SET consent_expires_at=? WHERE tenant_id=?').run(NOW+8000,x.s.tenant);
  x.db.afterCommit=async()=>{throw new Error('SYNTHETIC_ACK_LOSS');};
  let r=await x.send('operations/grant',body);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));const first=await r.json();
  assert.equal(x.db.sqlite.prepare('SELECT grant_expires_at FROM support_operations').get().grant_expires_at,NOW+8000);
  x.advance(1000);r=await x.send('operations/grant',body);assert.deepEqual(noRequestId(await r.json()),noRequestId(first));
  x.advance(12000);r=await x.send('operations/grant',body);assert.notEqual((await r.json()).grant?.purpose,'execution-grant');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_device_requests WHERE kind=\'grant\'').get().n,1);
});

test('R4a concurrent same-request grant returns stored identical envelope and audit rollback exposes no signature',async t=>{
  const x=await setup(t),o=await x.ready(),admitted=await x.admit(o),body=x.grant(admitted);let other;
  x.db.beforeBatch=async()=>{other=await x.send('operations/grant',body);};
  const first=await x.send('operations/grant',body);assert.equal(first.status,200);assert.equal(other.status,200);assert.deepEqual(noRequestId(await first.json()),noRequestId(await other.json()));
  const y=await setup(t),p=await y.ready(),a=await y.admit(p);y.db.failSQL=/INSERT INTO audit_events/;
  const failed=await y.send('operations/grant',y.grant(a));assert.equal(failed.status,503);assert.equal((await failed.json()).grant,undefined);assert.equal(y.db.sqlite.prepare('SELECT grant_id FROM support_operations').get().grant_id,null);
});

test('R4a unknown receipt never authorizes another operation and fixed status can reconcile after case close',async t=>{
  const x=await setup(t),o=await x.ready(),admitted=await x.admit(o);assert.equal((await x.send('operations/grant',x.grant(admitted))).status,200);
  assert.equal((await x.send('operations/report',x.report(admitted,{state:'unknown'}))).status,200);
  await assert.rejects(x.mutate('operations/propose',{operation_id:crypto.randomUUID(),case_id:o.caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},x.support));
  await x.close(o.caseId);
  assert.notEqual((await x.send('operations/grant',x.grant(admitted))).status,200);
  // 権限失効後は証拠なしの成功/失敗を受理しない(restart側と同じくunknownのみ)
  assert.equal((await x.send('operations/report',x.report(admitted,{state_revision:2,state:'succeeded',result:x.diagnostic()}))).status,403);
  assert.equal((await x.send('operations/report',x.report(admitted,{state_revision:2,state:'succeeded'}))).status,403);
  assert.equal((await x.send('operations/report',x.report(admitted,{state_revision:2,state:'unknown'}))).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations').get().state,'unknown');
});

test('R4a old state revisions do not roll back state or freshness and duplicate reports retain receipt identity',async t=>{
  const x=await setup(t),o=await x.ready(),a=await x.admit(o);await x.send('operations/grant',x.grant(a));
  const running=x.report(a);assert.equal((await x.send('operations/report',running)).status,200);
  x.advance(1000);assert.equal((await x.send('operations/report',x.report(a,{state_revision:3,state:'unknown'}))).status,200);
  assert.equal((await x.send('operations/report',x.report(a,{state_revision:2}))).status,409);
  assert.equal((await x.send('operations/report',running)).status,200);
  const row=x.db.sqlite.prepare('SELECT state,state_revision,observed_at FROM support_operations').get();assert.equal(row.state,'unknown');assert.equal(row.state_revision,3);assert.equal(row.observed_at,NOW+1000);
});

test('R4a late authoritative diagnosis resolves unknown without rewriting its generation time or rolling back the observation watermark',async t=>{
  const x=await setup(t),o=await x.ready(),a=await x.admit(o);await x.send('operations/grant',x.grant(a));
  x.advance(1000);const diagnostic=x.diagnostic(),generated=x.now();
  x.advance(9000);assert.equal((await x.send('operations/report',x.report(a,{state:'unknown'}))).status,200);
  x.advance(5000);const late=x.report(a,{state_revision:2,state:'succeeded',observed_at:generated,result:diagnostic});
  const r=await x.send('operations/report',late);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));
  const row=x.db.sqlite.prepare('SELECT state,state_revision,observed_at,updated_at FROM support_operations').get();
  assert.equal(row.state,'succeeded');assert.equal(row.state_revision,2);assert.equal(row.observed_at,NOW+10000);assert.equal(row.updated_at,NOW+15000);
  const stored=JSON.parse(x.db.sqlite.prepare('SELECT result FROM support_diagnostic_results').get().result);assert.equal(stored.generated_at,generated);assert.equal(stored.observed_at,null);
  assert.equal((await x.send('operations/report',late)).status,200);
});

test('R4a diagnostics reject PHI-like free fields mismatched IDs and missing results before storing',async t=>{
  const x=await setup(t),o=await x.ready(),a=await x.admit(o);await x.send('operations/grant',x.grant(a));
  for(const result of [{...x.diagnostic(),patient_name:'SYNTHETIC_FORBIDDEN'}, {...x.diagnostic(),data:{...x.diagnostic().data,log:'SYNTHETIC_RAW'}},null])assert.equal((await x.send('operations/report',x.report(a,{state:'succeeded',result}))).status,400);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_diagnostic_results').get().n,0);
});

test('R4a expiry blocks reads at seven days and retention removes content while preserving operation tombstone',async t=>{
  const x=await setup(t),o=await x.ready(),a=await x.admit(o);await x.send('operations/grant',x.grant(a));await x.send('operations/report',x.report(a,{state:'succeeded',result:x.diagnostic()}));
  x.advance(7*DAY);await assert.rejects(x.mutate('operations/read',{case_id:o.caseId,device_id:x.identity.device_id},x.support));
  await runRetention(x.env,x.s,x.repo);assert.equal(x.db.sqlite.prepare('SELECT result FROM support_diagnostic_results').get().result,null);assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations').get().state,'succeeded');
});

test('R4a tenant stop and restore quarantine invalidate unconsumed support without changing consumed outcomes',async t=>{
  const x=await setup(t),o=await x.ready();await requestTenantStop({stop_id:crypto.randomUUID(),confirm_tenant:x.s.tenant,reason_code:'CONSENT_WITHDRAWN',return_delete_ref:null,delete_after:null},x.env,x.s,x.repo,x.admin,crypto.randomUUID(),x.now());
  assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations').get().state,'canceled');assert.equal((await x.send('requests/poll',x.poll(o.caseId))).status,403);
  const y=await setup(t),p=await y.ready(),a=await y.admit(p);await y.send('operations/grant',y.grant(a));
  const selfRepo=new FleetRepository(y.db,()=>y.now()),expected=y.env.REALM_EPOCH;y.env.REALM_EPOCH='synthetic-new-realm';
  await quarantineRealm(y.env,selfRepo,{expected_epoch:expected,new_epoch:y.env.REALM_EPOCH,approval_id:crypto.randomUUID()});
  assert.equal((await y.send('operations/report',y.report(a,{state:'unknown'}))).status,403);assert.equal(y.db.sqlite.prepare('SELECT state FROM support_operations').get().state,'grant_consumed');
});

test('R4a control limits are separate from heartbeat and unsupported transport input stays closed',async t=>{
  const x=await setup(t),o=await x.ready(),poll=x.poll(o.caseId);
  x.db.sqlite.prepare(`INSERT INTO support_device_requests(tenant_id,device_id,request_id,case_id,kind,body_hash,response,created_at) VALUES(?,?,?,?,'poll',?,'{}',?)`).run(x.s.tenant,x.identity.device_id,crypto.randomUUID(),o.caseId,'a'.repeat(64),NOW);
  for(let i=1;i<240;i++)x.db.sqlite.prepare('INSERT INTO support_device_requests SELECT tenant_id,device_id,?,case_id,kind,body_hash,operation_id,response,created_at FROM support_device_requests LIMIT 1').run(crypto.randomUUID());
  assert.equal((await x.send('requests/poll',poll)).status,409);
  const heartbeat=await createIngest(()=>x.now()).fetch(await fleetRequest('/v2/heartbeats',fleetHeartbeat(),x.identity,{now:x.now()}),x.env);assert.equal(heartbeat.status,200);
  const request=await fleetRequest('/v2/support/requests/poll',poll,x.identity,{now:x.now(),host:'support.invalid'});
  for(const u of ['https://support.invalid/v2/support/requests/poll?x=1','https://other.invalid/v2/support/requests/poll'])assert.equal((await x.broker.fetch(new Request(u,{method:'POST',headers:request.headers,body:JSON.stringify(poll)}),x.env)).status,403);
  assert.equal((await x.send('requests/poll',poll,{raw:'{"poll_id":1,"poll_id":2}'})).status,400);
  assert.equal((await x.broker.fetch(new Request(request.url),x.env)).status,400);
  x.env.SUPPORT_ENABLED='false';assert.equal((await x.send('requests/poll',poll)).status,403);
});

test('R4a Console uses current Access membership CSRF and scoped case views',async t=>{
  const x=await setup(t),jwt=await accessFixture(x.env),controller=createConsole(()=>x.now(),jwt.fetcher),prefix='/tenants/tenant-a/installation-a';
  const post=async(path,body,csrf=true)=>controller.fetch(new Request('https://console.invalid'+prefix+path,{method:'POST',headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':await jwt.token({sub:x.support.subject})},body:JSON.stringify({...body,...(csrf?{csrf:await csrfToken(x.env,x.support,x.now(),'tenant-a')}:{})})}),x.env);
  const body={case_id:crypto.randomUUID(),device_id:x.identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'};
  assert.equal((await post('/admin/v1/support/cases/open',body,false)).status,403);
  assert.equal((await post('/admin/v1/support/cases/open',body)).status,201);
  const get=async(path,subject=x.support.subject)=>controller.fetch(new Request('https://console.invalid'+prefix+path,{headers:{'cf-access-jwt-assertion':await jwt.token({sub:subject})}}),x.env);
  assert.equal((await get('/support')).status,200);
  const detail=await get('/support/'+body.case_id+'/'+x.identity.device_id);assert.equal(detail.status,200);assert.ok((await detail.text()).includes('サポート案件の詳細'));
  assert.equal((await get('/support','synthetic-owner')).status,403);
});

async function unconsumedOperation(x,state) {
  const caseId=await x.open();await x.consent(caseId);await x.accept(caseId);const operationId=crypto.randomUUID();
  const p=await x.mutate('operations/propose',{operation_id:operationId,case_id:caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},x.support);
  if(state!=='proposed')await x.mutate('operations/approve',{operation_id:operationId,approval_id:crypto.randomUUID(),intent_hash:p.data.intent_hash});
  const row=x.db.sqlite.prepare('SELECT payload_hash FROM support_operations WHERE operation_id=?').get(operationId);
  const o={caseId,operationId,payloadHash:row.payload_hash??'0'.repeat(64)};
  const admission=state==='locally_admitted'?await x.admit(o):{schema_version:'sdc.support.v1',admission_id:crypto.randomUUID(),operation_id:operationId,payload_hash:o.payloadHash,receipt_id:crypto.randomUUID(),local_consent_epoch:1,owner_generation:'f'.repeat(32)};
  if(state==='queued')assert.equal((await x.send('requests/poll',x.poll(caseId))).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations WHERE operation_id=?').get(operationId).state,state);
  return {...o,admission};
}
async function oldExecutionDenied(x,admission,grantRequest=x.grant(admission)) {
  for(const [path,body] of [['operations/admit',admission],['operations/grant',grantRequest]]) {
    const r=await x.send(path,body);assert.ok([403,409].includes(r.status),`${path}: ${r.status}`);
    assert.equal((await r.json()).grant,undefined);
  }
}
async function assertConsumedStillBlocks(x,o,admission,expected,grantRequest) {
  const read=()=>x.db.sqlite.prepare('SELECT state,grant_id,receipt_id,admission_id FROM support_operations WHERE operation_id=?').get(o.operationId);
  assert.deepEqual(read(),expected);await oldExecutionDenied(x,admission,grantRequest);
  const nextCase=await x.open();await x.consent(nextCase);
  await assert.rejects(x.mutate('operations/propose',{operation_id:crypto.randomUUID(),case_id:nextCase,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},x.support),e=>e.status===409);
  assert.deepEqual(read(),expected);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_operations').get().n,1);
}
async function consumedOperation(x,state) {
  const o=await x.ready(),admission=await x.admit(o),grantRequest=x.grant(admission);assert.equal((await x.send('operations/grant',grantRequest)).status,200);
  if(state!=='grant_consumed')assert.equal((await x.send('operations/report',x.report(admission,{state}))).status,200);
  const expected=x.db.sqlite.prepare('SELECT state,grant_id,receipt_id,admission_id FROM support_operations WHERE operation_id=?').get(o.operationId);
  assert.equal(expected.state,state);assert.ok(expected.grant_id);return {o,admission,expected,grantRequest};
}

test('R4a closing a case terminalizes every unconsumed stage and frees the device for a new case',async t=>{
  for(const state of ['proposed','approved','queued','locally_admitted']) {
    const x=await setup(t),o=await unconsumedOperation(x,state);await x.close(o.caseId);
    const row=x.db.sqlite.prepare('SELECT state,grant_id FROM support_operations WHERE operation_id=?').get(o.operationId);
    assert.equal(row.state,'canceled',state);assert.equal(row.grant_id,null);await oldExecutionDenied(x,o.admission);
    const next=await x.ready();assert.notEqual(next.caseId,o.caseId);assert.notEqual(next.operationId,o.operationId);
    assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations WHERE operation_id=?').get(next.operationId).state,'approved');
    assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations WHERE operation_id=?').get(o.operationId).state,'canceled');
  }
});
test('R4a case expiry sweep terminalizes every unconsumed stage and admits a new case without reviving old execution',async t=>{
  for(const state of ['proposed','approved','queued','locally_admitted']) {
    const x=await setup(t),o=await unconsumedOperation(x,state);x.advance(1800000);await runRetention(x.env,x.s,x.repo);
    const c=x.db.sqlite.prepare('SELECT state,case_epoch FROM support_cases WHERE case_id=?').get(o.caseId);
    assert.equal(c.state,'expired',state);assert.equal(c.case_epoch,2);
    const row=x.db.sqlite.prepare('SELECT state,grant_id FROM support_operations WHERE operation_id=?').get(o.operationId);
    assert.equal(row.state,'expired',state);assert.equal(row.grant_id,null);await oldExecutionDenied(x,o.admission);
    const next=await x.ready();assert.notEqual(next.caseId,o.caseId);
    assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations WHERE operation_id=?').get(next.operationId).state,'approved');
    assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations WHERE operation_id=?').get(o.operationId).state,'expired');
  }
});
test('R4a case close preserves consumed running and unknown receipts instead of freeing a second operation',async t=>{
  for(const state of ['grant_consumed','running','unknown']) {
    const x=await setup(t),{o,admission,expected,grantRequest}=await consumedOperation(x,state);await x.close(o.caseId);
    await assertConsumedStillBlocks(x,o,admission,expected,grantRequest);
  }
});
test('R4a expiry sweep preserves consumed running and unknown receipts until authoritative reconciliation',async t=>{
  for(const state of ['grant_consumed','running','unknown']) {
    const x=await setup(t),{o,admission,expected,grantRequest}=await consumedOperation(x,state);x.advance(1800000);await runRetention(x.env,x.s,x.repo);
    assert.equal(x.db.sqlite.prepare('SELECT state FROM support_cases WHERE case_id=?').get(o.caseId).state,'expired');
    await assertConsumedStillBlocks(x,o,admission,expected,grantRequest);
  }
});
test('unresolved mcs-auto operation blocks legacy propose until it reaches a terminal phase',async t=>{
  const x=await setup(t),caseId=await x.open();await x.consent(caseId);await x.accept(caseId);
  const seed=(phase,slot_held)=>x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
    VALUES(?,?,?,'hermes-mcs','td','synthetic','stream',?,'realm',?,?,?, ?,1,1,?,?)`).run(x.s.tenant,x.identity.device_id,crypto.randomUUID(),x.s.installation,'a'.repeat(64),'b'.repeat(64),phase,slot_held,NOW,NOW);
  const propose=()=>x.mutate('operations/propose',{operation_id:crypto.randomUUID(),case_id:caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},x.support);
  seed('signing_reserved',1);
  await assert.rejects(propose(),e=>e.status===409);
  x.db.sqlite.prepare("UPDATE mcs_auto_operations SET phase='reported',slot_held=0").run();
  await assert.rejects(propose(),e=>e.status===409);
  x.db.sqlite.prepare("UPDATE mcs_auto_operations SET phase='verified',slot_held=0").run();
  const ok=await propose();assert.ok(ok.data.operation_id);
});
