import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, fleetHeartbeat } from './support.js';
import { digest } from '../src/security.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { FleetRepository } from '../fleet/repository.js';
import { createIngest } from '../fleet/ingest.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { SUPPORT_CONSENT, CAPABILITY_REVISION, actorRef, canonical, hashApproval, hashIntent, validateApproval } from '../fleet/support/contracts.js';
import { verifySupportEnvelope } from '../fleet/support/signatures.js';

const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const base64=v=>Buffer.from(v).toString('base64url');
const keys=crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']).then(async pair=>({
  privateKey:base64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),
  pins:[{kid:'synthetic-preview',spki:base64(await crypto.subtle.exportKey('spki',pair.publicKey)),purposes:['operation','execution-grant','consent-preview'],not_before:NOW-DAY,expires_at:NOW+10*DAY}],
}));
async function setup(t,{self=false}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const signing=await keys,env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-support-realm',
    SUPPORT_SIGNING_KID:'synthetic-preview',SUPPORT_PRIVATE_KEY:signing.privateKey,SUPPORT_PINNED_KEYS:JSON.stringify(signing.pins)};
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
  const admin={...support,subject:self?'synthetic-owner':'synthetic-admin'},identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()},claim=crypto.randomUUID();
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)").run(tenant,identity.device_id,installation,NOW);
  db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)`)
    .run(tenant,identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,pending_expires_at,consent_revision,realm_epoch)
    VALUES(?,?,?,'synthetic','Synthetic',?,?,?,'active',?,?,?,?,'sdc-consent-v1',?)`).run(tenant,crypto.randomUUID(),installation,'f'.repeat(64),NOW,NOW+DAY,claim,identity.device_id,identity.key_id,NOW-1,env.REALM_EPOCH);
  if(!self)for(const who of [support,admin]){
    db.sqlite.prepare('INSERT INTO admin_memberships VALUES(?,?,?,?,1)').run(tenant,who.issuer,who.subject,who===admin?'tenant_admin':'support_operator');
    for(const permission of ['support.read','support.operate'])db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
      VALUES(?,?,?,?,?,?,'device',?,?,1,?,?,?,?)`).run(tenant,crypto.randomUUID(),who.issuer,who.subject,installation,'synthetic',identity.device_id,permission,env.REALM_EPOCH,NOW-1,NOW+10*DAY,NOW);
  }
  const repo=new FleetRepository(db,()=>now,{tenant}),broker=createSupportBroker(()=>now),caseId=crypto.randomUUID();
  const x={db,env,s,support,admin,identity,claim,caseId,signing,now:()=>now,advance:ms=>{now+=ms;}};
  x.mutate=(path,body,who=admin)=>supportAdminMutation('/admin/v1/support/'+path,body,env,s,repo,who,crypto.randomUUID(),now);
  await x.mutate('cases/open',{case_id:caseId,device_id:identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},support);
  x.consent=(changes={})=>x.mutate('cases/consent',{consent_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1','connectivity.status.v1'],local_consent_epoch:1,...changes});
  x.close=()=>x.mutate('cases/close',{close_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,state:'closed',customer_confirmed:false});
  x.body=()=>({schema_version:'sdc.support.v1',preview_id:crypto.randomUUID(),case_id:caseId});
  x.send=async(path,body,options={})=>broker.fetch(await fleetRequest('/v2/support/'+path,body,options.identity??identity,{now,host:'support.invalid',...options}),env);
  x.payload=async response=>verifySupportEnvelope((await response.json()).preview,{purpose:'consent-preview',keys:signing.pins,now,expected:{tenant,installation,environment:'synthetic',device_id:identity.device_id,case_id:caseId,claim_id:claim,key_id:identity.key_id}});
  x.prepare=async()=>{
    await x.consent();const r=await x.send('cases/preview',x.body());assert.equal(r.status,200,JSON.stringify(await r.clone().json()));const p=await x.payload(r);
    return {schema_version:'sdc.support.v1',accept_id:crypto.randomUUID(),preview_id:p.preview_id,consent_binding_hash:p.consent_binding_hash,local_consent_epoch:p.local_consent_epoch,local_receipt_id:crypto.randomUUID()};
  };
  x.poll=()=>({schema_version:'sdc.support.v1',poll_id:crypto.randomUUID(),case_id:x.caseId,capability_revision:CAPABILITY_REVISION,local_consent_epoch:1});
  x.propose=async()=>{const operation_id=crypto.randomUUID(),p=await x.mutate('operations/propose',{operation_id,case_id:x.caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},support);await x.mutate('operations/approve',{operation_id,approval_id:crypto.randomUUID(),intent_hash:p.data.intent_hash});return operation_id;};
  x.admit=async operation_id=>{
    const r=await x.send('requests/poll',x.poll());assert.equal(r.status,200,JSON.stringify(await r.clone().json()));const p=JSON.parse(Buffer.from((await r.json()).operation.payload,'base64url').toString('utf8'));
    const b={schema_version:'sdc.support.v1',admission_id:crypto.randomUUID(),operation_id,payload_hash:p.payload_hash,receipt_id:crypto.randomUUID(),local_consent_epoch:1,owner_generation:'f'.repeat(32)};
    assert.equal((await x.send('operations/admit',b)).status,200);return b;
  };
  x.grant=b=>({schema_version:'sdc.support.v1',grant_request_id:crypto.randomUUID(),operation_id:b.operation_id,payload_hash:b.payload_hash,receipt_id:b.receipt_id,admission_id:b.admission_id});
  return x;
}
const stripId=({request_id,...v})=>v;

test('R4 local receipt acceptance is separate from preview and required before operation delivery',async t=>{
  const x=await setup(t),body=await x.prepare(),operationId=await x.propose();
  assert.notEqual((await x.send('requests/poll',x.poll())).status,200);
  const accepted=await x.send('cases/accept',body);assert.equal(accepted.status,200,JSON.stringify(await accepted.clone().json()));
  const ack=await accepted.json();assert.equal(ack.local_receipt_id,body.local_receipt_id);assert.equal(ack.state,'accepted');assert.equal(ack.expires_at,NOW+1800000);
  const r=await x.send('requests/poll',x.poll());assert.equal(r.status,200,JSON.stringify(await r.clone().json()));const data=await r.json();
  const p=JSON.parse(Buffer.from(data.operation.payload,'base64url').toString('utf8'));
  validateApproval(data.approval,{now:x.now()});assert.equal(p.operation_id,operationId);assert.equal(p.device_epoch,1);assert.equal(data.approval.device_epoch,1);
  assert.equal(data.approval.approval_kind,'individual');assert.equal(data.approval.intent_hash,await hashIntent(p));assert.equal(data.approval.approval_hash,await hashApproval(data.approval));assert.equal(data.approval.approval_hash,p.approval_hash);
  const admitted=await x.admit(operationId),grant=await x.send('operations/grant',x.grant(admitted));assert.equal(grant.status,200);
  const gp=JSON.parse(Buffer.from((await grant.json()).grant.payload,'base64url').toString('utf8'));assert.equal(gp.device_epoch,p.device_epoch);
});

test('R4 local consent ACK replay after preview expiry is immutable and never extends its deadline',async t=>{
  const x=await setup(t),body=await x.prepare();x.db.afterCommit=()=>{throw new Error('SYNTHETIC_ACK_LOSS');};
  let r=await x.send('cases/accept',body);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));const first=stripId(await r.json());
  x.advance(300001);r=await x.send('cases/accept',body);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));assert.deepEqual(stripId(await r.json()),first);
  assert.equal((await x.send('cases/accept',body,{raw:JSON.stringify(body,null,1)})).status,409);
  assert.equal((await x.send('cases/accept',{...body,local_receipt_id:crypto.randomUUID()})).status,409);
  assert.notEqual((await x.send('cases/accept',{...body,accept_id:crypto.randomUUID()})).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_local_consents').get().n,1);
  assert.equal(x.db.sqlite.prepare('SELECT expires_at FROM support_local_consents').get().expires_at,NOW+1800000);
});

test('R4 local acceptance has a five minute initial window and enforces exact preview binding',async t=>{
  for(const change of ['late','hash','epoch','preview','extra']){
    const x=await setup(t),body=await x.prepare();
    if(change==='late')x.advance(300000);
    if(change==='hash')body.consent_binding_hash='e'.repeat(64);
    if(change==='epoch')body.local_consent_epoch=2;
    if(change==='preview')body.preview_id=crypto.randomUUID();
    if(change==='extra')body.owner_generation='f'.repeat(32);
    const r=await x.send('cases/accept',body);assert.notEqual(r.status,200,change);assert.equal((await r.json()).state,undefined);
    assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_local_consents').get().n,0);
  }
});

test('R4 local consent current authority and revocation are rechecked at acceptance CAS',async t=>{
  for(const change of ['close','operator','approver','credential','device','claim','realm','deadline']){
    const x=await setup(t),body=await x.prepare();
    x.db.beforeBatch=async()=>{
      if(change==='close')await x.close();
      if(change==='operator')x.db.sqlite.prepare("UPDATE support_case_assignees SET revoked_at=? WHERE permission='case.operate'").run(x.now());
      if(change==='approver')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.admin.subject);
      if(change==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
      if(change==='device')x.db.sqlite.prepare('UPDATE devices SET policy_epoch=policy_epoch+1').run();
      if(change==='claim')x.db.sqlite.prepare("UPDATE enrollments SET state='rejected'").run();
      if(change==='realm')x.db.sqlite.prepare('UPDATE realm_settings SET quarantine=1').run();
      if(change==='deadline')x.advance(300000);
    };
    const r=await x.send('cases/accept',body);assert.notEqual(r.status,200,change);assert.equal((await r.json()).state,undefined);
    assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_local_consents').get().n,0);
  }
});

test('R4 local consent concurrent acceptance emits one receipt and audit failure exposes no ACK',async t=>{
  const x=await setup(t),body=await x.prepare();let other;
  x.db.beforeBatch=async()=>{other=await x.send('cases/accept',body);};
  const first=await x.send('cases/accept',body);assert.equal(first.status,200);assert.equal(other.status,200);assert.deepEqual(stripId(await first.json()),stripId(await other.json()));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_local_consents').get().n,1);
  const y=await setup(t),p=await y.prepare();y.db.failSQL=/INSERT INTO audit_events/;const r=await y.send('cases/accept',p);assert.equal(r.status,503);
  assert.equal(y.db.sqlite.prepare('SELECT COUNT(*) n FROM support_local_consents').get().n,0);
});

test('R4 local receipt and requester set are checked again at poll admission and grant',async t=>{
  for(const stage of ['poll','admit','grant']){
    const x=await setup(t),body=await x.prepare();assert.equal((await x.send('cases/accept',body)).status,200);const operationId=await x.propose();
    let admitted;
    if(stage==='admit'){
      const data=await(await x.send('requests/poll',x.poll())).json(),p=JSON.parse(Buffer.from(data.operation.payload,'base64url').toString('utf8'));
      admitted={schema_version:'sdc.support.v1',admission_id:crypto.randomUUID(),operation_id:operationId,payload_hash:p.payload_hash,receipt_id:crypto.randomUUID(),local_consent_epoch:1,owner_generation:'f'.repeat(32)};
    }
    if(stage==='grant')admitted=await x.admit(operationId);
    x.db.beforeBatch=()=>x.db.sqlite.prepare("UPDATE support_local_consents SET operator_refs='[]'").run();
    const r=await x.send(stage==='poll'?'requests/poll':stage==='admit'?'operations/admit':'operations/grant',stage==='poll'?x.poll():stage==='admit'?admitted:x.grant(admitted));
    assert.notEqual(r.status,200,stage);const data=await r.json();assert.equal(data.operation,undefined);assert.equal(data.grant,undefined);
    assert.equal(x.db.sqlite.prepare('SELECT grant_id FROM support_operations').get().grant_id,null);
  }
});

test('R4 poll returns only a matching individual approval and never signs corrupt approval data',async t=>{
  for(const change of ['hash','kind','race']){
    const x=await setup(t),body=await x.prepare();await x.send('cases/accept',body);await x.propose();
    const mutate=()=>{
      const row=x.db.sqlite.prepare('SELECT approval FROM support_operations').get(),approval=JSON.parse(row.approval);
      if(change==='kind')approval.approval_kind='preauthorized';else approval.approval_hash='e'.repeat(64);
      x.db.sqlite.prepare('UPDATE support_operations SET approval=?').run(JSON.stringify(approval));
    };
    // 承認データの事後改竄はidentityトリガで拒否される(raceはcommit内hookの失敗として伝播)
    if(change==='race'){x.db.beforeBatch=mutate;const r=await x.send('requests/poll',x.poll());assert.notEqual(r.status,200,change);}
    else assert.throws(mutate,/SUPPORT_OPERATION_IDENTITY/);
    assert.equal(x.db.sqlite.prepare('SELECT envelope FROM support_operations').get().envelope,null);
  }
});

test('R4 lost diagnostic ACK after case close reconciles metadata without resending the report body',async t=>{
  const x=await setup(t),body=await x.prepare();await x.send('cases/accept',body);const operationId=await x.propose(),a=await x.admit(operationId);
  assert.equal((await x.send('operations/grant',x.grant(a))).status,200);
  const report={schema_version:'sdc.support.v1',report_id:crypto.randomUUID(),operation_id:operationId,payload_hash:a.payload_hash,receipt_id:a.receipt_id,state_revision:1,state:'succeeded',observed_at:x.now(),
    result:{schema_version:'sdc.support.diagnostic-result.v1',diagnostic_id:'runtime.status.v1',generated_at:x.now(),observed_at:null,status:'unknown',duration_ms:null,error_code:'SOURCE_UNKNOWN',data:{mode:'unknown',process:'unknown',installed_commit:null,loaded_commit:null,installed_version:null,loaded_version:null}}};
  x.db.afterCommit=async()=>{await x.close();throw new Error('SYNTHETIC_ACK_LOSS');};
  const sent=await x.send('operations/report',report);assert.notEqual(sent.status,200);assert.equal(x.db.sqlite.prepare('SELECT state FROM support_operations').get().state,'succeeded');
  const status={schema_version:'sdc.support.v1',status_id:crypto.randomUUID(),operation_id:operationId,payload_hash:a.payload_hash,receipt_id:a.receipt_id,report_id:report.report_id};
  const r=await x.send('operations/status',status);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));const data=await r.json();
  assert.equal(data.report.body_hash,await digest(JSON.stringify(report)));assert.equal(data.report.state,'succeeded');assert.equal(data.report.state_revision,1);
  assert.equal(data.result,undefined);assert.equal(data.grant,undefined);assert.equal(data.operation.state,'succeeded');
  assert.notEqual((await x.send('operations/report',report)).status,200);
  assert.equal((await x.send('operations/report',{...report,result:null})).status,409);
});

test('R4 support admission batches stay within the D1 bound-parameter ceiling',async t=>{
  const x=await setup(t),original=x.db.batch.bind(x.db);let largest=0;
  x.db.batch=async statements=>{for(const statement of statements){largest=Math.max(largest,statement.args.length);assert.ok(statement.args.length<=100,'D1 bindings: '+statement.args.length);}return original(statements);};
  const body=await x.prepare();assert.equal((await x.send('cases/accept',body)).status,200);const operationId=await x.propose(),a=await x.admit(operationId);
  const r=await x.send('operations/grant',x.grant(a));assert.equal(r.status,200,JSON.stringify(await r.clone().json()));assert.ok(largest>0);
});

