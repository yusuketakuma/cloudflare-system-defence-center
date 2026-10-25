import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, fleetHeartbeat } from './support.js';
import { digest } from '../src/security.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { FleetRepository } from '../fleet/repository.js';
import { createIngest } from '../fleet/ingest.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { SUPPORT_CONSENT, actorRef, canonical } from '../fleet/support/contracts.js';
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
  x.send=async(body=x.body(),options={})=>broker.fetch(await fleetRequest('/v2/support/cases/preview',body,options.identity??identity,{now,host:'support.invalid',...options}),env);
  x.payload=async response=>verifySupportEnvelope((await response.json()).preview,{purpose:'consent-preview',keys:signing.pins,now,expected:{tenant,installation,environment:'synthetic',device_id:identity.device_id,case_id:caseId,claim_id:claim,key_id:identity.key_id}});
  return x;
}
const stripId=({request_id,...v})=>v;

test('R4 preview signed metadata bootstraps only separately approved case and never creates an operation',async t=>{
  for(const self of [false,true]){
    const x=await setup(t,{self});assert.equal((await x.send()).status,403);
    await x.consent();const r=await x.send();assert.equal(r.status,200,JSON.stringify(await r.clone().json()));
    const p=await x.payload(r);assert.equal(p.case_epoch,1);assert.equal(p.local_consent_epoch,1);assert.equal(p.device_epoch,1);
    assert.equal(p.expires_at,NOW+300000);assert.equal(p.consent_expires_at,NOW+1800000);
    assert.deepEqual(p.diagnostic_ids,['connectivity.status.v1','runtime.status.v1']);assert.deepEqual(p.operator_refs,[await actorRef(x.support)]);
    assert.equal(p.approved_by,await actorRef(x.admin));
    for(const table of ['support_operations','support_device_requests','support_diagnostic_results','ingest_receipts'])assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM '+table).get().n,0);
    const row=x.db.sqlite.prepare('SELECT * FROM support_consent_previews').get();assert.equal(row.payload,canonical(p));
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='SUPPORT_CONSENT_PREVIEWED'").get().n,1);
  }
});

test('R4 preview current central consent alone never authorizes support from R1 heartbeat input',async t=>{
  const x=await setup(t);await x.consent();
  const r=await createIngest(()=>x.now()).fetch(await fleetRequest('/v2/heartbeats',{...fleetHeartbeat(),case_id:x.caseId},x.identity),x.env);
  assert.equal(r.status,400);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_consent_previews').get().n,0);
  for(const change of [{path:'/other'},{origin:'https://other.invalid'},{local_consent_epoch:1},{tenant:'tenant-b'},{key_id:x.identity.key_id}])assert.equal((await x.send({...x.body(),...change})).status,400);
});

test('R4 preview immutable raw ID retry ACK loss and concurrent signing recover one stored envelope',async t=>{
  const x=await setup(t);await x.consent();const body=x.body();
  x.db.afterCommit=()=>{throw new Error('SYNTHETIC_ACK_LOSS');};
  const first=await x.send(body);assert.equal(first.status,200);const data=stripId(await first.json());
  x.advance(1000);assert.deepEqual(stripId(await(await x.send(body)).json()),data);
  assert.equal((await x.send(body,{raw:JSON.stringify(body,null,1)})).status,409);
  assert.equal((await x.send({...body,case_id:crypto.randomUUID()})).status,409);
  const concurrent=x.body();let other;x.db.beforeBatch=async()=>{other=await x.send(concurrent);};
  const r=await x.send(concurrent);assert.equal(r.status,200);assert.equal(other.status,200);assert.deepEqual(stripId(await r.json()),stripId(await other.json()));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_consent_previews').get().n,2);
});

test('R4 preview cancellation and current authority races never emit or persist a signature',async t=>{
  for(const change of ['case','consent','operator','operator-grant','approver','approval-grant','credential','device','realm','claim','policy','deadline']){
    const x=await setup(t);await x.consent();
    x.db.beforeBatch=async()=>{
      if(change==='case')await x.close();
      if(change==='consent')x.db.sqlite.prepare('UPDATE support_case_consents SET revoked_at=?').run(x.now());
      if(change==='operator')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.support.subject);
      if(change==='operator-grant')x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE subject=? AND permission='support.operate'").run(x.now(),x.support.subject);
      if(change==='approver')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.admin.subject);
      if(change==='approval-grant')x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE subject=? AND permission='support.operate'").run(x.now(),x.admin.subject);
      if(change==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
      if(change==='device')x.db.sqlite.prepare('UPDATE devices SET policy_epoch=policy_epoch+1').run();
      if(change==='realm')x.db.sqlite.prepare("UPDATE realm_settings SET quarantine=1,realm_epoch='restored-realm'").run();
      if(change==='claim')x.db.sqlite.prepare("UPDATE enrollments SET state='rejected'").run();
      if(change==='policy')x.db.sqlite.prepare('UPDATE tenant_contracts SET policy_epoch=policy_epoch+1').run();
      if(change==='deadline')x.advance(300001);
    };
    const r=await x.send();assert.notEqual(r.status,200,change);assert.equal((await r.json()).preview,undefined,change);
    assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_consent_previews').get().n,0,change);
  }
});

test('R4 preview current policy cancellation and key rotation deny old IDs without renewing consent',async t=>{
  for(const change of ['close','operator','claim','key','deadline','contract']){
    const x=await setup(t);await x.consent();const body=x.body(),r=await x.send(body);assert.equal(r.status,200);
    if(change==='close')await x.close();
    if(change==='operator')x.db.sqlite.prepare("UPDATE support_case_assignees SET revoked_at=? WHERE permission='case.operate'").run(x.now());
    if(change==='claim')x.db.sqlite.prepare("UPDATE enrollments SET state='rejected'").run();
    if(change==='key')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
    if(change==='deadline')x.advance(300000);
    if(change==='contract')x.db.sqlite.prepare('UPDATE tenant_contracts SET consent_expires_at=?').run(NOW);
    const retry=await x.send(body);assert.notEqual(retry.status,200,change);assert.equal((await retry.json()).preview,undefined);
    assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_consent_previews').get().n,1);
    assert.equal(x.db.sqlite.prepare('SELECT expires_at FROM support_consent_previews').get().expires_at,NOW+300000);
  }
});

test('R4 preview distinct preview IDs preserve stable consent binding and clamp all current deadlines',async t=>{
  const x=await setup(t);await x.consent();const first=await x.payload(await x.send());x.advance(1000);
  const next=await x.payload(await x.send());assert.notEqual(next.preview_id,first.preview_id);assert.equal(next.consent_binding_hash,first.consent_binding_hash);
  assert.equal(next.consent_expires_at,first.consent_expires_at);assert.equal(next.expires_at,NOW+301000);
  const y=await setup(t);await y.consent();y.db.sqlite.prepare('UPDATE tenant_contracts SET consent_expires_at=?').run(NOW+7000);
  const p=await y.payload(await y.send());assert.equal(p.expires_at,NOW+7000);assert.equal(p.consent_expires_at,NOW+7000);
});

test('R4 preview requires exactly one full-scope active enrollment and explicit third pin purpose',async t=>{
  for(const change of ['missing','wrong-scope','wrong-realm','duplicate','old-pin','wrong-key']){
    const x=await setup(t);await x.consent();
    if(change==='missing')x.db.sqlite.prepare('DELETE FROM enrollments').run();
    if(change==='wrong-scope'){
      x.db.sqlite.prepare("INSERT INTO installations VALUES(?,'other-installation','other','Synthetic')").run(x.s.tenant);
      x.db.sqlite.prepare("UPDATE enrollments SET installation_id='other-installation',environment='other'").run();
    }
    if(change==='wrong-realm')x.db.sqlite.prepare("UPDATE enrollments SET realm_epoch='other'").run();
    if(change==='duplicate')x.db.sqlite.prepare(`INSERT INTO enrollments SELECT tenant_id,?,installation_id,environment,alias,?,issued_at,token_expires_at,state,?,device_id,key_id,fingerprint,pending_expires_at,consent_revision,realm_epoch FROM enrollments`).run(crypto.randomUUID(),'e'.repeat(64),crypto.randomUUID());
    if(change==='old-pin')x.env.SUPPORT_PINNED_KEYS=JSON.stringify(x.signing.pins.map(p=>({...p,purposes:['operation','execution-grant']})));
    if(change==='wrong-key')x.env.SUPPORT_SIGNING_KID='unregistered';
    const r=await x.send();assert.notEqual(r.status,200,change);assert.equal((await r.json()).preview,undefined);
    assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_consent_previews').get().n,0);
  }
});

test('R4 preview rejects foreign cases device environment and unknown fields without discovery',async t=>{
  const x=await setup(t);await x.consent();
  for(const body of [{...x.body(),case_id:crypto.randomUUID()},{...x.body(),case_id:x.identity.device_id}])assert.equal((await x.send(body)).status,403);
  x.env.ENVIRONMENT='other';assert.equal((await x.send()).status,403);x.env.ENVIRONMENT='synthetic';
  for(const raw of ['{"schema_version":"sdc.support.v1","preview_id":"'+crypto.randomUUID()+'","case_id":"'+x.caseId+'","case_id":"'+x.caseId+'"}',JSON.stringify({...x.body(),filename:'synthetic.json'})])assert.equal((await x.send(x.body(),{raw})).status,400);
  assert.equal((await x.send(x.body(),{identity:{device_id:crypto.randomUUID(),key_id:crypto.randomUUID()}})).status,403);
});

test('R4 preview audit failure rolls back metadata receipt and separate quota preserves normal monitoring',async t=>{
  const x=await setup(t);await x.consent();x.db.failSQL=/INSERT INTO audit_events/;
  let r=await x.send();assert.equal(r.status,503);assert.equal((await r.json()).preview,undefined);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_consent_previews').get().n,0);
  const body=x.body();r=await x.send(body);assert.equal(r.status,200);
  const row=x.db.sqlite.prepare('SELECT * FROM support_consent_previews').get();
  for(let i=1;i<60;i++)x.db.sqlite.prepare('INSERT INTO support_consent_previews VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(row.tenant_id,row.device_id,crypto.randomUUID(),row.case_id,row.key_id,row.claim_id,row.body_hash,row.binding_hash,row.payload,row.response,row.created_at,row.expires_at);
  assert.equal((await x.send()).status,409);assert.equal((await x.send(body)).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM admission_usage').get().n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_operations').get().n,0);
  const heartbeat=await createIngest(()=>x.now()).fetch(await fleetRequest('/v2/heartbeats',fleetHeartbeat(),x.identity),x.env);assert.equal(heartbeat.status,200);
});

test('R4 preview operator set is complete bounded and rechecked without exceeding SQL parameter limits',async t=>{
  const x=await setup(t);await x.consent();
  const add=async i=>{
    const who={issuer:ISSUER,subject:'synthetic-extra-'+i},ref=await actorRef(who);
    x.db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,?,'support_operator',1)").run(x.s.tenant,who.issuer,who.subject);
    x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
      VALUES(?,?,?,?,?,?,'device',?,'support.operate',1,?,?,?,?)`).run(x.s.tenant,crypto.randomUUID(),who.issuer,who.subject,x.s.installation,x.s.environment,x.identity.device_id,x.env.REALM_EPOCH,NOW-1,NOW+DAY,NOW);
    await x.mutate('cases/assign',{assignment_id:crypto.randomUUID(),case_id:x.caseId,case_epoch:1,assignee_ref:ref,permissions:['case.operate'],enabled:true});
  };
  for(let i=1;i<16;i++)await add(i);
  x.db.beforeBatch=statements=>{for(const statement of statements)assert.ok(statement.args.length<=100,'D1 binding limit: '+statement.args.length);};
  const p=await x.payload(await x.send());assert.equal(p.operator_refs.length,16);assert.deepEqual(p.operator_refs,[...p.operator_refs].sort());
  x.db.beforeBatch=async()=>{await add(16);};
  let r=await x.send();assert.notEqual(r.status,200);assert.equal((await r.json()).preview,undefined);
  r=await x.send();assert.equal(r.status,403);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_consent_previews').get().n,1);
});
