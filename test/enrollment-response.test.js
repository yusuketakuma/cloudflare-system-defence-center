import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest } from './support.js';
import { createIngest, CONSENT, CUSTOMER_CONSENT } from '../fleet/ingest.js';
import { digest } from '../src/security.js';

const schema=JSON.parse(readFileSync(new URL('../contracts/fleet/enrollment-response.schema.json',import.meta.url),'utf8'));
const vectors=JSON.parse(readFileSync(new URL('../contracts/fleet/enrollment-response-vectors.json',import.meta.url),'utf8'));
// Only this flat fixture schema subset is checked; this is not a general JSON Schema engine.
function matches(profile,value) {
  const shape=schema.$defs[profile];
  if(!value||typeof value!=='object'||shape.required.some(k=>!Object.hasOwn(value,k))||Object.keys(value).some(k=>!Object.hasOwn(shape.properties,k)))return false;
  return Object.entries(value).every(([key,v])=>{
    let leaf=shape.properties[key];if(leaf.$ref)leaf=schema.$defs[leaf.$ref.split('/').at(-1)];
    const typeOK=!leaf.type||(leaf.type==='integer'?Number.isSafeInteger(v):typeof v===leaf.type);
    return typeOK&&
      (!leaf.pattern||typeof v==='string'&&new RegExp(leaf.pattern).test(v))&&(!leaf.enum||leaf.enum.includes(v))&&
      (!Object.hasOwn(leaf,'const')||v===leaf.const)&&(leaf.minimum===undefined||v>=leaf.minimum)&&(leaf.maximum===undefined||v<=leaf.maximum)&&
      (leaf.minLength===undefined||typeof v==='string'&&[...v].length>=leaf.minLength)&&(leaf.maxLength===undefined||typeof v==='string'&&[...v].length<=leaf.maxLength);
  });
}

test('R3 enrollment response fixtures freeze authoritative pending expiry including active historical values',()=>{
  for(const vector of vectors.vectors)assert.equal(matches(vector.profile,vector.response),vector.valid,vector.name);
  assert.equal(schema.$defs.claim.additionalProperties,false);assert.equal(schema.$defs.status.additionalProperties,false);
});

async function setupEnrollment(t,customer) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),...(customer?{CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1'}:{})};
  const tenant=customer?'tenant-a':'self',installation=customer?'installation-a':'self',consent=customer?CUSTOMER_CONSENT:CONSENT;
  if(customer){
    db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=? WHERE realm_id=1').run(env.REALM_EPOCH);
    db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,1000,10000)');
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);
    db.sqlite.prepare("INSERT INTO installations VALUES(?,?,'synthetic','Synthetic')").run(tenant,installation);
    db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(tenant);
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active',?,'version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,consent,NOW-1,NOW+10*86400000,NOW,NOW);
  }
  const token='s'.repeat(43),enrollment=crypto.randomUUID(),claimId=crypto.randomUUID(),controller=createIngest(()=>now);
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,consent_revision,realm_epoch) VALUES(?,?,?,'synthetic','Synthetic',?,?,?,'issued',?,?)`).run(tenant,enrollment,installation,await digest(token),now,now+900000,consent,env.REALM_EPOCH??null);
  const send=async(path,body,identity)=>controller.fetch(await fleetRequest(path,body,identity,{now}),env);
  const body={token,key:KEY,claim_id:claimId,connector_version:'0.1.0',...(customer?{credential_storage:'keychain'}:{})};
  return {db,env,tenant,enrollment,claimId,consent,send,body,advance:ms=>{now+=ms;},setTime:value=>{now=value;}};
}

for(const customer of [false,true])test(`R3 ${customer?'customer':'self'} enrollment responses use the committed deadline without renewing it`,async t=>{
  const x=await setupEnrollment(t,customer),{db,env,tenant,enrollment,claimId,consent,send,body}=x;
  let response=await send('/v2/enrollments/claim',body);assert.equal(response.status,202);const identity=await response.json();
  assert.ok(matches('claim',identity));
  assert.equal((await send('/v2/enrollments/confirm',{claim_id:claimId,consent_revision:consent},identity)).status,409);
  const deadline=db.sqlite.prepare('SELECT pending_expires_at FROM enrollments WHERE enrollment_id=?').get(enrollment).pending_expires_at;
  assert.equal(identity.pending_expires_at,deadline);
  x.advance(1000);response=await send('/v2/enrollments/claim',body);assert.equal((await response.json()).pending_expires_at,deadline);
  const shortened=deadline-123000;
  db.sqlite.prepare('UPDATE enrollments SET pending_expires_at=? WHERE enrollment_id=?').run(shortened,enrollment);
  response=await send('/v2/enrollments/status',{claim_id:claimId},identity);assert.equal(response.status,200);assert.equal((await response.json()).pending_expires_at,shortened);
  db.sqlite.prepare("UPDATE enrollments SET state='admin_approved' WHERE enrollment_id=?").run(enrollment);
  response=await send('/v2/enrollments/confirm',{claim_id:claimId,consent_revision:consent},identity);assert.equal(response.status,200);const confirmed=await response.json();assert.ok(matches('status',confirmed));assert.equal(confirmed.pending_expires_at,shortened);
  x.setTime(deadline+1000);
  response=await send('/v2/enrollments/status',{claim_id:claimId},identity);assert.equal(response.status,200);const active=await response.json();assert.equal(active.state,'active');assert.equal(active.pending_expires_at,shortened);
});

for(const customer of [false,true])test(`R3 ${customer?'customer':'self'} enrollment rejects invalid display metadata before confirmation and accepts Unicode label boundaries`,async t=>{
  const x=await setupEnrollment(t,customer),{db,env,tenant,enrollment,claimId,consent,send,body}=x;
  const identity=await(await send('/v2/enrollments/claim',body)).json();
  db.sqlite.prepare("UPDATE enrollments SET state='admin_approved' WHERE enrollment_id=?").run(enrollment);
  for(const [column,value] of [['display_name',''],['display_name','a'.repeat(513)],['display_name','Synthetic\u0001'],['display_name','Synthetic\u007f'],['alias',''],['alias','a'.repeat(41)],['alias','Synthetic\n'],['alias','Synthetic\u007f']]) {
    db.sqlite.prepare("UPDATE installations SET display_name='Synthetic' WHERE tenant_id=?").run(tenant);
    db.sqlite.prepare("UPDATE enrollments SET alias='Synthetic' WHERE enrollment_id=?").run(enrollment);
    if(column==='display_name')db.sqlite.prepare('UPDATE installations SET display_name=? WHERE tenant_id=?').run(value,tenant);
    else db.sqlite.prepare('UPDATE enrollments SET alias=? WHERE enrollment_id=?').run(value,enrollment);
    for(const route of ['status','confirm']){
      const r=await send('/v2/enrollments/'+route,{claim_id:claimId,...(route==='confirm'?{consent_revision:consent}:{})},identity);
      assert.equal(r.status,503);assert.equal((await r.json()).code,'ENROLLMENT_METADATA_UNAVAILABLE');
    }
    assert.equal(db.sqlite.prepare('SELECT state FROM devices WHERE device_id=?').get(identity.device_id).state,'pending');
  }
  db.sqlite.prepare('UPDATE installations SET display_name=? WHERE tenant_id=?').run('😀'.repeat(512),tenant);
  db.sqlite.prepare('UPDATE enrollments SET alias=? WHERE enrollment_id=?').run('合成'.repeat(20),enrollment);
  const r=await send('/v2/enrollments/confirm',{claim_id:claimId,consent_revision:consent},identity);assert.equal(r.status,200);
  assert.ok(matches('confirm',await r.json()));
});

for(const customer of [false,true])test(`R3 ${customer?'customer':'self'} pending status and confirm reject cancellation revoke restore and deadline inside the admission CAS`,async t=>{
  for(const route of ['status','confirm'])for(const change of ['approval','credential','realm','deadline']) {
    const x=await setupEnrollment(t,customer),{db,env,send,body,enrollment,claimId,consent}=x;
    const claim=await send('/v2/enrollments/claim',body);assert.equal(claim.status,202);const identity=await claim.json();
    db.sqlite.prepare("UPDATE enrollments SET state='admin_approved',pending_expires_at=? WHERE enrollment_id=?").run(NOW+1000,enrollment);
    const before=db.sqlite.prepare('SELECT COUNT(*) n FROM request_commits').get().n;
    db.beforeBatch=async()=>{
      if(change==='approval')db.sqlite.prepare("UPDATE enrollments SET state='rejected' WHERE enrollment_id=?").run(enrollment);
      if(change==='credential')db.sqlite.prepare("UPDATE device_credentials SET status='revoked' WHERE device_id=?").run(identity.device_id);
      if(change==='realm'){env.REALM_EPOCH='synthetic-restored-realm';db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=1,realm_epoch=?').run(env.REALM_EPOCH);}
      if(change==='deadline')x.advance(1001);
    };
    const response=await send('/v2/enrollments/'+route,{claim_id:claimId,...(route==='confirm'?{consent_revision:consent}:{})},identity);
    assert.notEqual(response.status,200,route+':'+change);
    assert.notEqual(db.sqlite.prepare('SELECT state FROM devices WHERE device_id=?').get(identity.device_id).state,'active');
    assert.equal(db.sqlite.prepare('SELECT COUNT(*) n FROM request_commits').get().n,before);
  }
});
