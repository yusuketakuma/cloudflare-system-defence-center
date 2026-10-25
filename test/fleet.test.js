import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetHeartbeat, fleetRequest, accessFixture } from './support.js';
import { createIngest } from '../fleet/ingest.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';
import { FleetRepository } from '../fleet/repository.js';
import { decryptKey, scope, bytes } from '../fleet/crypto.js';

async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());const env=fleetEnv(db);let now=NOW;db.clock=()=>now;
  const ingest=createIngest(()=>now),jwt=await accessFixture(env),console=createConsole(()=>now,jwt.fetcher);
  const admin=async(path,body)=>console.fetch(new Request('https://console.invalid'+path,{method:'POST',headers:{'content-type':'application/json','cf-access-jwt-assertion':jwt.jwt,origin:'https://console.invalid'},body:JSON.stringify({...body,csrf:await csrfToken(env,{issuer:env.ACCESS_ISSUER,subject:'synthetic-owner'},now)})}),env);
  const send=async(path,body,identity,options={})=>ingest.fetch(await fleetRequest(path,body,identity,{now,...options}),env);
  const issue=async(alias='Synthetic Mac')=>{const r=await admin('/admin/v1/enrollments',{alias});assert.equal(r.status,201);return r.json();};
  const claim=async(token,key=KEY,claim_id=crypto.randomUUID())=>{const r=await send('/v2/enrollments/claim',{token,key,claim_id,connector_version:'0.1.0'});assert.equal(r.status,202,JSON.stringify(await r.clone().json()));return r.json();};
  const activate=async()=>{const issued=await issue(),identity=await claim(issued.token);const row=db.sqlite.prepare('SELECT * FROM enrollments WHERE enrollment_id=?').get(issued.enrollment_id);
    assert.equal((await admin('/admin/v1/enrollments/approve',{enrollment_id:issued.enrollment_id,fingerprint:row.fingerprint.slice(0,16)})).status,200);
    assert.equal((await send('/v2/enrollments/confirm',{claim_id:identity.claim_id,consent_revision:'sdc-self-monitoring-v1'},identity)).status,200);return identity;};
  return {db,env,send,admin,issue,claim,activate,ingest,advance:ms=>{now+=ms;},time:()=>now};
}

test('R1 enrollment is one-use, encrypted, and requires both confirmations',async t=>{
  const x=await setup(t),issued=await x.issue(),identity=await x.claim(issued.token);
  const row=x.db.sqlite.prepare('SELECT * FROM enrollments').get();assert.notEqual(row.token_hash,issued.token);
  const credential=await new FleetRepository(x.db).credential('self',identity.device_id,identity.key_id);
  assert.equal(credential.ciphertext.length,120);assert.equal(Buffer.from(await decryptKey(x.env,scope(x.env),credential)).toString('hex'),KEY);
  assert.ok(!JSON.stringify(identity).includes(KEY));
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),identity)).status,409);
  assert.equal((await x.send('/v2/enrollments/confirm',{claim_id:identity.claim_id,consent_revision:'sdc-self-monitoring-v1'},identity)).status,409);
  const status=await (await x.send('/v2/enrollments/status',{claim_id:identity.claim_id},identity)).json();assert.equal(status.fingerprint,row.fingerprint.slice(0,16));assert.equal(status.alias,'Synthetic Mac');
  const replay=await x.claim(issued.token,KEY,identity.claim_id);assert.equal(replay.device_id,identity.device_id);
  assert.equal((await x.send('/v2/enrollments/claim',{token:issued.token,key:'b2'.repeat(32),claim_id:identity.claim_id,connector_version:'0.1.0'})).status,409);
  assert.equal((await x.admin('/admin/v1/enrollments/approve',{enrollment_id:issued.enrollment_id,fingerprint:'0'.repeat(16)})).status,409);
});

test('R1 token and pending expirations never activate a device',async t=>{
  const x=await setup(t),issued=await x.issue();x.advance(900001);
  assert.equal((await x.send('/v2/enrollments/claim',{token:issued.token,key:KEY,claim_id:crypto.randomUUID(),connector_version:'0.1.0'})).status,409);
  const second=await x.issue(),id=await x.claim(second.token);x.advance(86400001);
  assert.equal((await x.send('/v2/enrollments/status',{claim_id:id.claim_id},id)).status,403);
});

test('R1 active device limit and suspended device cannot resume',async t=>{
  const x=await setup(t),first=await x.activate(),issued=await x.issue(),second=await x.claim(issued.token);
  const row=x.db.sqlite.prepare('SELECT fingerprint FROM enrollments WHERE enrollment_id=?').get(issued.enrollment_id);
  assert.equal((await x.admin('/admin/v1/enrollments/approve',{enrollment_id:issued.enrollment_id,fingerprint:row.fingerprint.slice(0,16)})).status,200);
  assert.equal((await x.send('/v2/enrollments/confirm',{claim_id:second.claim_id,consent_revision:'sdc-self-monitoring-v1'},second)).status,409);
  assert.equal((await x.send('/v2/device/suspend',{},first)).status,200);
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),first)).status,403);
  assert.equal((await x.send('/v2/enrollments/confirm',{claim_id:second.claim_id,consent_revision:'sdc-self-monitoring-v1'},second)).status,200);
});

test('R1 HMAC binds audience exact path body time and identity',async t=>{
  const x=await setup(t),id=await x.activate(),b=fleetHeartbeat();
  for(const options of [{key:'00'.repeat(32)},{audience:'another'},{now:NOW-301000}])assert.equal((await x.send('/v2/heartbeats',b,id,options)).status,401);
  const req=await fleetRequest('/v2/heartbeats',b,id);const bad=new Request(req.url,{method:'POST',headers:req.headers,body:JSON.stringify({...b,sequence:2})});assert.equal((await x.ingest.fetch(bad,x.env)).status,401);
  assert.equal((await x.ingest.fetch(new Request('https://ingest.invalid/v2/heartbeats?query=1',{method:'POST',body:'{}',headers:{'content-type':'application/json'}}),x.env)).status,403);
});

test('R1 nonce reuse and body hash collision preserve committed snapshot',async t=>{
  const x=await setup(t),id=await x.activate(),b=fleetHeartbeat(),nonce='f'.repeat(32);
  assert.equal((await x.send('/v2/heartbeats',b,id,{nonce})).status,200);
  assert.equal((await (await x.send('/v2/heartbeats',b,id,{nonce})).json()).code,'duplicate');
  const changed={...b,event_id:crypto.randomUUID(),sequence:2};assert.equal((await x.send('/v2/heartbeats',changed,id,{nonce})).status,409);
  assert.equal((await x.send('/v2/heartbeats',{...b,sequence:2},id)).status,409);
  assert.equal(x.db.sqlite.prepare('SELECT highest_sequence FROM devices').get().highest_sequence,1);
});

test('R1 sequence watermark survives receipt expiry and duplicate never refreshes observation',async t=>{
  const x=await setup(t),id=await x.activate(),b=fleetHeartbeat({sequence:9});
  assert.equal((await x.send('/v2/heartbeats',b,id)).status,200);x.advance(10000);
  assert.equal((await (await x.send('/v2/heartbeats',b,id)).json()).code,'duplicate');
  assert.equal(x.db.sqlite.prepare('SELECT last_observed_at FROM devices').get().last_observed_at,NOW);
  x.advance(86400000);await x.ingest.scheduled({},x.env);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat({sequence:8}),id)).status,409);
  assert.equal((await x.send('/v2/heartbeats',b,id)).status,200);
});

test('R1 old future and untrusted observations do not replace normal snapshot',async t=>{
  const x=await setup(t),id=await x.activate();assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),id)).status,200);
  const invalid=[{observed_at:new Date(NOW+301000).toISOString().replace('.000Z','Z')},{observed_at:new Date(NOW-86401000).toISOString().replace('.000Z','Z')},{clock_status:'unknown'},{observed_at:new Date(NOW-1000).toISOString().replace('.000Z','Z')}];
  for(let n=0;n<invalid.length;n++) assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat({sequence:n+2,...invalid[n]}),id)).status,200);
  const row=x.db.sqlite.prepare('SELECT * FROM devices').get();assert.equal(row.highest_sequence,5);assert.equal(row.last_observed_at,NOW);assert.equal(JSON.parse(row.snapshot).sequence,1);
});

test('R1 revocation wins over a verified request before commit',async t=>{
  const x=await setup(t),id=await x.activate();
  x.db.beforeBatch=async()=>{assert.equal((await x.admin('/admin/v1/devices/revoke',{device_id:id.device_id,confirm_device_id:id.device_id})).status,200);};
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),id)).status,403);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);assert.equal(x.db.sqlite.prepare('SELECT state FROM devices').get().state,'revoked');
});

test('R1 ingress committed before revocation remains history without resurrection',async t=>{
  const x=await setup(t),id=await x.activate();
  x.db.afterCommit=async()=>{assert.equal((await x.admin('/admin/v1/devices/revoke',{device_id:id.device_id,confirm_device_id:id.device_id})).status,200);};
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),id)).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,1);assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat({sequence:2}),id)).status,403);
});

test('R1 enrollment audit failure rolls back token and credential writes',async t=>{
  const x=await setup(t),issued=await x.issue();x.db.failSQL=/INSERT INTO audit_events/;
  assert.equal((await x.send('/v2/enrollments/claim',{token:issued.token,key:KEY,claim_id:crypto.randomUUID(),connector_version:'0.1.0'})).status,503);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM devices').get().n,0);assert.equal(x.db.sqlite.prepare('SELECT state FROM enrollments').get().state,'issued');
});

test('R1 heartbeat persistence failure returns no ACK and no partial nonce',async t=>{
  const x=await setup(t),id=await x.activate();x.db.failSQL=/UPDATE devices SET last_contact_at/;
  const count=x.db.sqlite.prepare('SELECT COUNT(*) n FROM nonces').get().n;
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),id)).status,503);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM nonces').get().n,count);
});

test('R1 key rotation resumes after prepare and commit response loss without extending grace',async t=>{
  const x=await setup(t),old=await x.activate(),rotation_id=crypto.randomUUID(),key='b2'.repeat(32),oldBody=fleetHeartbeat();
  assert.equal((await x.send('/v2/heartbeats',oldBody,old)).status,200);
  const prepare=await x.send('/v2/keys/prepare',{rotation_id,key},old);assert.equal(prepare.status,200);const prepared=await prepare.json(),fresh={...old,key_id:prepared.key_id};
  assert.equal((await (await x.send('/v2/keys/prepare',{rotation_id,key},old)).json()).key_id,fresh.key_id);
  assert.equal((await x.send('/v2/keys/prepare',{rotation_id,key:KEY},old)).status,409);
  assert.equal((await x.send('/v2/keys/commit',{rotation_id},old)).status,409);
  assert.equal((await x.send('/v2/keys/commit',{rotation_id},fresh,{key})).status,200);
  const deadline=x.db.sqlite.prepare("SELECT expires_at FROM device_credentials WHERE status='retiring'").get().expires_at;x.advance(1000);
  assert.equal((await x.send('/v2/keys/commit',{rotation_id},fresh,{key})).status,200);
  assert.equal(x.db.sqlite.prepare("SELECT expires_at FROM device_credentials WHERE status='retiring'").get().expires_at,deadline);
  assert.equal((await x.send('/v2/heartbeats',oldBody,old)).status,200);
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat({sequence:Number.MAX_SAFE_INTEGER}),old)).status,409);
  assert.equal((await x.send('/v2/keys/prepare',{rotation_id:crypto.randomUUID(),key:KEY},old)).status,409);
  assert.equal((await (await x.send('/v2/keys/status',{rotation_id},old)).json()).state,'active');
  x.advance(86400000);assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat({sequence:2}),old)).status,403);
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat({sequence:2}),fresh,{key})).status,200);
  assert.equal((await x.send('/v2/keys/prepare',{rotation_id:crypto.randomUUID(),key:KEY},fresh,{key})).status,409);
});

test('R1 crypto AAD and SQL foreign keys deny cross-scope reuse',async t=>{
  const x=await setup(t),id=await x.activate(),repo=new FleetRepository(x.db),row=await repo.credential('self',id.device_id,id.key_id);
  await assert.rejects(()=>decryptKey(x.env,{...scope(x.env),environment:'other'},row));
  await assert.rejects(()=>repo.device('other',id.device_id));
  assert.throws(()=>x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'other','synthetic','x','pending',0)").run(crypto.randomUUID()));
});

test('R1 fixed DTO rejects unknown nested fields and malformed versions',async t=>{
  const x=await setup(t),id=await x.activate();
  for(const b of [fleetHeartbeat({hostname:'synthetic'}),fleetHeartbeat({installed:{mcs_commit:null,python_version:'3.14.0',macos_version:'26.0',path:'/synthetic'}}),fleetHeartbeat({connector_version:[]}),fleetHeartbeat({observed_at:'2026-02-30T10:00:00Z'}),fleetHeartbeat({sequence:0}),fleetHeartbeat({sequence:Number.MAX_SAFE_INTEGER+1})])assert.equal((await x.send('/v2/heartbeats',b,id)).status,400);
  for(const raw of ['{"a":1,"a":2}','{"value":NaN}','{"value":1e1000}','[0]'])assert.equal((await x.send('/v2/heartbeats',{},id,{raw})).status,400);
});

test('R1 HMAC matches independent Python vector',async()=>{
  const {readFileSync}=await import('node:fs'),{canonical}=await import('../fleet/crypto.js'),{hmac,digest}=await import('../src/security.js');
  const v=JSON.parse(readFileSync(new URL('../contracts/fleet/hmac-vectors.json',import.meta.url))).vectors[0];
  assert.equal(await digest(v.raw_body),v.body_hash);assert.equal(canonical(v.audience,v.path,v.device_id,v.key_id,v.time,v.nonce,v.body_hash),v.canonical);assert.equal(await hmac(v.key,v.canonical),v.signature);
});

test('R1 old sequence is rejected even while its receipt remains',async t=>{
  const x=await setup(t),id=await x.activate(),b=fleetHeartbeat();
  assert.equal((await x.send('/v2/heartbeats',b,id)).status,200);assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat({sequence:2}),id)).status,200);
  assert.equal((await x.send('/v2/heartbeats',b,id)).status,409);
});

test('R1 duplicate classification is decided inside concurrent commit boundary',async t=>{
  const x=await setup(t),id=await x.activate(),b=fleetHeartbeat();
  x.db.beforeBatch=async()=>{assert.equal((await (await x.send('/v2/heartbeats',b,id)).json()).code,'accepted');};
  assert.equal((await (await x.send('/v2/heartbeats',b,id)).json()).code,'duplicate');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,1);
});

test('R1 lost device confirmation response converges without reactivation or epoch extension',async t=>{
  const x=await setup(t),id=await x.activate(),body={claim_id:id.claim_id,consent_revision:'sdc-self-monitoring-v1'};
  const epoch=x.db.sqlite.prepare('SELECT policy_epoch FROM devices').get().policy_epoch;
  assert.equal((await x.send('/v2/enrollments/confirm',body,id)).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT policy_epoch FROM devices').get().policy_epoch,epoch);
  await x.admin('/admin/v1/devices/revoke',{device_id:id.device_id,confirm_device_id:id.device_id});
  assert.equal((await x.send('/v2/enrollments/confirm',body,id)).status,403);
});

test('R1 expired pending enrollment cleanup releases capacity without deleting history',async t=>{
  const x=await setup(t),issued=await x.issue(),id=await x.claim(issued.token);x.advance(86400001);
  await x.ingest.scheduled({},x.env);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM devices').get().state,'revoked');
  assert.equal(x.db.sqlite.prepare('SELECT state FROM enrollments').get().state,'expired');
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='ENROLLMENT_EXPIRED'").get().n,1);
  assert.equal((await x.send('/v2/enrollments/status',{claim_id:id.claim_id},id)).status,403);
});

test('R1 expired prepared key permits a new generation without key reuse',async t=>{
  const x=await setup(t),id=await x.activate();
  assert.equal((await x.send('/v2/keys/prepare',{rotation_id:crypto.randomUUID(),key:KEY},id)).status,409);
  assert.equal((await x.send('/v2/keys/prepare',{rotation_id:crypto.randomUUID(),key:'b2'.repeat(32)},id)).status,200);x.advance(86400001);await x.ingest.scheduled({},x.env);
  assert.equal((await x.send('/v2/keys/prepare',{rotation_id:crypto.randomUUID(),key:'c3'.repeat(32)},id)).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT MAX(generation) g FROM device_credentials').get().g,3);
});

test('R1 request limits are atomic and do not block revocation',async t=>{
  const x=await setup(t),id=await x.activate();x.db.sqlite.exec('UPDATE request_limits SET device_day=1');
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),id)).status,429);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);
  assert.equal((await x.send('/v2/device/suspend',{},id)).status,200);
  assert.equal((await x.admin('/admin/v1/devices/revoke',{device_id:id.device_id,confirm_device_id:id.device_id})).status,200);
});

test('R1 latest clock anomaly remains visible while prior normal snapshot is preserved',async t=>{
  const x=await setup(t),id=await x.activate();await x.send('/v2/heartbeats',fleetHeartbeat(),id);
  await x.send('/v2/heartbeats',fleetHeartbeat({sequence:2,clock_status:'skewed'}),id);
  const row=x.db.sqlite.prepare('SELECT * FROM devices').get();assert.equal(row.last_observed_at,NOW);assert.equal(JSON.parse(row.snapshot).sequence,1);
  const {deviceView}=await import('../fleet/console.js');const view=deviceView(row,NOW);assert.equal(view.clock_status,'skewed');assert.equal(view.observation,'clock_untrusted');
});

test('R1 duplicate does not refresh contact observation watermark or receipt expiry',async t=>{
  const x=await setup(t),id=await x.activate(),body=fleetHeartbeat();await x.send('/v2/heartbeats',body,id);
  const prior=x.db.sqlite.prepare('SELECT * FROM devices').get(),receipt=x.db.sqlite.prepare('SELECT * FROM ingest_receipts').get();x.advance(300000);
  assert.equal((await (await x.send('/v2/heartbeats',body,id)).json()).code,'duplicate');
  assert.deepEqual(x.db.sqlite.prepare('SELECT * FROM devices').get(),prior);assert.deepEqual(x.db.sqlite.prepare('SELECT * FROM ingest_receipts').get(),receipt);
});

test('R1 DB admission clock rejects token expiry during batch wait',async t=>{
  const x=await setup(t),issued=await x.issue();x.advance(899000);x.db.beforeBatch=async()=>x.advance(2000);
  assert.equal((await x.send('/v2/enrollments/claim',{token:issued.token,key:KEY,claim_id:crypto.randomUUID(),connector_version:'0.1.0'})).status,409);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM devices').get().n,0);
});

test('R1 DB admission clock rejects HMAC expiry after verification',async t=>{
  const x=await setup(t),id=await x.activate();x.db.beforeBatch=async()=>x.advance(301000);
  assert.equal((await x.send('/v2/heartbeats',fleetHeartbeat(),id)).status,401);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM ingest_receipts').get().n,0);
});
