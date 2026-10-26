import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest } from './support.js';
import { digest } from '../src/security.js';
import { canonical } from '../fleet/support/contracts.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { FleetRepository } from '../fleet/repository.js';
import { configureApplyAuthority, createReleaseApplyBroker } from '../fleet/releases/apply.js';
import { APPLY_PURPOSES, APPLY_VERSIONS } from '../fleet/releases/apply-wire.js';
import { signRegistrationPayload, verifyRegistrationEnvelope, verifyApplyEnvelope } from '../fleet/releases/apply-signatures.js';
import { REGISTRATION_PURPOSE, REGISTRATION_REQUEST, REGISTRATION_EXPECTED, validateRegistrationProof } from '../fleet/releases/registration.js';

const uuid=()=>crypto.randomUUID(),DAY=86400000,pick=(o,ks)=>Object.fromEntries(ks.map(k=>[k,o[k]]));
function insert(db,table,row){const ks=Object.keys(row);db.sqlite.prepare(`INSERT INTO ${table}(${ks}) VALUES(${ks.map(()=>'?')})`).run(...Object.values(row));}
let material;
const signer=()=>material??=(async()=>{
  const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  const b64=v=>Buffer.from(v).toString('base64url'),spki=b64(await crypto.subtle.exportKey('spki',pair.publicKey));
  const pin=purposes=>({kid:'synthetic-registration',purposes,spki,not_before:NOW-DAY,expires_at:NOW+DAY});
  return {kid:'synthetic-registration',privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),keys:[pin([REGISTRATION_PURPOSE])],apply:[pin([...APPLY_PURPOSES])]};
})();
async function setup(t){
  const db=fleetDatabase();t.after(()=>db.close());
  for(const n of ['0018_releases.sql','0019_release_apply.sql'])db.sqlite.exec(readFileSync(new URL('../fleet/migrations/'+n,import.meta.url),'utf8'));
  let now=NOW;db.clock=()=>now;const signing=await signer(),s={tenant:'self',installation:'self',environment:'synthetic'};
  const env={...fleetEnv(db),SUPPORT_ENABLED:'true',RELEASE_ENABLED:'true',RELEASE_APPLY_ENABLED:'true',REALM_EPOCH:'synthetic-registration-realm',SUPPORT_HOST:'support.invalid',
    RELEASE_APPLY_SIGNING_KID:signing.kid,RELEASE_APPLY_PRIVATE_KEY:signing.privateKey,RELEASE_APPLY_PINNED_KEYS:canonical(signing.apply),
    RELEASE_REGISTRATION_SIGNING_KID:signing.kid,RELEASE_REGISTRATION_PRIVATE_KEY:signing.privateKey,RELEASE_REGISTRATION_PINNED_KEYS:canonical(signing.keys)};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  const identity={device_id:uuid(),key_id:uuid()},claim=uuid(),enrollment=uuid();
  insert(db,'devices',{tenant_id:'self',device_id:identity.device_id,installation_id:'self',environment:'synthetic',alias:'Synthetic',state:'active',created_at:NOW});
  insert(db,'device_credentials',{tenant_id:'self',device_id:identity.device_id,key_id:identity.key_id,generation:1,status:'active',ciphertext:await encryptKey(env,s,identity.device_id,identity.key_id,KEY),kek_id:env.KEK_ID,fingerprint:await digest(bytes(KEY)),created_at:NOW,realm_epoch:env.REALM_EPOCH});
  insert(db,'enrollments',{tenant_id:'self',enrollment_id:enrollment,installation_id:'self',environment:'synthetic',alias:'Synthetic',token_hash:'f'.repeat(64),issued_at:NOW,token_expires_at:NOW+DAY,state:'active',claim_id:claim,device_id:identity.device_id,key_id:identity.key_id,pending_expires_at:NOW-1,consent_revision:'sdc-self-monitoring-v1',realm_epoch:env.REALM_EPOCH});
  const policy={schema_version:APPLY_VERSIONS.policy,policy_revision:1,owners:[{product:'hermes-mcs',owner_id:'mcs.updater',owner_revision:1,owner_evidence_sha256:'d'.repeat(64)}],device_registrations:[{
    registration_id:uuid(),product:'hermes-mcs',...s,...identity,claim_id:claim,realm_epoch:env.REALM_EPOCH,policy_epoch:1,device_epoch:1,owner_id:'mcs.updater',owner_revision:1,capability_revision:'sdc-release-apply-capabilities-v1',verified_result_supported:false,device_evidence_sha256:'c'.repeat(64),not_before:NOW-1,expires_at:NOW+DAY}]};
  const repo=new FleetRepository(db,()=>now,{tenant:'self',globalLimits:true});env.RELEASE_APPLY_POLICY=canonical(policy);
  let authority=await configureApplyAuthority(env,repo,{approval_id:uuid(),expected_policy_revision:0,expected_policy_hash:null});
  const broker=createReleaseApplyBroker(()=>now);
  return {db,env,policy,signing,identity,enrollment,advance:ms=>{now+=ms;},
    request:(expected=null)=>({schema_version:REGISTRATION_REQUEST,request_id:uuid(),expected_registration_id:expected}),
    call:async body=>broker.fetch(await fleetRequest('/v2/releases/apply/registration/current',body,identity,{now,host:'support.invalid'}),env),
    update:async change=>{change(policy);policy.policy_revision++;env.RELEASE_APPLY_POLICY=canonical(policy);authority=await configureApplyAuthority(env,repo,{approval_id:uuid(),expected_policy_revision:authority.policy_revision,expected_policy_hash:authority.policy_hash});}};
}
async function proof(x,body){const r=await x.call(body),v=await r.json();assert.equal(r.status,200,JSON.stringify(v));assert.equal(v.schema_version,'sdc.release.registration-response.v1');assert.notEqual(v.request_id,body.request_id);
  const payload=JSON.parse(Buffer.from(v.proof.payload,'base64url'));
  const expected={...pick(payload,REGISTRATION_EXPECTED),request_id:body.request_id,expected_registration_id:body.expected_registration_id};
  return {envelope:v.proof,value:await verifyRegistrationEnvelope(v.proof,{purpose:REGISTRATION_PURPOSE,keys:x.signing.keys,now:NOW,expected}),expected};}

test('registration proof binds a fresh challenge, actual enrollment and accepted source hashes without allocating an operation',async t=>{
  const x=await setup(t),body=x.request(),p=await proof(x,body);
  assert.equal(p.value.status,'registered');assert.equal(p.value.registration.registration_id,x.policy.device_registrations[0].registration_id);
  assert.equal(p.value.owner.owner_evidence_sha256,'d'.repeat(64));assert.equal(p.value.expires_at-NOW,30000);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM release_apply_operations').get().n,0);
  await assert.rejects(verifyRegistrationEnvelope(p.envelope,{purpose:REGISTRATION_PURPOSE,keys:x.signing.keys,now:NOW,expected:{...p.expected,request_id:uuid()}}));
  await assert.rejects(verifyRegistrationEnvelope(p.envelope,{purpose:REGISTRATION_PURPOSE,keys:x.signing.apply,now:NOW,expected:p.expected}));
  await assert.rejects(verifyApplyEnvelope(p.envelope,{purpose:REGISTRATION_PURPOSE,keys:x.signing.keys,now:NOW,expected:p.expected}));
  await assert.rejects(verifyRegistrationEnvelope(p.envelope,{purpose:REGISTRATION_PURPOSE,keys:x.signing.keys,now:NOW+30000,expected:p.expected}));
});

test('registration proof reports changed, expired, revoked and absent registrations from the current policy',async t=>{
  const x=await setup(t),id=x.policy.device_registrations[0].registration_id;
  assert.equal((await proof(x,x.request(uuid()))).value.status,'changed');
  await x.update(p=>{p.device_registrations[0].expires_at=NOW-1;p.device_registrations[0].not_before=NOW-DAY;});
  assert.equal((await proof(x,x.request(id))).value.status,'expired');
  await x.update(p=>{p.device_registrations=[];});
  assert.equal((await proof(x,x.request(id))).value.status,'revoked');
  assert.equal((await proof(x,x.request())).value.status,'not_registered');
});

test('registration proof fails closed on feature flags, malformed input and revoked enrollment before atomic commit',async t=>{
  const x=await setup(t);x.env.RELEASE_APPLY_ENABLED='false';assert.equal((await x.call(x.request())).status,403);x.env.RELEASE_APPLY_ENABLED='true';
  assert.equal((await x.call({...x.request(),approved:true})).status,400);
  x.db.beforeBatch=()=>x.db.sqlite.prepare("UPDATE enrollments SET state='revoked' WHERE enrollment_id=?").run(x.enrollment);
  const r=await x.call(x.request());assert.notEqual(r.status,200);assert.equal((await r.json()).proof,undefined);
});

test('registration proof rejects zero source evidence, extended validity and unsupported fields even under a trusted key',async t=>{
  const x=await setup(t),p=await proof(x,x.request());
  for(const mutate of [v=>{v.owner.owner_evidence_sha256='0'.repeat(64);},v=>{v.registration.device_evidence_sha256='0'.repeat(64);},v=>{v.expires_at++;},v=>{v.approved=true;},v=>{v.registration.claim_id=uuid();}]){
    const v=structuredClone(p.value);mutate(v);assert.throws(()=>validateRegistrationProof(v,{now:NOW}));
    await assert.rejects(signRegistrationPayload(v,{...x.signing,purpose:REGISTRATION_PURPOSE,now:NOW}));
  }
});

test('registration proof public vectors preserve cross-language signature and status bindings',async()=>{
  const gold=JSON.parse(readFileSync(new URL('../contracts/releases/registration-vectors.json',import.meta.url),'utf8'));
  for(const [name,envelope]of Object.entries(gold.envelopes)){
    const expected=pick(gold.proofs[name],REGISTRATION_EXPECTED);
    assert.equal(canonical(await verifyRegistrationEnvelope(envelope,{purpose:REGISTRATION_PURPOSE,keys:gold.pins,now:gold.now,expected})),canonical(gold.proofs[name]));
    await assert.rejects(verifyRegistrationEnvelope({...envelope,signature:envelope.signature.slice(0,-4)+'AAAA'},{purpose:REGISTRATION_PURPOSE,keys:gold.pins,now:gold.now,expected}));
  }
});

test('registration proof refuses policy drift, disabled device, revoked key and missing signing configuration',async t=>{
  for(const mutate of [x=>{x.env.RELEASE_REGISTRATION_PRIVATE_KEY='';},x=>{x.env.RELEASE_APPLY_POLICY=canonical({...x.policy,policy_revision:2});},
    x=>x.db.sqlite.exec("UPDATE devices SET state='suspended'"),x=>x.db.sqlite.exec("UPDATE device_credentials SET status='revoked'")]){
    const x=await setup(t);mutate(x);const response=await x.call(x.request());assert.notEqual(response.status,200);assert.equal((await response.json()).proof,undefined);
  }
});
