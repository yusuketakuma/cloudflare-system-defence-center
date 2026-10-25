import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, fleetDatabase, fleetEnv } from './support.js';
import { FleetRepository } from '../fleet/repository.js';
import { canonical } from '../fleet/support/contracts.js';
import {
  CONFIG_CAPABILITY, configEnabled, configSigning, validateConfigPolicy, configPolicy,
  configRegistration, configureConfigAuthority, configPolicyGuard, configDeviceAuth,
  resolveConfigMetadataScope, configMetadataGuard, permitted,
} from '../fleet/support/config-state.js';

// Public synthetic pins only; AA is an invalid signing key and is never used to sign.
const publicVectors=JSON.parse(readFileSync(new URL('../contracts/support/config-signature-vectors.json',import.meta.url),'utf8'));
const clone=structuredClone,uuid=()=>crypto.randomUUID(),HASH='a'.repeat(64),REALM='synthetic-config-state-realm',DAY=86400000;
const rejected=(promise,status=403,code=null)=>assert.rejects(promise,e=>e.status===status&&(!code||e.code===code));
const policyRejected=value=>assert.throws(()=>validateConfigPolicy(value),e=>e.status===503&&e.code==='SUPPORT_CONFIG_POLICY_UNAVAILABLE');
function insert(db,table,row) {
  const fields=Object.keys(row);
  db.sqlite.prepare(`INSERT INTO ${table}(${fields.join(',')}) VALUES(${fields.map(()=>'?').join(',')})`).run(...Object.values(row));
}
function policyFixture({tenant='self',installation='self',device=uuid(),key=uuid(),claim=uuid()}={}) {
  const owner={product:'hermes-mcs',config_profile_id:'support-poll',owner_id:'mcs.support-profile',owner_revision:1,owner_evidence_sha256:HASH};
  const registration={registration_id:uuid(),product:'hermes-mcs',tenant,installation,device_id:device,environment:'synthetic',realm_epoch:REALM,
    policy_epoch:1,device_epoch:1,claim_id:claim,key_id:key,config_profile_id:'support-poll',owner_id:owner.owner_id,owner_revision:1,
    capability_revision:CONFIG_CAPABILITY,device_evidence_sha256:'b'.repeat(64),not_before:NOW-1000,expires_at:NOW+DAY};
  return {schema_version:'sdc.support.config-policy.v1',policy_revision:1,registrations:[owner],device_registrations:[registration]};
}
function environment(policy=policyFixture()) {
  const keys=clone(publicVectors.keys);keys.forEach(k=>{k.not_before=NOW-DAY;k.expires_at=NOW+2*DAY;});
  return {SUPPORT_ENABLED:'true',SUPPORT_CONFIG_ENABLED:'true',REALM_EPOCH:REALM,AUDIENCE:'sdc:synthetic',SUPPORT_HOST:'support.invalid',CONSOLE_HOST:'console.invalid',
    SUPPORT_CONFIG_POLICY:canonical(policy),SUPPORT_CONFIG_PINNED_KEYS:canonical(keys),SUPPORT_CONFIG_SIGNING_KID:keys[0].kid,SUPPORT_CONFIG_PRIVATE_KEY:'AA'};
}
function fixture(t,{customer=false,generations=1}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const s={tenant:customer?'synthetic-customer':'self',installation:customer?'synthetic-installation':'self',environment:'synthetic'};
  if(customer) {
    insert(db,'tenants',{tenant_id:s.tenant});
    insert(db,'installations',{tenant_id:s.tenant,installation_id:s.installation,environment:s.environment,display_name:'Synthetic'});
    // An expired retention contract permits only lifecycle metadata, not new execution.
    insert(db,'tenant_contracts',{tenant_id:s.tenant,state:'retention',consent_expires_at:NOW-1,created_at:NOW-2*DAY,updated_at:NOW});
  }
  const device=uuid(),keys=Array.from({length:generations},uuid),claim=uuid();
  insert(db,'devices',{tenant_id:s.tenant,device_id:device,installation_id:s.installation,environment:s.environment,alias:'Synthetic config device',state:'active',created_at:NOW});
  for(let i=0;i<keys.length;i++)insert(db,'device_credentials',{tenant_id:s.tenant,device_id:device,key_id:keys[i],generation:i+1,status:i===keys.length-1?'active':'revoked',
    ciphertext:'SYNTHETIC_NOT_ENCRYPTED',kek_id:'synthetic-unused',fingerprint:HASH,created_at:NOW,expires_at:null,previous_key_id:i?keys[i-1]:null,realm_epoch:REALM});
  insert(db,'enrollments',{tenant_id:s.tenant,enrollment_id:uuid(),installation_id:s.installation,environment:s.environment,alias:'Synthetic',token_hash:HASH,issued_at:NOW,
    token_expires_at:NOW+DAY,state:'active',claim_id:claim,device_id:device,key_id:keys[0],pending_expires_at:NOW-1,consent_revision:'sdc-consent-v1',realm_epoch:REALM});
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  const policy=policyFixture({tenant:s.tenant,installation:s.installation,device,key:keys.at(-1),claim});
  const env={...fleetEnv(db),...environment(policy),CUSTOMER_ENABLED:'true'},repo=new FleetRepository(db,()=>now,{tenant:'self',globalLimits:true});
  const x={db,s,env,repo,policy,device,keys,claim,advance:ms=>{now+=ms;},now:()=>now};
  x.identity={device_id:device,key_id:keys.at(-1)};
  x.auth={device,key:keys.at(-1),epoch:1};
  x.authority=()=>db.sqlite.prepare('SELECT * FROM support_config_authority').get()??null;
  x.receipts=()=>db.sqlite.prepare('SELECT * FROM support_config_authority_receipts ORDER BY rowid').all();
  x.configure=(expected_policy_revision=0,expected_policy_hash=null,approval_id=uuid())=>configureConfigAuthority(env,repo,{expected_policy_revision,expected_policy_hash,approval_id});
  x.setPolicy=p=>{env.SUPPORT_CONFIG_POLICY=canonical(p);};
  // Context only, deliberately no fake consumed operation. Full row/grant/receipt coverage belongs to subsequent runtime integration.
  x.context=(key=keys[0])=>({device_id:device,operation_id:uuid(),payload_hash:HASH,receipt_id:uuid(),admission_id:uuid(),grant_id:uuid(),
    intent:canonical({tenant:s.tenant,installation:s.installation,environment:s.environment,device_id:device,key_id:key,claim_id:claim,realm_epoch:REALM})});
  return x;
}

test('R4c-2 state policy is a detached closed candidate and empty catalogues never authorize a device',()=>{
  const p=policyFixture(),saved=canonical(p),accepted=validateConfigPolicy(p);
  accepted.device_registrations[0].device_evidence_sha256='c'.repeat(64);assert.equal(canonical(p),saved);
  for(const empty of [{...p,registrations:[],device_registrations:[]},{...p,device_registrations:[]}]) {
    const checked=validateConfigPolicy(empty);assert.throws(()=>configRegistration(checked,p.device_registrations[0],NOW),e=>e.status===403);
  }
  policyRejected({...p,registrations:[]});
});

test('R4c-2 state policy rejects unknown fields at every registration boundary without mutating its input',()=>{
  const p=policyFixture();
  for(const mutate of [v=>{v.extra=true;},v=>{v.registrations[0].path='synthetic';},v=>{v.device_registrations[0].shell=true;}]) {
    const value=clone(p);mutate(value);const saved=JSON.stringify(value);policyRejected(value);assert.equal(JSON.stringify(value),saved);
  }
  policyRejected({...p,schema_version:'sdc.support.transfer-policy.v1'});
  policyRejected(JSON.stringify(p).replace('{','{"policy_revision":1,'));
});

test('R4c-2 state registration IDs tuples owners profiles evidence and capability cannot be substituted',()=>{
  const p=policyFixture();
  const duplicateID=clone(p);duplicateID.device_registrations.push({...duplicateID.device_registrations[0],device_id:uuid()});policyRejected(duplicateID);
  const duplicateTuple=clone(p);duplicateTuple.device_registrations.push({...duplicateTuple.device_registrations[0],registration_id:uuid()});policyRejected(duplicateTuple);
  const duplicateDevice=clone(p);duplicateDevice.device_registrations.push({...duplicateDevice.device_registrations[0],registration_id:uuid(),key_id:uuid(),device_epoch:2});policyRejected(duplicateDevice);
  const duplicateOwner=clone(p);duplicateOwner.registrations.push(clone(duplicateOwner.registrations[0]));policyRejected(duplicateOwner);
  for(const mutate of [
    v=>{v.registrations[0].owner_id='unknown-owner';},v=>{v.registrations[0].config_profile_id='unknown-profile';},
    v=>{v.registrations[0].owner_evidence_sha256='NOT_A_HASH';},v=>{v.device_registrations[0].device_evidence_sha256='b'.repeat(63);},
    v=>{v.device_registrations[0].owner_id='unknown-owner';},v=>{v.device_registrations[0].owner_revision=2;},
    v=>{v.device_registrations[0].product='unknown-product';},v=>{v.device_registrations[0].config_profile_id='unknown-profile';},
    v=>{v.device_registrations[0].capability_revision='sdc-support-capabilities-v1';},
  ]){const value=clone(p);mutate(value);policyRejected(value);}
});

test('R4c-2 state policy enforces integer epochs lifetime sixteen records and the exact raw sixteen KiB boundary',()=>{
  const p=policyFixture();
  for(const [where,key,value] of [['policy','policy_revision',0],['policy','policy_revision',Number.MAX_SAFE_INTEGER+1],['owner','owner_revision',-0],
    ['device','policy_epoch',0],['device','device_epoch',1.5],['device','not_before',-1],['device','expires_at',NOW-1000],['device','realm_epoch','']]) {
    const v=clone(p),target=where==='policy'?v:where==='owner'?v.registrations[0]:v.device_registrations[0];target[key]=value;policyRejected(v);
  }
  const sixteen=clone(p);sixteen.device_registrations=Array.from({length:16},()=>({...p.device_registrations[0],registration_id:uuid(),device_id:uuid()}));
  assert.equal(validateConfigPolicy(sixteen).device_registrations.length,16);
  policyRejected({...sixteen,device_registrations:[...sixteen.device_registrations,{...p.device_registrations[0],registration_id:uuid(),device_id:uuid()}]});
  const text=canonical(p),padded=text+' '.repeat(16384-text.length);assert.equal(new TextEncoder().encode(padded).length,16384);assert.equal(validateConfigPolicy(padded).policy_revision,1);policyRejected(padded+' ');
});

test('R4c-2 state selects registration by complete independent scope and a half-open current lifetime',()=>{
  const p=validateConfigPolicy(policyFixture()),binding=clone(p.device_registrations[0]),registration=p.device_registrations[0];
  assert.equal(configRegistration(p,binding,registration.not_before).registration_id,registration.registration_id);
  for(const now of [registration.not_before-1,registration.expires_at,NaN,-0])assert.throws(()=>configRegistration(p,binding,now),e=>e.status===403);
  for(const field of ['product','tenant','installation','device_id','environment','realm_epoch','policy_epoch','device_epoch','claim_id','key_id','config_profile_id']) {
    const other={...binding,[field]:typeof binding[field]==='number'?binding[field]+1:'synthetic-other'};
    assert.throws(()=>configRegistration(p,other,NOW),e=>e.status===403,field);
  }
});

test('R4c-2 state authority hash binds public policy pins kid audience hosts and realm but never a private value',async()=>{
  const env=environment(),first=await configPolicy(env);
  for(const mutate of [
    e=>{const p=JSON.parse(e.SUPPORT_CONFIG_POLICY);p.device_registrations[0].device_evidence_sha256='c'.repeat(64);e.SUPPORT_CONFIG_POLICY=canonical(p);},
    e=>{const keys=JSON.parse(e.SUPPORT_CONFIG_PINNED_KEYS);keys[0].expires_at++;e.SUPPORT_CONFIG_PINNED_KEYS=canonical(keys);},
    e=>{const keys=JSON.parse(e.SUPPORT_CONFIG_PINNED_KEYS);keys[0].kid='synthetic-other-kid';e.SUPPORT_CONFIG_SIGNING_KID=keys[0].kid;e.SUPPORT_CONFIG_PINNED_KEYS=canonical(keys);},
    e=>{e.AUDIENCE='sdc:other';},e=>{e.SUPPORT_HOST='other-support.invalid';},e=>{e.CONSOLE_HOST='other-console.invalid';},e=>{e.REALM_EPOCH='synthetic-other-realm';},
  ]){const changed={...env};mutate(changed);assert.notEqual((await configPolicy(changed)).hash,first.hash);}
  assert.equal((await configPolicy({...env,SUPPORT_CONFIG_PRIVATE_KEY:'AQ'})).hash,first.hash);
  const publicEnv={...env};delete publicEnv.SUPPORT_CONFIG_PRIVATE_KEY;
  assert.equal((await configPolicy(publicEnv)).hash,first.hash);
  assert.throws(()=>configSigning(publicEnv),e=>e.status===503&&e.code==='SUPPORT_SIGNING_UNAVAILABLE');
  for(const change of [{SUPPORT_ENABLED:'false'},{SUPPORT_CONFIG_ENABLED:'false'}])assert.throws(()=>configEnabled({...env,...change}),e=>e.status===403);
  assert.throws(()=>configSigning({...env,SUPPORT_CONFIG_SIGNING_KID:'unknown'}),e=>e.status===503&&e.code==='SUPPORT_SIGNING_UNAVAILABLE');
  assert.throws(()=>configSigning({...env,SUPPORT_CONFIG_PRIVATE_KEY:'not base64!'}),e=>e.status===503&&e.code==='SUPPORT_SIGNING_UNAVAILABLE');
});

test('R4c-2 state separately bounded policy and pin documents hash successfully above sixteen KiB combined',async()=>{
  const p=policyFixture();p.device_registrations=Array.from({length:16},()=>({...p.device_registrations[0],registration_id:uuid(),device_id:uuid()}));
  const env=environment(p),pin=JSON.parse(env.SUPPORT_CONFIG_PINNED_KEYS)[0];
  env.SUPPORT_CONFIG_PINNED_KEYS=canonical(Array.from({length:16},(_,i)=>({...pin,kid:'synthetic-config-'+i})));env.SUPPORT_CONFIG_SIGNING_KID='synthetic-config-0';
  assert.ok(env.SUPPORT_CONFIG_POLICY.length<=16384);assert.ok(env.SUPPORT_CONFIG_PINNED_KEYS.length<=16384);
  assert.ok(env.SUPPORT_CONFIG_POLICY.length+env.SUPPORT_CONFIG_PINNED_KEYS.length>16384);
  assert.match((await configPolicy(env)).hash,/^[0-9a-f]{64}$/);
});

test('R4c-2 state authority installation commits once with an immutable receipt and exact replay is read-only',async t=>{
  const x=fixture(t),approval=uuid(),configured=await x.configure(0,null,approval),first=x.authority(),receipts=x.receipts();
  assert.equal(first.policy_revision,1);assert.equal(first.policy_hash,configured.policy_hash);assert.equal(receipts.length,1);
  assert.equal(await permitted(x.repo,configPolicyGuard(x.env,await configPolicy(x.env))),true);
  const audit=()=>x.db.sqlite.prepare('SELECT COUNT(*) n FROM audit_events').get().n,priorAudit=audit();
  assert.deepEqual(await x.configure(0,null,approval),configured);assert.deepEqual(x.authority(),first);assert.deepEqual(x.receipts(),receipts);assert.equal(audit(),priorAudit);
});

test('R4c-2 state stale authority CAS approval-ID edits reused revisions and environment-only changes never alter saved authority',async t=>{
  const x=fixture(t),firstApproval=uuid();await x.configure(0,null,firstApproval);const first=x.authority(),receipts=x.receipts();
  const next=clone(x.policy);next.policy_revision=2;x.setPolicy(next);
  assert.equal(await permitted(x.repo,configPolicyGuard(x.env,await configPolicy(x.env))),false);
  await rejected(x.configure(1,'f'.repeat(64)),409);assert.deepEqual(x.authority(),first);assert.deepEqual(x.receipts(),receipts);
  await rejected(x.configure(1,first.policy_hash,firstApproval),409);assert.deepEqual(x.authority(),first);
  await x.configure(1,first.policy_hash);const second=x.authority(),secondReceipts=x.receipts();assert.equal(second.policy_revision,2);
  const edited=clone(next);edited.device_registrations[0].device_evidence_sha256='d'.repeat(64);x.setPolicy(edited);
  await rejected(x.configure(1,first.policy_hash),409);await rejected(x.configure(2,second.policy_hash),409);
  assert.deepEqual(x.authority(),second);assert.deepEqual(x.receipts(),secondReceipts);
});

test('R4c-2 state authority transaction rechecks the external realm and leaves no partial receipt or authority on denial',async t=>{
  const x=fixture(t);x.db.beforeBatch=()=>x.db.sqlite.exec('UPDATE realm_settings SET quarantine=1');
  await rejected(x.configure(),409);assert.equal(x.authority(),null);assert.equal(x.receipts().length,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM audit_events').get().n,0);
  await rejected(x.configure(0,HASH),400,'SUPPORT_INVALID_CONFIG_CONTRACT');assert.equal(x.receipts().length,0);
});

test('R4c-2 state metadata scope survives flags and expired customer consent only under current active device key and realm',async t=>{
  const x=fixture(t,{customer:true});x.env.SUPPORT_ENABLED='false';x.env.SUPPORT_CONFIG_ENABLED='false';
  assert.deepEqual(await resolveConfigMetadataScope(x.db,x.identity,x.env),{...x.s,device:x.device});
  const allowed=async auth=>Boolean(await x.db.prepare('SELECT 1 AS allowed FROM devices d JOIN device_credentials c ON c.tenant_id=d.tenant_id AND c.device_id=d.device_id WHERE d.tenant_id=? AND d.device_id=? AND c.key_id=? AND '+auth.allowed+' AND ('+auth.realmGuard.sql+')').bind(x.s.tenant,x.device,x.auth.key,...auth.allowedArgs,...auth.realmGuard.args).first());
  const metadata={...x.auth};configDeviceAuth(x.env,x.s,metadata,{metadata:true});assert.equal(await allowed(metadata),true);
  const execution={...x.auth};configDeviceAuth(x.env,x.s,execution);assert.equal(await allowed(execution),false);
  for(const [sql,args,undo,undoArgs] of [
    ["UPDATE devices SET state='suspended' WHERE tenant_id=? AND device_id=?",[x.s.tenant,x.device],"UPDATE devices SET state='active' WHERE tenant_id=? AND device_id=?",[x.s.tenant,x.device]],
    ["UPDATE device_credentials SET status='revoked' WHERE tenant_id=? AND device_id=? AND key_id=?",[x.s.tenant,x.device,x.auth.key],"UPDATE device_credentials SET status='active' WHERE tenant_id=? AND device_id=? AND key_id=?",[x.s.tenant,x.device,x.auth.key]],
    ['UPDATE device_credentials SET expires_at=? WHERE tenant_id=? AND key_id=?',[NOW,x.s.tenant,x.auth.key],'UPDATE device_credentials SET expires_at=NULL WHERE tenant_id=? AND key_id=?',[x.s.tenant,x.auth.key]],
  ]){x.db.sqlite.prepare(sql).run(...args);await rejected(resolveConfigMetadataScope(x.db,x.identity,x.env));x.db.sqlite.prepare(undo).run(...undoArgs);}
  await rejected(resolveConfigMetadataScope(x.db,{...x.identity,key_id:uuid()},x.env));
  await rejected(resolveConfigMetadataScope(x.db,x.identity,{...x.env,REALM_EPOCH:'synthetic-other-realm'}));
  x.db.sqlite.prepare("UPDATE tenant_contracts SET state='deleted' WHERE tenant_id=?").run(x.s.tenant);await rejected(resolveConfigMetadataScope(x.db,x.identity,x.env));
  x.db.sqlite.prepare("UPDATE tenant_contracts SET state='retention' WHERE tenant_id=?").run(x.s.tenant);
  x.db.sqlite.exec('UPDATE realm_settings SET quarantine=1');await rejected(resolveConfigMetadataScope(x.db,x.identity,x.env));
});

test('R4c-2 state metadata lineage is scoped monotonic bounded and cannot return data without a known consumed operation',async t=>{
  const x=fixture(t,{generations:65}),within=x.context(x.keys[1]);
  const good=await configMetadataGuard(x.env,x.s,x.repo,within,x.auth);
  assert.equal(await permitted(x.repo,good),false); // No known operation row: lineage alone is not an authority.
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,0);
  await rejected(configMetadataGuard(x.env,x.s,x.repo,x.context(x.keys[0]),x.auth));
  await rejected(configMetadataGuard(x.env,x.s,x.repo,{...within,device_id:uuid()},x.auth));
  await rejected(configMetadataGuard(x.env,{...x.s,installation:'another'},x.repo,within,x.auth));
  await rejected(configMetadataGuard(x.env,x.s,x.repo,x.context(uuid()),x.auth));
  for(const [next,realm] of [[uuid(),REALM],[x.auth.key,REALM],[x.keys[63],'synthetic-old-realm']]) {
    x.db.sqlite.prepare('UPDATE device_credentials SET previous_key_id=?,realm_epoch=? WHERE tenant_id=? AND key_id=?').run(next,realm,x.s.tenant,x.auth.key);
    await rejected(configMetadataGuard(x.env,x.s,x.repo,within,x.auth));
  }
  const futureKey=uuid();insert(x.db,'device_credentials',{tenant_id:x.s.tenant,device_id:x.device,key_id:futureKey,generation:66,status:'revoked',ciphertext:'SYNTHETIC_NOT_ENCRYPTED',kek_id:'synthetic-unused',fingerprint:HASH,created_at:NOW,expires_at:null,previous_key_id:x.keys[63],realm_epoch:REALM});
  x.db.sqlite.prepare('UPDATE device_credentials SET previous_key_id=?,realm_epoch=? WHERE tenant_id=? AND key_id=?').run(futureKey,REALM,x.s.tenant,x.auth.key);
  await rejected(configMetadataGuard(x.env,x.s,x.repo,within,x.auth));
});
