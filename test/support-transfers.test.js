import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, accessFixture } from './support.js';
import { digest, hmac } from '../src/security.js';
import { FleetRepository } from '../fleet/repository.js';
import { encryptKey, bytes, canonical as hmacText } from '../fleet/crypto.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { createTransferBroker, configureTransferAuthority } from '../fleet/support/transfers.js';
import { canonical, actorRef, SUPPORT_CONSENT } from '../fleet/support/contracts.js';
import { TRANSFER_PAYLOADS } from '../fleet/support/transfer-payloads.js';
import { TRANSFER_EXPECTED_FIELDS } from '../fleet/support/transfer-wire.js';
import { verifyTransferEnvelope } from '../fleet/support/transfer-signatures.js';
import { transferPolicy, transferSigning } from '../fleet/support/transfer-state.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';

// Synthetic in-memory D1/R2, generated test keys and fixed DTOs only. No deployed
// credentials, patient data, product process or network is used by these tests.
const DAY=86400000,MIB=1048576,ISSUER='https://synthetic.cloudflareaccess.com';
const encoder=new TextEncoder(),b64=value=>Buffer.from(value).toString('base64url');
const uuid=()=>crypto.randomUUID();
const pick=(value,keys)=>Object.fromEntries(keys.map(key=>[key,value[key]]));
const clean=value=>{const {request_id,...body}=value;return body;};
async function ok(response,status=200) {assert.equal(response.status,status,JSON.stringify(await response.clone().json()));return clean(await response.json());}
async function denied(response,status=null) {
  if(status!==null)assert.equal(response.status,status);else assert.ok(response.status>=400&&response.status<600);
  const body=await response.json();assert.equal(body.request,undefined);assert.equal(body.artifact,undefined);assert.equal(body.content,undefined);return body;
}
async function signingFixture(kid,purposes) {
  const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  return {kid,privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),keys:[{kid,spki:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),purposes,not_before:NOW-DAY,expires_at:NOW+10*DAY}]};
}
const keysPromise=Promise.all([signingFixture('synthetic-transfer-diagnostic',['operation','execution-grant','consent-preview']),signingFixture('synthetic-transfer',['transfer-request','transfer-delivery'])]);

class FakeR2 {
  constructor(){this.objects=new Map();this.calls=[];this.version=0;this.beforePut=null;this.afterPut=null;this.afterGet=null;this.mode='normal';this.pending=null;}
  summary(object){return {key:object.key,size:object.raw.byteLength,version:object.version,checksums:structuredClone(object.checksums),customMetadata:structuredClone(object.customMetadata)};}
  async commit(key,raw,options) {
    const checksum=await crypto.subtle.digest('SHA-256',raw);
    // The condition and commit have no intervening await; only the first creator wins.
    if(new Headers(options.onlyIf).get('If-None-Match')==='*'&&this.objects.has(key))return null;
    const object={key,raw:raw.slice(),version:'synthetic-r2-'+(++this.version),checksums:{sha256:checksum},customMetadata:structuredClone(options.customMetadata)};
    this.objects.set(key,object);return this.summary(object);
  }
  async put(key,raw,options) {
    this.calls.push({method:'put',key});assert.equal(new Headers(options.onlyIf).get('If-None-Match'),'*');assert.equal(await digest(raw),options.sha256);
    if(this.beforePut){const hook=this.beforePut;this.beforePut=null;await hook();}
    if(this.mode==='late'){this.pending={key,raw:raw.slice(),options:{...options,onlyIf:new Headers(options.onlyIf),customMetadata:structuredClone(options.customMetadata)}};throw new Error('SYNTHETIC_PRIVATE_R2_DETAIL');}
    if(this.mode==='fail-put')throw new Error('SYNTHETIC_PRIVATE_R2_DETAIL');
    const result=await this.commit(key,raw,options);
    if(this.afterPut){const hook=this.afterPut;this.afterPut=null;await hook();}
    if(this.mode==='lose-ack')throw new Error('SYNTHETIC_PRIVATE_R2_DETAIL');
    return result;
  }
  async completeLate(){assert.ok(this.pending);const pending=this.pending;this.pending=null;this.mode='normal';await this.commit(pending.key,pending.raw,pending.options);}
  async get(key) {
    this.calls.push({method:'get',key});if(this.mode==='fail-get')throw new Error('SYNTHETIC_PRIVATE_R2_DETAIL');
    const object=this.objects.get(key);if(!object)return null;
    const raw=object.raw.slice(),result={...this.summary(object),body:new ReadableStream({start(controller){controller.enqueue(raw);controller.close();}})};
    if(this.afterGet){const hook=this.afterGet;this.afterGet=null;await hook();}return result;
  }
  async delete(key){this.calls.push({method:'delete',key});this.objects.delete(key);}
  async list(options){this.calls.push({method:'list'});return {objects:[...this.objects.values()].filter(o=>o.key.startsWith(options.prefix)).map(o=>this.summary(o)).slice(0,options.limit),truncated:false};}
  count(method){return this.calls.filter(call=>call.method===method).length;}
}

async function setup(t,{self=false,local=true}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const [oldSigning,signing]=await keysPromise,bucket=new FakeR2();
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',SUPPORT_TRANSFER_ENABLED:'true',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-transfer-realm',
    SUPPORT_SIGNING_KID:oldSigning.kid,SUPPORT_PRIVATE_KEY:oldSigning.privateKey,SUPPORT_PINNED_KEYS:JSON.stringify(oldSigning.keys),
    SUPPORT_TRANSFER_SIGNING_KID:signing.kid,SUPPORT_TRANSFER_PRIVATE_KEY:signing.privateKey,SUPPORT_TRANSFER_PINNED_KEYS:JSON.stringify(signing.keys),SUPPORT_ARTIFACTS:bucket,
    SUPPORT_TRANSFER_POLICY:canonical({schema_version:'sdc.support.transfer-policy.v1',policy_revision:1,registrations:TRANSFER_PAYLOADS.map(row=>pick(row,['direction','data_type','payload_schema','generator_id','recipient_id','max_bytes']))})};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  const systemRepo=new FleetRepository(db,()=>now,{tenant:'self',globalLimits:true});
  await configureTransferAuthority(env,systemRepo,{approval_id:uuid(),expected_policy_revision:0,expected_policy_hash:null});
  const tenant=self?'self':'tenant-a',installation=self?'self':'installation-a',s={tenant,installation,environment:'synthetic'};
  if(!self) {
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);db.sqlite.prepare("INSERT INTO installations VALUES(?,?,'synthetic','Synthetic')").run(tenant,installation);
    db.sqlite.prepare('INSERT INTO request_limits VALUES(?,10000,10000,100000)').run(tenant);
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,NOW-1,NOW+10*DAY,NOW,NOW);
  }
  const support={issuer:ISSUER,subject:self?'synthetic-owner':'synthetic-support',expiresAt:NOW+10*DAY,csrfExpiresAt:NOW+10*DAY},admin={...support,subject:self?'synthetic-owner':'synthetic-admin'};
  const identity={device_id:uuid(),key_id:uuid()},claimId=uuid();
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)").run(tenant,identity.device_id,installation,NOW);
  db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)").run(tenant,identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,pending_expires_at,consent_revision,realm_epoch)
    VALUES(?,?,?,'synthetic','Synthetic',?,?,?,'active',?,?,?,?,'sdc-consent-v1',?)`).run(tenant,uuid(),installation,'f'.repeat(64),NOW,NOW+DAY,claimId,identity.device_id,identity.key_id,NOW-1,env.REALM_EPOCH);
  if(!self)for(const who of [support,admin]) {
    db.sqlite.prepare('INSERT INTO admin_memberships VALUES(?,?,?,?,1)').run(tenant,who.issuer,who.subject,who===admin?'tenant_admin':'support_operator');
    for(const permission of ['support.read','support.operate','lifecycle.manage'])db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,1,?,?,?,?)`).run(tenant,uuid(),who.issuer,who.subject,installation,'synthetic',permission==='lifecycle.manage'?'installation':'device',permission==='lifecycle.manage'?null:identity.device_id,permission,env.REALM_EPOCH,NOW-1,NOW+10*DAY,NOW);
  }
  const repo=new FleetRepository(db,()=>now,{tenant,globalLimits:true}),broker=createSupportBroker(()=>now),transferBroker=createTransferBroker(()=>now);
  const x={db,env,s,repo,support,admin,identity,claimId,signing,bucket,now:()=>now,advance:ms=>{now+=ms;}};
  x.mutate=(path,body,who=admin,options={})=>{
    const consoleEnv={...env};
    for(const name of ['FLEET_KEK','SUPPORT_PRIVATE_KEY','SUPPORT_RESTART_PRIVATE_KEY','SUPPORT_TRANSFER_PRIVATE_KEY','SUPPORT_CONFIG_PRIVATE_KEY'])delete consoleEnv[name];
    return supportAdminMutation('/admin/v1/support/'+path,body,consoleEnv,s,repo,who,uuid(),now,options);
  };
  x.send=async(path,body,options={})=>{
    let request=await fleetRequest('/v2/support/'+path,body,options.identity??identity,{now,host:'support.invalid',...options});
    if(options.headers){const headers=new Headers(request.headers);for(const [key,value]of Object.entries(options.headers))headers.set(key,value);request=new Request(request,{headers});}
    return broker.fetch(request,env);
  };
  x.control=(kind,body,options)=>x.send('transfers/'+kind,{schema_version:`sdc.support.transfer-${kind}.v1`,...body},options);
  x.row=id=>db.sqlite.prepare('SELECT * FROM support_transfers WHERE tenant_id=? AND transfer_id=?').get(tenant,id);
  x.caseId=uuid();await x.mutate('cases/open',{case_id:x.caseId,device_id:identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},support);
  await x.mutate('cases/consent',{consent_id:uuid(),case_id:x.caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
  if(!self)await x.mutate('cases/assign',{assignment_id:uuid(),case_id:x.caseId,case_epoch:1,assignee_ref:await actorRef(admin),permissions:['case.read'],enabled:true});
  x.accept=async()=>{
    const preview=await ok(await x.send('cases/preview',{schema_version:'sdc.support.v1',preview_id:uuid(),case_id:x.caseId}));
    const payload=JSON.parse(Buffer.from(preview.preview.payload,'base64url').toString('utf8'));
    await ok(await x.send('cases/accept',{schema_version:'sdc.support.v1',accept_id:uuid(),preview_id:payload.preview_id,consent_binding_hash:payload.consent_binding_hash,local_consent_epoch:1,local_receipt_id:uuid()}));
  };
  if(local)await x.accept();
  x.report=()=>({schema_version:'sdc.support.diagnostic-report.v1',case_id:x.caseId,generated_at:now,events:[{component:'notification',stage:'send',code:'UNAVAILABLE',severity:'warning',observed_at:null,count:1,duration_ms:null}],dropped_events:0,partial:false});
  x.summary=()=>({schema_version:'sdc.support.review-summary.v1',case_id:x.caseId,findings:[{component:'notification',code:'UNAVAILABLE',severity:'warning'}],recommendations:['REENTER_CREDENTIALS_LOCALLY']});
  x.propose=async(direction='device_to_central',{content,dtype='diagnostic_report',schema}={})=>{
    const body={transfer_id:uuid(),artifact_id:uuid(),case_id:x.caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,direction,data_type:dtype,
      payload_schema:schema??(direction==='device_to_central'?'sdc.support.diagnostic-report.v1':'sdc.support.review-summary.v1'),content:direction==='device_to_central'?null:content??JSON.stringify(x.summary())};
    await x.mutate('transfers/propose',body,support);return {id:body.transfer_id,body};
  };
  x.approve=async transfer=>{transfer.approval={approval_id:uuid(),transfer_id:transfer.id,intent_hash:x.row(transfer.id).intent_hash};await x.mutate('transfers/approve',transfer.approval);return transfer;};
  x.ready=async(direction='device_to_central',options)=>x.approve(await x.propose(direction,options));
  x.prepare=async(transfer,raw=JSON.stringify(x.report()),changes={})=>{
    transfer.raw=typeof raw==='string'?encoder.encode(raw):raw;transfer.receiptId=uuid();
    transfer.prepareBody={transfer_id:transfer.id,request_hash:x.row(transfer.id).request_hash,local_receipt_id:transfer.receiptId,sha256:await digest(transfer.raw),size:transfer.raw.byteLength,...changes};
    return x.control('prepare',transfer.prepareBody);
  };
  x.contentRequest=async(transfer,{raw=transfer.raw,declaredHash=x.row(transfer.id).sha256,declaredSize=x.row(transfer.id).size,headers:changes={},onPull=null}={})=>{
    const path='/v2/support/transfers/content/'+transfer.id,time=String(Math.floor(now/1000)),nonce=uuid().replaceAll('-','');
    const headers=new Headers({'content-type':'application/json','content-length':String(declaredSize),'x-sdc-content-sha256':declaredHash,'x-sdc-device':identity.device_id,'x-sdc-key-id':identity.key_id,'x-sdc-time':time,'x-sdc-nonce':nonce,
      'x-sdc-signature':await hmac(KEY,hmacText(env.AUDIENCE,path,identity.device_id,identity.key_id,time,nonce,declaredHash))});
    for(const [key,value]of Object.entries(changes))value===null?headers.delete(key):headers.set(key,value);
    let sent=false;const body=new ReadableStream({pull(controller){if(onPull)onPull();if(!sent){sent=true;controller.enqueue(raw);}else controller.close();}},{highWaterMark:0});
    return new Request('https://support.invalid'+path,{method:'POST',headers,body,duplex:'half'});
  };
  x.upload=async(transfer,options)=>broker.fetch(await x.contentRequest(transfer,options),env);
  x.revoke=transfer=>x.mutate('transfers/revoke',{revoke_id:uuid(),transfer_id:transfer.id});
  x.fetchBody=transfer=>({transfer_id:transfer.id,request_hash:x.row(transfer.id).request_hash,local_receipt_id:transfer.receiptId??(transfer.receiptId=uuid())});
  x.gc=()=>transferBroker.scheduled(env,s,repo);
  return x;
}

for(const self of [false,true])for(const direction of ['device_to_central','central_to_device'])test(`R4c ${self?'self':'customer'} ${direction} publishes only its approved typed bytes`,async t=>{
  const x=await setup(t,{self}),transfer=await x.ready(direction),approved=x.row(transfer.id);
  assert.equal(approved.envelope,null);assert.ok(approved.signed_request);
  const poll=await ok(await x.control('poll',{poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1})),row=x.row(transfer.id),binding=JSON.parse(row.binding);
  const signed=await verifyTransferEnvelope(poll.request,{purpose:direction==='device_to_central'?'transfer-request':'transfer-delivery',keys:x.signing.keys,now:x.now(),expected:{...pick(binding,TRANSFER_EXPECTED_FIELDS),transfer_id:transfer.id,direction}});
  assert.deepEqual(JSON.parse(row.envelope),poll.request);assert.equal(row.signed_request,canonical(signed));
  assert.equal(signed.artifact_id,row.artifact_id);if(self)assert.equal(signed.requested_by,signed.approved_by);
  if(direction==='device_to_central') {
    await ok(await x.prepare(transfer));const ack=await ok(await x.upload(transfer));assert.equal(ack.state,'available');
    const artifact=await x.mutate('transfers/artifact',{transfer_id:transfer.id},x.support);assert.ok(artifact instanceof Response);assert.deepEqual(await artifact.json(),x.report());
  } else {
    const response=await x.control('fetch',x.fetchBody(transfer));assert.equal(response.status,200);assert.deepEqual(await response.json(),x.summary());assert.equal(x.row(transfer.id).content_source,null);
  }
  assert.equal(x.row(transfer.id).state,'available');assert.equal(x.bucket.count('put'),1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_operations').get().n,0);
});

test('R4c candidates require explicit policy activation and separate transfer-purpose signing pins',async t=>{
  const x=await setup(t),transfer=await x.propose();
  x.env.SUPPORT_TRANSFER_ENABLED='false';await denied(await x.control('status',{transfer_id:transfer.id}),403);
  x.env.SUPPORT_TRANSFER_ENABLED='true';const pins=x.env.SUPPORT_TRANSFER_PINNED_KEYS;x.env.SUPPORT_TRANSFER_PINNED_KEYS=x.env.SUPPORT_PINNED_KEYS;
  await assert.rejects(x.approve(transfer));assert.equal(x.row(transfer.id).approval_id,null);assert.equal(x.bucket.count('put'),0);
  x.env.SUPPORT_TRANSFER_PINNED_KEYS=pins;await x.approve(transfer);
});

test('R4c device credentials and diagnostic consent alone cannot propose or prepare without local case acceptance',async t=>{
  const x=await setup(t,{local:false});await assert.rejects(x.propose());
  await denied(await x.control('prepare',{transfer_id:uuid(),request_hash:'a'.repeat(64),local_receipt_id:uuid(),sha256:'a'.repeat(64),size:16}));
  assert.equal(x.bucket.count('put'),0);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfers').get().n,0);
  await x.accept();await x.ready();
});

test('R4c invalid content authentication is rejected without opening the body or consuming an attempt',async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));let pulls=0;
  for(const headers of [{'x-sdc-signature':'0'.repeat(64)},{'x-sdc-signature':null},{'x-sdc-content-sha256':'bad'},{'content-encoding':'gzip'}]) {
    const response=await x.upload(transfer,{headers,onPull:()=>{pulls++;}});await denied(response);
  }
  assert.equal(pulls,0);assert.equal(x.row(transfer.id).attempts_used,0);assert.equal(x.bucket.count('put'),0);
});

test('R4c unknown fields patient-shaped data secret-shaped data and raw logs fail schema validation before PUT',async t=>{
  const x=await setup(t);
  for(const extra of [{unknown:true},{patient_name:'SYNTHETIC_REFUSED'},{api_key:'SYNTHETIC_NOT_A_CREDENTIAL'},{raw_log:'SYNTHETIC_REFUSED'}]) {
    const transfer=await x.ready();await ok(await x.prepare(transfer,JSON.stringify({...x.report(),...extra})));await denied(await x.upload(transfer),400);
    assert.equal(x.row(transfer.id).attempts_used,1);assert.equal(x.row(transfer.id).put_attempt_id,null);
  }
  assert.equal(x.bucket.count('put'),0);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfer_slots').get().n,0);
});

test('R4c raw digest mismatch consumes at most four attempts without storing altered bytes',async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));const changed=transfer.raw.slice();changed[0]^=1;
  for(let attempt=1;attempt<=4;attempt++){await denied(await x.upload(transfer,{raw:changed}),409);assert.equal(x.row(transfer.id).attempts_used,attempt);}
  await denied(await x.upload(transfer),409);assert.equal(x.bucket.count('put'),0);assert.equal(x.row(transfer.id).attempts_used,4);
});

test('R4c identical raw retransmission returns the original availability receipt and performs a single PUT',async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));const first=await ok(await x.upload(transfer));x.advance(1000);
  const replay=await ok(await x.upload(transfer));assert.deepEqual(replay,first);assert.equal(x.bucket.count('put'),1);
  assert.equal(x.row(transfer.id).attempts_used,2);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfer_slots').get().n,0);
  assert.equal((await x.control('prepare',transfer.prepareBody,{raw:JSON.stringify({schema_version:'sdc.support.transfer-prepare.v1',...transfer.prepareBody},null,1)})).status,409);
});

test('R4c unknown PUT keeps its slot after expiry and only a matching late commit can reconcile and be deleted',async t=>{
  const x=await setup(t,{self:true}),transfer=await x.ready();await ok(await x.prepare(transfer));x.bucket.mode='late';
  const failure=await denied(await x.upload(transfer),503);assert.equal(JSON.stringify(failure).includes('PRIVATE_R2'),false);
  await denied(await x.upload(transfer),409);assert.equal(x.bucket.count('put'),1);x.advance(31000);await x.gc();
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfer_slots').get().n,1);assert.notEqual(x.row(transfer.id).state,'deleted');
  await x.bucket.completeLate();await x.gc();assert.equal(x.row(transfer.id).state,'available');assert.equal(x.bucket.count('put'),1);
  await x.revoke(transfer);await x.gc();assert.equal(x.row(transfer.id).state,'deleted');assert.equal(x.row(transfer.id).deny_reason,'revoked');assert.equal(x.bucket.objects.size,0);
});

test('R4c cancellation after R2 save and before publication never makes the object available',async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));x.bucket.afterPut=()=>x.revoke(transfer);
  await denied(await x.upload(transfer));assert.equal(x.row(transfer.id).deny_reason,'revoked');assert.notEqual(x.row(transfer.id).state,'available');
  await assert.rejects(x.mutate('transfers/artifact',{transfer_id:transfer.id},x.support));assert.equal(x.bucket.count('put'),1);
});

for(const boundary of ['approver','local-consent','credential','policy'])test(`R4c publication CAS rechecks current ${boundary} after the object write`,async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));
  x.bucket.afterPut=()=>{
    if(boundary==='approver')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.admin.subject);
    else if(boundary==='local-consent')x.db.sqlite.prepare('UPDATE support_local_consents SET expires_at=? WHERE tenant_id=? AND device_id=?').run(x.now(),x.s.tenant,x.identity.device_id);
    else if(boundary==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked' WHERE tenant_id=? AND device_id=? AND key_id=?").run(x.s.tenant,x.identity.device_id,x.identity.key_id);
    else x.db.sqlite.prepare('UPDATE support_transfer_authority SET policy_hash=? WHERE singleton=1').run('f'.repeat(64));
  };
  await denied(await x.upload(transfer));assert.notEqual(x.row(transfer.id).state,'available');assert.equal(x.bucket.count('put'),1);
});

test('R4c transfer lookups reject foreign tenant device and environment without revealing metadata',async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));
  const foreign=new FleetRepository(x.db,x.now,{tenant:'self',globalLimits:true});
  await assert.rejects(supportAdminMutation('/admin/v1/support/transfers/artifact',{transfer_id:transfer.id},x.env,{tenant:'self',installation:'self',environment:'synthetic'},foreign,{...x.admin,subject:'synthetic-owner'},uuid(),x.now()));
  const sibling={tenant:'tenant-b',installation:'installation-b',environment:'synthetic'},other={device_id:uuid(),key_id:uuid()};
  x.db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(sibling.tenant);
  x.db.sqlite.prepare("INSERT INTO installations VALUES(?,?,'synthetic','Synthetic other tenant')").run(sibling.tenant,sibling.installation);
  x.db.sqlite.prepare('INSERT INTO request_limits VALUES(?,10000,10000,100000)').run(sibling.tenant);
  const contract={...x.db.sqlite.prepare('SELECT * FROM tenant_contracts WHERE tenant_id=?').get(x.s.tenant),tenant_id:sibling.tenant},fields=Object.keys(contract);
  x.db.sqlite.prepare(`INSERT INTO tenant_contracts(${fields.join(',')}) VALUES(${fields.map(()=>'?').join(',')})`).run(...Object.values(contract));
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic other','active',?)").run(sibling.tenant,other.device_id,sibling.installation,NOW);
  x.db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)").run(sibling.tenant,other.device_id,other.key_id,await encryptKey(x.env,sibling,other.device_id,other.key_id,KEY),x.env.KEK_ID,await digest(bytes(KEY)),NOW,x.env.REALM_EPOCH);
  const control={transfer_id:transfer.id};await denied(await x.control('status',control,{identity:other}));
  x.env.ENVIRONMENT='different';await denied(await x.control('status',control),403);x.env.ENVIRONMENT='synthetic';
  assert.equal(x.bucket.count('put'),0);
});

test('R4c cumulative case reservations retain failed and canceled items within ten items and ten MiB',async t=>{
  const x=await setup(t),base=JSON.stringify(x.report()),raw=encoder.encode(base+' '.repeat(MIB-encoder.encode(base).length));let first;
  for(let n=0;n<10;n++){const transfer=await x.ready();await ok(await x.prepare(transfer,raw));first??=transfer;}
  const corrupt=raw.slice();corrupt[0]^=1;await denied(await x.upload(first,{raw:corrupt}),409);await x.revoke(first);
  const extra=await x.ready();await denied(await x.prepare(extra,raw));
  const reservations=x.db.sqlite.prepare('SELECT COUNT(*) n,SUM(size) bytes FROM support_transfers WHERE tenant_id=? AND case_id=? AND prepared_at IS NOT NULL').get(x.s.tenant,x.caseId);
  assert.equal(reservations.n,10);assert.equal(reservations.bytes,10*MIB);assert.equal(x.bucket.count('put'),0);
});

test('R4c content accepts exactly one MiB and refuses an oversized declaration before reading bytes',async t=>{
  const x=await setup(t),transfer=await x.ready(),base=JSON.stringify(x.report()),raw=encoder.encode(base+' '.repeat(MIB-encoder.encode(base).length));
  await ok(await x.prepare(transfer,raw));let pulls=0;await denied(await x.upload(transfer,{declaredSize:MIB+1,onPull:()=>{pulls++;}}),400);
  assert.equal(pulls,0);assert.equal(x.row(transfer.id).attempts_used,0);await ok(await x.upload(transfer));assert.equal(x.row(transfer.id).size,MIB);
});

test('R4c downloads return typed JSON without URLs or ranges and recheck cancellation after the R2 read',async t=>{
  const x=await setup(t),transfer=await x.ready('central_to_device'),body=x.fetchBody(transfer);
  await denied(await x.control('fetch',body,{headers:{range:'bytes=0-1'}}),400);assert.equal(x.bucket.count('get'),0);
  x.bucket.afterGet=()=>x.revoke(transfer);await denied(await x.control('fetch',body));
  assert.equal(x.row(transfer.id).deny_reason,'revoked');await denied(await x.control('fetch',body));
  const y=await setup(t),other=await y.ready('central_to_device'),response=await y.control('fetch',y.fetchBody(other));
  assert.equal(response.status,200);assert.equal(response.headers.get('cache-control'),'no-store');assert.equal(response.headers.get('location'),null);
  assert.match(response.headers.get('x-sdc-content-sha256'),/^[0-9a-f]{64}$/);assert.deepEqual(await response.json(),y.summary());
});

test('R4c known status survives case expiry while prepare ID conflicts and unknown status stay closed',async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));
  await denied(await x.control('prepare',{...transfer.prepareBody,sha256:'b'.repeat(64)}),409);
  await denied(await x.control('status',{transfer_id:uuid()}));
  await denied(await x.control('status',{transfer_id:transfer.id,tenant:'other'}),400);
  x.advance(1800001);const status=await ok(await x.control('status',{transfer_id:transfer.id}));assert.equal(status.transfer_id,transfer.id);assert.equal(status.state,'prepared');
  assert.equal(status.signed_request,undefined);assert.equal(status.object_key,undefined);assert.equal(status.content,undefined);
});

test('R4c saved receipt is idempotent evidence of saving and never claims application or verification',async t=>{
  const x=await setup(t),transfer=await x.ready('central_to_device');assert.equal((await x.control('fetch',x.fetchBody(transfer))).status,200);
  const row=x.row(transfer.id),body={transfer_id:transfer.id,request_hash:row.request_hash,local_receipt_id:transfer.receiptId,sha256:row.sha256,saved_at:x.now()};
  const first=await ok(await x.control('receipt',body));assert.deepEqual(await ok(await x.control('receipt',body)),first);
  for(const key of ['applied','verified','success','url','path'])assert.equal(first[key],undefined);
  await denied(await x.control('receipt',{...body,saved_at:x.now()+1}),409);assert.equal(x.row(transfer.id).state,'available');
});

test('R4c provider failure exposes only a fixed error code and leaves the durable PUT unknown',async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));x.bucket.mode='fail-put';
  const response=await x.upload(transfer),body=await denied(response,503);assert.equal(body.code,'SUPPORT_TRANSFER_RECONCILING');
  assert.equal(JSON.stringify(body).includes('PRIVATE_R2'),false);assert.equal(JSON.stringify(body).includes('stack'),false);
  const io=x.db.sqlite.prepare("SELECT state,code FROM support_transfer_io WHERE tenant_id=? AND transfer_id=? AND kind='put'").get(x.s.tenant,transfer.id);
  assert.equal(io.state,'unknown');assert.equal(io.code,'PUT_UNKNOWN');assert.equal(x.bucket.count('put'),1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfer_slots WHERE tenant_id=? AND device_id=?').get(x.s.tenant,x.identity.device_id).n,1);
});

test('R4c polling skips an older credential binding instead of hiding the next authorized request',async t=>{
  const x=await setup(t,{self:true}),transfer=await x.ready(),source=x.row(transfer.id);
  const old={...source,transfer_id:uuid(),artifact_id:uuid(),approval_id:uuid(),created_at:NOW-1,binding:JSON.stringify({...JSON.parse(source.binding),key_id:uuid()})};
  const fields=Object.keys(old);x.db.sqlite.prepare(`INSERT INTO support_transfers(${fields.join(',')}) VALUES(${fields.map(()=>'?').join(',')})`).run(...Object.values(old));
  const data=await ok(await x.control('poll',{poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1}));
  assert.equal(JSON.parse(Buffer.from(data.request.payload,'base64url').toString()).transfer_id,transfer.id);
});

test('R4c an approved delivery waits for the single device slot and cron dispatches it exactly once after release',async t=>{
  const x=await setup(t),incoming=await x.ready();await ok(await x.prepare(incoming));x.bucket.mode='late';await denied(await x.upload(incoming),503);
  const delivery=await x.ready('central_to_device');assert.equal(x.row(delivery.id).state,'prepared');assert.ok(x.row(delivery.id).approval_id);
  assert.equal(x.bucket.count('put'),1);await x.revoke(incoming);
  const waiting=await ok(await x.control('poll',{poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1}));assert.equal(waiting.request,null);
  await x.bucket.completeLate();await x.gc();assert.equal(x.row(delivery.id).state,'available');assert.equal(x.row(incoming.id).deny_reason,'revoked');assert.equal(x.bucket.count('put'),2);
  await x.gc();assert.equal(x.bucket.count('put'),2);
});

test('R4c cron recovers an approval whose first attempt transaction failed before any PUT intent',async t=>{
  const x=await setup(t),delivery=await x.propose('central_to_device');x.db.failSQL=/INSERT INTO support_transfer_attempts/;
  await assert.rejects(x.approve(delivery),/SYNTHETIC_DB_FAILURE/);
  assert.ok(x.row(delivery.id).approval_id);assert.equal(x.row(delivery.id).put_attempt_id,null);assert.equal(x.bucket.count('put'),0);
  await x.gc();assert.equal(x.row(delivery.id).state,'available');assert.equal(x.bucket.count('put'),1);
  await x.gc();assert.equal(x.bucket.count('put'),1);
});

test('R4c Broker isolates one failed scope and still cleans expired artifacts in the following scope',async t=>{
  const x=await setup(t),delivery=await x.ready('central_to_device');assert.equal(x.row(delivery.id).state,'available');
  x.advance(7*DAY+1000);x.db.failSQL=/UPDATE support_transfers/;
  await assert.rejects(createSupportBroker(x.now).scheduled(null,x.env),error=>error.code==='SUPPORT_TRANSFER_UNAVAILABLE');
  assert.equal(x.row(delivery.id).state,'deleted');assert.equal(x.row(delivery.id).deny_reason,'expired');assert.equal(x.bucket.objects.size,0);
});

test('R4c a live owner records a definite unsent PUT when cancellation wins immediately after its intent commit',async t=>{
  const x=await setup(t),transfer=await x.ready();await ok(await x.prepare(transfer));
  const cancelAfterIntent=async statements=>{
    if(statements.some(s=>s.sql.includes('INSERT INTO support_transfer_io')))x.db.sqlite.prepare("UPDATE support_cases SET state='canceled',case_epoch=case_epoch+1 WHERE tenant_id=? AND case_id=?").run(x.s.tenant,x.caseId);
    else x.db.afterCommit=cancelAfterIntent;
  };
  x.db.afterCommit=cancelAfterIntent;await denied(await x.upload(transfer),403);
  const io=x.db.sqlite.prepare("SELECT state,code FROM support_transfer_io WHERE tenant_id=? AND transfer_id=? AND kind='put'").get(x.s.tenant,transfer.id);
  assert.equal(io.state,'not_sent');assert.equal(io.code,'PUT_NOT_SENT');assert.equal(x.bucket.count('put'),0);
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM support_transfer_slots').get().n,0);
  await x.gc();assert.equal(x.row(transfer.id).state,'deleted');assert.equal(x.row(transfer.id).deny_reason,'revoked');assert.equal(x.bucket.count('put'),0);
});

test('R4c an unassigned current case approver can stop a transfer without gaining its case read grant',async t=>{
  const x=await setup(t),transfer=await x.ready();
  x.db.sqlite.prepare("UPDATE support_case_assignees SET revoked_at=? WHERE tenant_id=? AND case_id=? AND issuer=? AND subject=? AND permission='case.read'").run(NOW,x.s.tenant,x.caseId,x.admin.issuer,x.admin.subject);
  await x.revoke(transfer);assert.equal(x.row(transfer.id).deny_reason,'revoked');
});

test('R4c completed uploads do not starve a later delivery and a saved device receipt removes it from polling',async t=>{
  const x=await setup(t),incoming=await x.ready();await ok(await x.prepare(incoming));await ok(await x.upload(incoming));
  const delivery=await x.ready('central_to_device'),poll=()=>x.control('poll',{poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1});
  const offered=await ok(await poll());assert.equal(JSON.parse(Buffer.from(offered.request.payload,'base64url').toString()).transfer_id,delivery.id);
  const fetch=x.fetchBody(delivery);assert.equal((await x.control('fetch',fetch)).status,200);
  await ok(await x.control('receipt',{...fetch,sha256:x.row(delivery.id).sha256,saved_at:x.now()}));
  assert.equal((await ok(await poll())).request,null);
});

test('R4c concurrent replay of the same approval cannot start a second PUT or leave a new receiver slot',async t=>{
  const x=await setup(t),delivery=await x.propose('central_to_device'),body={approval_id:uuid(),transfer_id:delivery.id,intent_hash:x.row(delivery.id).intent_hash};
  const results=await Promise.all([x.mutate('transfers/approve',body),x.mutate('transfers/approve',body)]);
  for(const r of results)assert.equal(r.data.code,'transfer_approved');
  assert.equal(x.row(delivery.id).state,'available');assert.equal(x.bucket.count('put'),1);assert.equal(x.row(delivery.id).attempts_used,1);
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM support_transfer_slots').get().n,0);
});

test('R4c Console renders typed collection approval and viewing controls without a generic attachment or shell',async t=>{
  const x=await setup(t,{self:true});await x.propose();await x.ready('central_to_device');
  const auth=await accessFixture(x.env,x.now()),worker=createConsole(x.now,auth.fetcher),request=new Request(`https://console.invalid/support/${x.caseId}/${x.identity.device_id}`,{headers:{'cf-access-jwt-assertion':auth.jwt}});
  const response=await worker.fetch(request,x.env);assert.equal(response.status,200);assert.equal(response.headers.get('cache-control'),'no-store');
  const html=await response.text();
  for(const value of ['送受信データ','この転送を個別に承認する','現在の権限で本文を確認する','安全な設定抜粋','data-transfer-summary','data-transfer-artifact'])assert.ok(html.includes(value),value);
  assert.doesNotMatch(html,/<input[^>]*type=["']file["']|<iframe|SSHターミナル/i);
  // Fully synthetic HTML is exported for the separate browser layout check; it has no live endpoints or real credentials.
  console.log('R4C_SYNTHETIC_CONSOLE_HTML:'+Buffer.from(html).toString('base64'));
});

test('R4c an unknown delivery PUT does not erase its saved approval receipt or invite another dispatch',async t=>{
  const x=await setup(t),delivery=await x.propose('central_to_device');x.bucket.mode='late';await x.approve(delivery);
  const state=x.row(delivery.id);assert.equal(state.state,'reconciling');assert.equal(state.available_at,null);assert.equal(x.bucket.count('put'),1);
  const repeat=await x.mutate('transfers/approve',delivery.approval);assert.equal(repeat.data.code,'transfer_approved');assert.equal(repeat.data.transfers[0].state,'prepared');
  assert.equal(x.bucket.count('put'),1);assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM support_transfer_slots').get().n,1);
});

test('R4c saved approval receipt never bypasses a newly revoked administrator after a delivery write',async t=>{
  const x=await setup(t),delivery=await x.propose('central_to_device');
  x.bucket.afterPut=()=>x.db.sqlite.prepare("UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND issuer=? AND subject=?").run(x.s.tenant,x.admin.issuer,x.admin.subject);
  await assert.rejects(x.approve(delivery),error=>error.status===403);assert.ok(x.row(delivery.id).approval_id);
  assert.notEqual(x.row(delivery.id).state,'available');assert.equal(x.bucket.count('put'),1);
});
test('R4c transfer authority uses public policy while only the Broker signer requires its private key',async t=>{
  const x=await setup(t),first=await transferPolicy(x.env),publicEnv={...x.env};delete publicEnv.SUPPORT_TRANSFER_PRIVATE_KEY;
  assert.equal((await transferPolicy(publicEnv)).hash,first.hash);
  assert.throws(()=>transferSigning(publicEnv),e=>e.status===503&&e.code==='SUPPORT_SIGNING_UNAVAILABLE');
});


test('R4c Broker concurrent polls publish one durable envelope without extending the approved payload',async t=>{
  const x=await setup(t),transfer=await x.ready(),approved=x.row(transfer.id);x.advance(1000);
  const body={poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1};
  const results=await Promise.all([x.control('poll',body),x.control('poll',{...body,poll_id:uuid()})]);
  const data=await Promise.all(results.map(result=>ok(result))),stored=x.row(transfer.id);
  assert.deepEqual(data[0].request,data[1].request);assert.deepEqual(JSON.parse(stored.envelope),data[0].request);
  assert.equal(stored.signed_request,approved.signed_request);assert.equal(stored.request_hash,approved.request_hash);
  const payload=JSON.parse(Buffer.from(data[0].request.payload,'base64url').toString());
  assert.equal(payload.expires_at,JSON.parse(approved.signed_request).expires_at);assert.equal(payload.issued_at,JSON.parse(approved.signed_request).issued_at);
  assert.deepEqual(await ok(await x.control('poll',body)),data[0]);
  assert.equal(x.db.sqlite.prepare("SELECT count(*) n FROM support_transfer_actions WHERE kind='poll'").get().n,2);
  await x.revoke(transfer);await denied(await x.control('poll',body),403);assert.equal(x.row(transfer.id).envelope,stored.envelope);
});

for(const boundary of ['case','approver','credential','policy','expiry'])test(`R4c Broker envelope commit rejects a current ${boundary} change after signing`,async t=>{
  const x=await setup(t),transfer=await x.ready(),approved=x.row(transfer.id),pollId=uuid();
  x.db.beforeBatch=statements=>{
    assert.ok(statements.some(statement=>statement.sql.includes('SET envelope=')));
    if(boundary==='case')x.db.sqlite.prepare("UPDATE support_cases SET state='canceled',case_epoch=case_epoch+1 WHERE tenant_id=? AND case_id=?").run(x.s.tenant,x.caseId);
    if(boundary==='approver')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND issuer=? AND subject=?').run(x.s.tenant,x.admin.issuer,x.admin.subject);
    if(boundary==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked' WHERE tenant_id=? AND key_id=?").run(x.s.tenant,x.identity.key_id);
    if(boundary==='policy')x.db.sqlite.prepare("UPDATE support_transfer_authority SET policy_hash=? WHERE singleton=1").run('f'.repeat(64));
    if(boundary==='expiry')x.advance(300000);
  };
  await denied(await x.control('poll',{poll_id:pollId,case_id:x.caseId,local_consent_epoch:1}));
  const after=x.row(transfer.id);assert.equal(after.envelope,null);assert.equal(after.signed_request,approved.signed_request);assert.equal(after.request_hash,approved.request_hash);
  assert.equal(x.db.sqlite.prepare("SELECT count(*) n FROM support_transfer_actions WHERE kind='poll' AND action_id=?").get(pollId).n,0);
  assert.equal(x.bucket.count('put'),0);
});

test('R4c Broker requires its private signer only for a new envelope and never refreshes an expired approval',async t=>{
  const x=await setup(t),transfer=await x.ready(),privateKey=x.env.SUPPORT_TRANSFER_PRIVATE_KEY;
  delete x.env.SUPPORT_TRANSFER_PRIVATE_KEY;
  await denied(await x.control('poll',{poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1}),503);assert.equal(x.row(transfer.id).envelope,null);
  x.env.SUPPORT_TRANSFER_PRIVATE_KEY=privateKey;
  const body={poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1},first=await ok(await x.control('poll',body)),envelope=x.row(transfer.id).envelope;
  delete x.env.SUPPORT_TRANSFER_PRIVATE_KEY;
  assert.deepEqual((await ok(await x.control('poll',{poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1}))).request,first.request);
  x.advance(300000);
  assert.equal((await ok(await x.control('poll',{poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1}))).request,null);
  await denied(await x.control('poll',body),403);assert.equal(x.row(transfer.id).envelope,envelope);
});

for(const self of [false,true])test(`R4c public-only ${self?'self':'customer'} Console approves both directions while Broker publishes their signatures`,async t=>{
  const x=await setup(t,{self}),jwt=await accessFixture(x.env,x.now()),controller=createConsole(x.now,jwt.fetcher),prefix=self?'':'/tenants/'+x.s.tenant+'/'+x.s.installation;
  const consoleEnv={...x.env};
  for(const name of ['FLEET_KEK','SUPPORT_PRIVATE_KEY','SUPPORT_RESTART_PRIVATE_KEY','SUPPORT_TRANSFER_PRIVATE_KEY','SUPPORT_CONFIG_PRIVATE_KEY'])delete consoleEnv[name];
  const token=await jwt.token({sub:x.admin.subject}),csrf=await csrfToken(x.env,x.admin,x.now(),x.s.tenant);
  for(const direction of ['device_to_central','central_to_device']) {
    const transfer=await x.propose(direction),approval={approval_id:uuid(),transfer_id:transfer.id,intent_hash:x.row(transfer.id).intent_hash,csrf};
    const response=await controller.fetch(new Request('https://console.invalid'+prefix+'/admin/v1/support/transfers/approve',{method:'POST',headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':token},body:JSON.stringify(approval)}),consoleEnv);
    const accepted=await ok(response);assert.equal(accepted.code,'transfer_approved');assert.equal(x.row(transfer.id).envelope,null);
    const poll=await ok(await x.control('poll',{poll_id:uuid(),case_id:x.caseId,local_consent_epoch:1}));
    const signed=await verifyTransferEnvelope(poll.request,{purpose:direction==='device_to_central'?'transfer-request':'transfer-delivery',keys:x.signing.keys,now:x.now(),expected:{...pick(JSON.parse(x.row(transfer.id).binding),TRANSFER_EXPECTED_FIELDS),transfer_id:transfer.id,direction}});
    assert.equal(signed.approval_id,approval.approval_id);assert.deepEqual(JSON.parse(x.row(transfer.id).envelope),poll.request);
    if(direction==='device_to_central'){await ok(await x.prepare(transfer));await ok(await x.upload(transfer));}
    else assert.equal((await x.control('fetch',x.fetchBody(transfer))).status,200);
  }
});
