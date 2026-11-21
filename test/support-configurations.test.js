import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, accessFixture } from './support.js';
import { digest, hmac } from '../src/security.js';
import { FleetRepository } from '../fleet/repository.js';
import { encryptKey, bytes, canonical as hmacText } from '../fleet/crypto.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { createIngest } from '../fleet/ingest.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';
import { configureTransferAuthority } from '../fleet/support/transfers.js';
import { TRANSFER_PAYLOADS } from '../fleet/support/transfer-payloads.js';
import { canonical, actorRef, SUPPORT_CONSENT } from '../fleet/support/contracts.js';
import { CONFIG_CAPABILITY, configureConfigAuthority } from '../fleet/support/config-state.js';
import { createConfigurationBroker, configurationAdminMutation } from '../fleet/support/configurations.js';
import { verifyConfigEnvelope } from '../fleet/support/config-signatures.js';
import {
  CONFIG_EXPECTED_FIELDS, CONFIG_PURPOSES, hashConfigIntent, hashConfigPreview,
  hashConfigLocalChangeReceipt, hashConfigAdmission, hashConfigGrant, hashConfigOutcome,
  validateConfigAuthorizationChain, validateConfigOutcome,
} from '../fleet/support/config-wire.js';

// All rows, keys, owner evidence and setting observations are synthetic; no product setting is changed.
const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com',HASH='a'.repeat(64),GEN='cd'.repeat(16);
const uuid=()=>crypto.randomUUID(),pick=(v,fields)=>Object.fromEntries(fields.map(k=>[k,v[k]]));
const common=['product',...CONFIG_EXPECTED_FIELDS,'operation_id','changes','effect_expires_at'];
const clean=v=>{const {request_id,...data}=v;return data;},same=(a,b)=>assert.equal(canonical(a),canonical(b));
const decode=e=>JSON.parse(Buffer.from(e.payload,'base64url').toString('utf8'));
async function ok(response) {assert.equal(response.status,200,JSON.stringify(await response.clone().json()));assert.equal(response.headers.get('cache-control'),'no-store');return clean(await response.json());}
async function denied(response,status=null) {
  if(status!==null)assert.equal(response.status,status,JSON.stringify(await response.clone().json()));else assert.ok(response.status>=400&&response.status<600);
  const value=await response.json();for(const k of ['grant','operation','intent','approval','preview','content'])assert.equal(value[k],undefined);
  assert.doesNotMatch(JSON.stringify(value),/SYNTHETIC_PRIVATE/);return value;
}
async function signing(kid,purposes) {
  const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  const b64=v=>Buffer.from(v).toString('base64url');
  return {kid,privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),keys:[{kid,purposes,spki:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),not_before:NOW-DAY,expires_at:NOW+10*DAY}]};
}
let materials;
const keys=()=>materials??=Promise.all([signing('synthetic-config-case',['operation','execution-grant','consent-preview']),signing('synthetic-config-transfer',['transfer-request','transfer-delivery']),signing('synthetic-config-change',CONFIG_PURPOSES)]);
class Bucket {
  constructor(){this.objects=new Map();this.version=0;this.gets=0;this.afterGet=null;this.fail=false;}
  meta(o){return {key:o.key,size:o.raw.length,version:o.version,checksums:o.checksums,customMetadata:{...o.customMetadata}};}
  async put(key,raw,options) {
    assert.equal(new Headers(options.onlyIf).get('If-None-Match'),'*');if(this.objects.has(key))return null;
    const o={key,raw:raw.slice(),version:'synthetic-config-object-'+(++this.version),checksums:{sha256:await crypto.subtle.digest('SHA-256',raw)},customMetadata:{...options.customMetadata}};
    this.objects.set(key,o);return this.meta(o);
  }
  async get(key) {
    this.gets++;if(this.fail)throw new Error('SYNTHETIC_PRIVATE_R2_FAILURE');const o=this.objects.get(key);if(!o)return null;
    const raw=o.raw.slice(),result={...this.meta(o),body:new ReadableStream({start(c){c.enqueue(raw);c.close();}})};
    if(this.afterGet){const hook=this.afterGet;this.afterGet=null;await hook();}return result;
  }
  async delete(key){this.objects.delete(key);}
  async list({prefix}){return {objects:[...this.objects.values()].filter(o=>o.key.startsWith(prefix)).map(o=>this.meta(o)),truncated:false};}
}
const rejected=(status,code=null)=>e=>e.status===status&&(code===null||e.code===code);
function insert(db,table,row) {const names=Object.keys(row);db.sqlite.prepare(`INSERT INTO ${table}(${names.join(',')}) VALUES(${names.map(()=>'?').join(',')})`).run(...Object.values(row));}
async function setup(t,{self=false,local=true,excerpt=true,registered=true}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const [basePins,transferPins,configPins]=await keys(),bucket=new Bucket();
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',SUPPORT_TRANSFER_ENABLED:'true',SUPPORT_CONFIG_ENABLED:'true',REALM_EPOCH:'synthetic-config-integration-realm',SUPPORT_HOST:'support.invalid',SUPPORT_ARTIFACTS:bucket,
    SUPPORT_SIGNING_KID:basePins.kid,SUPPORT_PRIVATE_KEY:basePins.privateKey,SUPPORT_PINNED_KEYS:canonical(basePins.keys),
    SUPPORT_TRANSFER_SIGNING_KID:transferPins.kid,SUPPORT_TRANSFER_PRIVATE_KEY:transferPins.privateKey,SUPPORT_TRANSFER_PINNED_KEYS:canonical(transferPins.keys),
    SUPPORT_CONFIG_SIGNING_KID:configPins.kid,SUPPORT_CONFIG_PRIVATE_KEY:configPins.privateKey,SUPPORT_CONFIG_PINNED_KEYS:canonical(configPins.keys),
    SUPPORT_TRANSFER_POLICY:canonical({schema_version:'sdc.support.transfer-policy.v1',policy_revision:1,registrations:TRANSFER_PAYLOADS.map(p=>pick(p,['direction','data_type','payload_schema','generator_id','recipient_id','max_bytes']))})};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  const systemRepo=new FleetRepository(db,()=>now,{tenant:'self',globalLimits:true});await configureTransferAuthority(env,systemRepo,{approval_id:uuid(),expected_policy_revision:0,expected_policy_hash:null});
  const s={tenant:self?'self':'tenant-a',installation:self?'self':'installation-a',environment:'synthetic'};
  if(!self) {
    insert(db,'tenants',{tenant_id:s.tenant});insert(db,'installations',{tenant_id:s.tenant,installation_id:s.installation,environment:s.environment,display_name:'Synthetic'});
    insert(db,'request_limits',{tenant_id:s.tenant,device_day:10000,fleet_day:10000,fleet_month:100000});
    insert(db,'tenant_contracts',{tenant_id:s.tenant,state:'active',consent_revision:'sdc-customer-monitoring-v1',consent_scope:'version-process-status-only',consented_at:NOW-1,consent_expires_at:NOW+10*DAY,
      administrator_ref:'synthetic-admin',maintenance_ref:'synthetic-window',notification_ref:'synthetic-notify',incident_ref:'synthetic-incident',stop_ref:'synthetic-stop',return_delete_ref:'synthetic-return',backup_ref:'synthetic-backup',monthly_cost_limit_minor:0,created_at:NOW,updated_at:NOW});
  }
  const support={issuer:ISSUER,subject:self?'synthetic-owner':'synthetic-support',expiresAt:NOW+10*DAY,csrfExpiresAt:NOW+10*DAY},admin={...support,subject:self?'synthetic-owner':'synthetic-admin'};
  const identity={device_id:uuid(),key_id:uuid()},claimId=uuid();
  insert(db,'devices',{tenant_id:s.tenant,device_id:identity.device_id,installation_id:s.installation,environment:s.environment,alias:'Synthetic config device',state:'active',created_at:NOW});
  insert(db,'device_credentials',{tenant_id:s.tenant,device_id:identity.device_id,key_id:identity.key_id,generation:1,status:'active',ciphertext:await encryptKey(env,s,identity.device_id,identity.key_id,KEY),kek_id:env.KEK_ID,fingerprint:await digest(bytes(KEY)),created_at:NOW,realm_epoch:env.REALM_EPOCH});
  insert(db,'enrollments',{tenant_id:s.tenant,enrollment_id:uuid(),installation_id:s.installation,environment:s.environment,alias:'Synthetic',token_hash:'f'.repeat(64),issued_at:NOW,token_expires_at:NOW+DAY,state:'active',claim_id:claimId,device_id:identity.device_id,key_id:identity.key_id,pending_expires_at:NOW-1,consent_revision:'sdc-consent-v1',realm_epoch:env.REALM_EPOCH});
  if(!self)for(const who of [support,admin]) {
    insert(db,'admin_memberships',{tenant_id:s.tenant,issuer:who.issuer,subject:who.subject,role:who===admin?'tenant_admin':'support_operator',active:1});
    for(const permission of ['support.read','support.operate','lifecycle.manage'])insert(db,'admin_scope_grants',{tenant_id:s.tenant,grant_id:uuid(),issuer:who.issuer,subject:who.subject,installation_id:s.installation,environment:s.environment,
      scope_kind:permission==='lifecycle.manage'?'installation':'device',device_id:permission==='lifecycle.manage'?null:identity.device_id,permission,policy_epoch:1,realm_epoch:env.REALM_EPOCH,not_before:NOW-1,expires_at:NOW+10*DAY,created_at:NOW});
  }
  const repo=new FleetRepository(db,()=>now,{tenant:s.tenant,globalLimits:true}),oldBroker=createSupportBroker(()=>now),broker=createConfigurationBroker(()=>now);
  const x={db,env,s,repo,support,admin,identity,claimId,configPins,bucket,oldBroker,broker,now:()=>now,advance:ms=>{now+=ms;}};
  x.mutate=(path,body,who=admin,options={})=>supportAdminMutation('/admin/v1/support/'+path,body,env,s,repo,who,uuid(),now,options);
  x.adminCall=(kind,body,who=admin,options={})=>configurationAdminMutation('/admin/v1/support/configurations/operations/'+kind,body,env,s,repo,who,uuid(),now,options);
  x.old=async(path,body,options={})=>oldBroker.fetch(await fleetRequest('/v2/support/'+path,body,options.identity??identity,{now,host:'support.invalid',...options}),env);
  x.config=async(path,body,options={})=>broker.fetch(await fleetRequest('/v2/support/configurations/'+path,body,options.identity??identity,{now,host:'support.invalid',...options}),env);
  x.row=id=>db.sqlite.prepare('SELECT * FROM support_config_operations WHERE tenant_id=? AND operation_id=?').get(s.tenant,id);
  x.caseId=uuid();await x.mutate('cases/open',{case_id:x.caseId,device_id:identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},support);
  await x.mutate('cases/consent',{consent_id:uuid(),case_id:x.caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
  x.close=()=>x.mutate('cases/close',{close_id:uuid(),case_id:x.caseId,case_epoch:1,state:'closed',customer_confirmed:false});
  if(!self)await x.mutate('cases/assign',{assignment_id:uuid(),case_id:x.caseId,case_epoch:1,assignee_ref:await actorRef(admin),permissions:['case.read','case.operate'],enabled:true});
  x.baseAccept=async()=>{
    const r=await ok(await x.old('cases/preview',{schema_version:'sdc.support.v1',preview_id:uuid(),case_id:x.caseId})),p=decode(r.preview);
    await ok(await x.old('cases/accept',{schema_version:'sdc.support.v1',accept_id:uuid(),preview_id:p.preview_id,consent_binding_hash:p.consent_binding_hash,local_consent_epoch:1,local_receipt_id:uuid()}));
  };
  if(local)await x.baseAccept();
  const owner={product:'hermes-mcs',config_profile_id:'support-poll',owner_id:'mcs.support-profile',owner_revision:1,owner_evidence_sha256:HASH};
  x.policy={schema_version:'sdc.support.config-policy.v1',policy_revision:1,registrations:registered?[owner]:[],device_registrations:registered?[{registration_id:uuid(),product:'hermes-mcs',...s,device_id:identity.device_id,
    realm_epoch:env.REALM_EPOCH,policy_epoch:1,device_epoch:1,claim_id:claimId,key_id:identity.key_id,config_profile_id:'support-poll',owner_id:owner.owner_id,owner_revision:1,capability_revision:CONFIG_CAPABILITY,device_evidence_sha256:'b'.repeat(64),not_before:NOW-1,expires_at:NOW+10*DAY}]:[]};
  env.SUPPORT_CONFIG_POLICY=canonical(x.policy);await configureConfigAuthority(env,systemRepo,{approval_id:uuid(),expected_policy_revision:0,expected_policy_hash:null});
  x.makeExcerpt=async({revision=7,value=60}={})=>{
    const transfer={transfer_id:uuid(),artifact_id:uuid(),case_id:x.caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,direction:'device_to_central',data_type:'config_excerpt',payload_schema:'sdc.support.config-excerpt.v1',content:null};
    await x.mutate('transfers/propose',transfer,support);
    let row=db.sqlite.prepare('SELECT * FROM support_transfers WHERE transfer_id=?').get(transfer.transfer_id);
    await x.mutate('transfers/approve',{approval_id:uuid(),transfer_id:transfer.transfer_id,intent_hash:row.intent_hash});row=db.sqlite.prepare('SELECT * FROM support_transfers WHERE transfer_id=?').get(transfer.transfer_id);
    const raw=new TextEncoder().encode(JSON.stringify({schema_version:'sdc.support.config-excerpt.v1',case_id:x.caseId,profile_id:'support-poll',base_revision:revision,settings:{poll_interval_seconds:value}}));
    const sha=await digest(raw);await ok(await x.old('transfers/prepare',{schema_version:'sdc.support.transfer-prepare.v1',transfer_id:transfer.transfer_id,request_hash:row.request_hash,local_receipt_id:uuid(),sha256:sha,size:raw.length}));
    const path='/v2/support/transfers/content/'+transfer.transfer_id,time=String(Math.floor(now/1000)),nonce=uuid().replaceAll('-','');
    const request=new Request('https://support.invalid'+path,{method:'POST',body:raw,headers:{'content-type':'application/json','content-length':String(raw.length),'x-sdc-content-sha256':sha,'x-sdc-device':identity.device_id,'x-sdc-key-id':identity.key_id,'x-sdc-time':time,'x-sdc-nonce':nonce,'x-sdc-signature':await hmac(KEY,hmacText(env.AUDIENCE,path,identity.device_id,identity.key_id,time,nonce,sha))}});
    await ok(await oldBroker.fetch(request,env));return db.sqlite.prepare('SELECT * FROM support_transfers WHERE transfer_id=?').get(transfer.transfer_id);
  };
  if(excerpt)x.excerpt=await x.makeExcerpt();
  x.expected={audience:env.AUDIENCE,...s,device_id:identity.device_id,case_id:x.caseId,claim_id:claimId,key_id:identity.key_id,realm_epoch:env.REALM_EPOCH,policy_epoch:1,device_epoch:1,case_epoch:1,local_consent_epoch:1,config_profile_id:'support-poll',base_revision:7};
  x.propose=async({duration=1800000,changes=[{key:'poll_interval_seconds',from:60,to:30}],excerpt=x.excerpt,...extra}={})=>{
    const body={proposal_id:uuid(),operation_id:uuid(),case_id:x.caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,excerpt_transfer_id:excerpt.transfer_id,config_profile_id:'support-poll',changes,duration_ms:duration,...extra};
    const response=await x.adminCall('propose',body,support);return {id:body.operation_id,proposalBody:body,intent:response.data.intent};
  };
  x.approve=async o=>{o.approvalBody={approval_id:uuid(),operation_id:o.id,intent_hash:await hashConfigIntent(o.intent)};o.approval=(await x.adminCall('approve',o.approvalBody)).data.approval;return o;};
  x.preview=async o=>{
    o.previewBody={schema_version:'sdc.support.config-preview.v1',preview_id:uuid(),operation_id:o.id};const result=await ok(await x.config('cases/preview',o.previewBody));
    same(result.intent,o.intent);same(result.approval,o.approval);
    o.preview=await verifyConfigEnvelope(result.preview,{purpose:'config-consent-preview',keys:configPins.keys,now,expected:{...x.expected,operation_id:o.id}});return o;
  };
  x.acceptBody=async o=>{
    const p=o.preview;o.localReceipt={schema_version:'sdc.support.config-local-change-receipt.v1',...pick(p,common),preview_id:p.preview_id,preview_payload_hash:await hashConfigPreview(p),intent_hash:p.intent_hash,approval_hash:p.approval_hash,local_change_receipt_id:uuid(),confirmed_at:now,expires_at:p.expires_at};
    o.acceptBody={control:{schema_version:'sdc.support.config-accept.v1',accept_id:uuid(),preview_id:p.preview_id,operation_id:o.id,local_change_receipt_id:o.localReceipt.local_change_receipt_id,preview_payload_hash:o.localReceipt.preview_payload_hash,local_change_receipt_hash:await hashConfigLocalChangeReceipt(o.localReceipt)},receipt:o.localReceipt};
    return o.acceptBody;
  };
  x.accept=async o=>{await x.acceptBody(o);o.acceptance=(await ok(await x.config('cases/accept',o.acceptBody))).acceptance;return o;};
  x.poll=async o=>{
    o.pollBody={schema_version:'sdc.support.config-poll.v1',poll_id:uuid(),case_id:x.caseId};const result=await ok(await x.config('requests/poll',o.pollBody));assert.ok(result.context);
    const c=result.context;same(c.intent,o.intent);same(c.approval,o.approval);same(c.acceptance,o.acceptance);
    o.operation=await verifyConfigEnvelope(c.operation,{purpose:'config-operation',keys:configPins.keys,now,expected:{...x.expected,operation_id:o.id,changes:o.proposalBody.changes,effect_expires_at:o.intent.effect_expires_at,intent_hash:o.approvalBody.intent_hash,approval_hash:o.approval.approval_hash,preview_id:o.preview.preview_id,preview_payload_hash:o.localReceipt.preview_payload_hash,local_change_receipt_id:o.localReceipt.local_change_receipt_id,local_change_receipt_hash:o.acceptBody.control.local_change_receipt_hash}});return o;
  };
  x.admit=async o=>{
    o.admitBody={schema_version:'sdc.support.config-admit.v1',admission_id:uuid(),operation_id:o.id,payload_hash:o.operation.payload_hash,receipt_id:uuid(),owner_generation:GEN,current_revision:7};
    o.admission=(await ok(await x.config('operations/admit',o.admitBody))).admission;return o;
  };
  x.grantBody=o=>({schema_version:'sdc.support.config-grant.v1',grant_request_id:uuid(),operation_id:o.id,payload_hash:o.operation.payload_hash,receipt_id:o.admission.receipt_id,admission_id:o.admission.admission_id,current_revision:7});
  x.grant=async o=>{
    o.grantBody=x.grantBody(o);o.grantAck=await ok(await x.config('operations/grant',o.grantBody));same(o.grantAck.admission,o.admission);
    o.grant=await verifyConfigEnvelope(o.grantAck.grant,{purpose:'config-execution-grant',keys:configPins.keys,now,expected:{...x.expected,operation_id:o.id,changes:o.proposalBody.changes,effect_expires_at:o.intent.effect_expires_at,payload_hash:o.operation.payload_hash,receipt_id:o.admitBody.receipt_id,admission_id:o.admitBody.admission_id,owner_generation:o.admitBody.owner_generation}});return o;
  };
  x.ready=async({stage='grant',...options}={})=>{const o=await x.propose(options);await x.approve(o);await x.preview(o);if(stage==='preview')return o;await x.accept(o);await x.poll(o);if(stage==='poll')return o;await x.admit(o);if(stage==='admit')return o;await x.grant(o);return o;};
  x.status=o=>({schema_version:'sdc.support.config-status.v1',status_id:uuid(),operation_id:o.id,payload_hash:o.operation.payload_hash,receipt_id:o.admission.receipt_id});
  x.revoke=o=>x.adminCall('revoke',{revoke_id:uuid(),operation_id:o.id});
  x.oldPropose=()=>x.mutate('operations/propose',{operation_id:uuid(),case_id:x.caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},support);
  x.report=async(o,state='applied',changes={})=>{
    const ref={operation_id:o.id,payload_hash:o.operation.payload_hash,receipt_id:o.admission.receipt_id,admission_id:o.admission.admission_id,admission_hash:await hashConfigAdmission(o.admission),grant_id:o.grant.grant_id,grant_hash:await hashConfigGrant(o.grant),owner_generation:GEN};
    const at=o.grant.issued_at,apply={sequence:3,applied_at:at,applied_revision:8},restore={sequence:5,restored_at:now,restored_revision:9};
    const codes={applying:'IN_PROGRESS',applied:'APPLIED',verified:'VERIFIED',failed:'PREWRITE_FAILED',unknown:'APPLY_OUTCOME_UNKNOWN',restore_pending:'RESTORE_PENDING',restored:'RESTORED',restore_conflict:'RESTORE_CONFLICT',restore_unknown:'RESTORE_OUTCOME_UNKNOWN'};
    const sequence={applying:2,applied:3,verified:4,failed:2,unknown:3,restore_pending:4,restored:6,restore_conflict:6,restore_unknown:5}[state];
    const hasApply=!['applying','failed','unknown'].includes(state),isRestore=state.startsWith('restore'),terminal={failed:'apply_failed_prewrite',restored:'restored',restore_conflict:'restore_conflict'}[state];
    const revision=state==='restored'||state==='restore_conflict'?9:['applied','verified'].includes(state)?8:null;
    return {schema_version:'sdc.support.config-report.v1',...ref,report_id:uuid(),phase:isRestore?'restore':'apply',state,error_code:codes[state],sequence,spent_sequence:1,started_at:state==='failed'?null:at,
      apply:hasApply?apply:null,restore:state==='restored'?restore:null,revision,witness:['verified','restored'].includes(state)?{config_profile_id:'support-poll',key:'poll_interval_seconds',observed_value:state==='restored'?60:30,revision,observed_at:now,source:'running_process'}:null,
      terminal_receipt:terminal?{schema_version:'sdc.support.config-terminal-writer.v1',...ref,terminal_id:uuid(),kind:terminal,sequence,recorded_at:now}:null,observed_at:now,...changes};
  };
  return x;
}

for(const self of [false,true])test(`R4c-2 runtime ${self?'self':'customer'} binds I A P L K O N G and releases the slot only after witnessed restoration`,async t=>{
  const x=await setup(t,{self}),o=await x.ready();
  await validateConfigAuthorizationChain({intent:o.intent,approval:o.approval,preview:o.preview,receipt:o.localReceipt,acceptance:o.acceptance,operation:o.operation,admission:o.admission,grant:o.grant},{now:x.now()});
  assert.equal(o.intent.effect_expires_at,o.approval.effect_expires_at);assert.equal(o.intent.effect_expires_at,o.grant.effect_expires_at);
  assert.ok(o.preview.expires_at-o.preview.issued_at<=300000);assert.ok(o.grant.expires_at-o.grant.issued_at<=30000);
  x.advance(10);
  for(const state of ['applying','applied','verified']) {
    const report=await x.report(o,state);await validateConfigOutcome(report,{now:x.now(),operation:o.operation,grant:o.grant,admission:o.admission});
    const ack=await ok(await x.config('operations/report',report));assert.equal(ack.operation.state,state);assert.equal(ack.operation.slot_held,true);assert.equal(ack.disposition,'advanced');
  }
  await assert.rejects(x.oldPropose(),rejected(409));
  const restored=await x.report(o,'restored'),ack=await ok(await x.config('operations/report',restored));assert.equal(ack.operation.state,'restored');assert.equal(ack.operation.slot_held,false);
  const status=await ok(await x.config('operations/status',x.status(o)));assert.equal(status.report.outcome_hash,await hashConfigOutcome(restored));assert.equal(status.operation.state,'restored');
  const read=await x.adminCall('read',{case_id:x.caseId,device_id:x.identity.device_id});assert.equal(read.data.operations[0].operation.state,'restored');assert.equal(read.data.operations[0].grant,undefined);
});

test('R4c-2 runtime diagnostic consent alone empty owner registration and old signature pins never authorize configuration',async t=>{
  const x=await setup(t,{local:false,excerpt:false});await denied(await x.config('requests/poll',{schema_version:'sdc.support.config-poll.v1',poll_id:uuid(),case_id:x.caseId}),403);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,0);
  const y=await setup(t,{registered:false});await assert.rejects(y.propose(),rejected(403,'SCOPE_DENIED'));assert.equal(y.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,0);
  const z=await setup(t);z.env.SUPPORT_CONFIG_PINNED_KEYS=z.env.SUPPORT_PINNED_KEYS;await assert.rejects(z.propose(),rejected(503,'SUPPORT_SIGNING_UNAVAILABLE'));
  z.env.SUPPORT_CONFIG_PINNED_KEYS=canonical(z.configPins.keys);z.env.SUPPORT_CONFIG_ENABLED='false';await assert.rejects(z.propose(),rejected(403,'SCOPE_DENIED'));assert.equal(z.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,0);
});

test('R4c-2 runtime proposal uses complete immutable excerpt bytes and refuses unknown base or replaced R2 content',async t=>{
  const x=await setup(t),count=()=>x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n;
  for(const options of [{revision:null},{value:null}])await assert.rejects(x.propose({excerpt:await x.makeExcerpt(options)}),rejected(409,'SUPPORT_CONFIG_CONFLICT'));
  const object=x.bucket.objects.get(x.excerpt.object_key),version=object.version,raw=object.raw.slice();
  object.version='synthetic-replacement';await assert.rejects(x.propose(),rejected(409));object.version=version;
  object.raw[0]^=1;await assert.rejects(x.propose(),rejected(409));object.raw=raw;
  x.bucket.fail=true;await assert.rejects(x.propose(),rejected(503));x.bucket.fail=false;
  assert.equal(count(),0);const valid=await x.propose();assert.equal(valid.intent.base_revision,7);assert.equal(valid.intent.excerpt_sha256,x.excerpt.sha256);assert.ok(x.bucket.gets>=4);
});

test('R4c-2 runtime an R2 read cannot publish a proposal after the case was canceled during that read',async t=>{
  const x=await setup(t);x.bucket.afterGet=()=>x.close();await assert.rejects(x.propose(),e=>[403,409].includes(e.status));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,0);
});

test('R4c-2 runtime unknown fields arbitrary configuration keys and foreign identities are rejected without changing the original operation',async t=>{
  const x=await setup(t),o=await x.propose();await x.approve(o);const original=x.row(o.id);
  await assert.rejects(x.adminCall('propose',{...o.proposalBody,changes:[{key:'api_key',from:60,to:30}]}),rejected(400));
  await denied(await x.config('cases/preview',{schema_version:'sdc.support.config-preview.v1',preview_id:uuid(),operation_id:o.id,extra:true}),400);
  await denied(await x.config('cases/preview',{schema_version:'sdc.support.v1',preview_id:uuid(),operation_id:o.id}),400);
  await denied(await x.config('cases/preview',{schema_version:'sdc.support.config-preview.v1',preview_id:uuid(),operation_id:o.id},{identity:{device_id:uuid(),key_id:x.identity.key_id}}));
  await assert.rejects(x.adminCall('read',{case_id:uuid(),device_id:x.identity.device_id}),rejected(403));assert.deepEqual(x.row(o.id),original);
  await x.adminCall('revoke',{revoke_id:uuid(),operation_id:o.id});
  await assert.rejects(x.adminCall('propose',{...o.proposalBody,operation_id:uuid()},x.support),rejected(409,'SUPPORT_CONFIG_CONFLICT'));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,1);
});

test('R4c-2 runtime transport errors remain closed public responses without reflecting their input',async t=>{
  const x=await setup(t,{excerpt:false}),codes=JSON.parse(readFileSync(new URL('../contracts/support/config-api.schema.json',import.meta.url),'utf8')).$defs.ErrorResponse.properties.code.enum;
  for(const [body,headers,status,code] of [
    ['SYNTHETIC_NO_DATA',{'content-type':'text/plain'},415,'UNSUPPORTED_MEDIA_TYPE'],
    ['{}',{'content-type':'application/json','content-encoding':'gzip'},415,'UNSUPPORTED_MEDIA_TYPE'],
    [undefined,{'content-type':'application/json'},400,'INVALID_JSON'],
    [new Uint8Array([255]),{'content-type':'application/json'},400,'INVALID_JSON'],
    ['{"duplicate":1,"duplicate":2}',{'content-type':'application/json'},400,'INVALID_JSON'],
    [' '.repeat(16385),{'content-type':'application/json'},413,'BODY_TOO_LARGE'],
  ]) {
    const r=await x.broker.fetch(new Request('https://support.invalid/v2/support/configurations/operations/status',{method:'POST',headers,body}),x.env),v=await r.json();
    assert.equal(r.status,status);assert.equal(v.code,code);assert.ok(codes.includes(v.code));assert.deepEqual(Object.keys(v).sort(),['code','request_id']);assert.equal(r.headers.get('cache-control'),'no-store');
  }
  for(const name of ['toString','constructor','__proto__']) {
    const r=await x.broker.fetch(new Request('https://support.invalid/v2/support/configurations/'+name,{method:'POST',headers:{'content-type':'application/json'},body:'{}'}),x.env);
    assert.equal(r.status,400);assert.equal((await r.json()).code,'UNKNOWN_ROUTE');
  }
});

test('R4c-2 runtime accepted local receipt replays its fixed ACK after preview expiry while a first late acceptance is refused',async t=>{
  const x=await setup(t),o=await x.ready({stage:'preview'}),body=await x.acceptBody(o);
  const altered=structuredClone(body);altered.receipt.changes[0].to=60;await denied(await x.config('cases/accept',altered));
  assert.equal(x.row(o.id).accept_id,null);const first=await ok(await x.config('cases/accept',body));x.advance(300001);
  same(await ok(await x.config('cases/accept',body)),first);assert.equal(first.acceptance.accepted_at,NOW);assert.equal(first.acceptance.expires_at,o.intent.effect_expires_at);
  const y=await setup(t),p=await y.ready({stage:'preview'}),late=await y.acceptBody(p);y.advance(300001);await denied(await y.config('cases/accept',late));assert.equal(y.row(p.id).accept_id,null);
});

test('R4c-2 runtime both admission and grant reject a changed base without storing a new execution identity',async t=>{
  const x=await setup(t),o=await x.ready({stage:'poll'}),wrong={schema_version:'sdc.support.config-admit.v1',admission_id:uuid(),operation_id:o.id,payload_hash:o.operation.payload_hash,receipt_id:uuid(),owner_generation:GEN,current_revision:8};
  await denied(await x.config('operations/admit',wrong),409);assert.equal(x.row(o.id).admission_id,null);await x.admit(o);
  await denied(await x.config('operations/grant',{...x.grantBody(o),current_revision:8}),409);assert.equal(x.row(o.id).grant_id,null);
  await x.grant(o);assert.equal(x.row(o.id).grant_id,o.grant.grant_id);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_admissions').get().n,1);
});

test('R4c-2 runtime grant ACK loss returns the saved grant and changed raw bytes under its ID are 409',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'});x.db.afterCommit=()=>{throw new Error('SYNTHETIC_ACK_LOSS');};await x.grant(o);
  same(await ok(await x.config('operations/grant',o.grantBody)),o.grantAck);
  await denied(await x.config('operations/grant',o.grantBody,{raw:JSON.stringify(o.grantBody,null,2)}),409);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_config_requests WHERE operation_id=? AND kind='grant'").get(o.id).n,1);assert.equal(x.row(o.id).grant_id,o.grant.grant_id);
});

test('R4c-2 runtime audit failure atomically rolls back the grant row and its request receipt',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'}),body=x.grantBody(o);x.db.failSQL=/INSERT INTO audit_events/;
  await denied(await x.config('operations/grant',body),503);assert.equal(x.row(o.id).grant_id,null);assert.equal(x.row(o.id).state,'locally_admitted');
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_config_requests WHERE operation_id=? AND kind='grant'").get(o.id).n,0);
  const accepted=await ok(await x.config('operations/grant',body));assert.ok(accepted.grant);
});

test('R4c-2 runtime grant commit rechecks cancellation membership effect expiry and credential revocation',async t=>{
  for(const change of ['cancel','membership','deadline','credential']) {
    const x=await setup(t),o=await x.ready({stage:'admit',duration:60000}),body=x.grantBody(o);
    x.db.beforeBatch=()=>{
      if(change==='cancel')x.db.sqlite.prepare("UPDATE support_cases SET state='closed' WHERE tenant_id=? AND case_id=?").run(x.s.tenant,x.caseId);
      if(change==='membership')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.admin.subject);
      if(change==='deadline')x.advance(61000);
      if(change==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked' WHERE tenant_id=? AND key_id=?").run(x.s.tenant,x.identity.key_id);
    };
    await denied(await x.config('operations/grant',body));assert.equal(x.row(o.id).grant_id,null,change);
  }
});

test('R4c-2 runtime configuration and R4a diagnostic proposals share the same unresolved device slot',async t=>{
  const x=await setup(t);await x.oldPropose();await assert.rejects(x.propose(),rejected(409,'SUPPORT_CONFIG_CONFLICT'));assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,0);
  const y=await setup(t),o=await y.propose();await assert.rejects(y.oldPropose(),rejected(409));await y.revoke(o);await y.oldPropose();assert.equal(y.row(o.id).state,'canceled');assert.equal(y.row(o.id).slot_held,0);
});

test('R4c-2 runtime canceled operations retain the twenty-operation case quota and read stays bounded',async t=>{
  const x=await setup(t,{self:true});
  for(let i=0;i<20;i++){const o=await x.propose();await x.revoke(o);}
  await assert.rejects(x.propose(),rejected(409,'SUPPORT_CONFIG_CONFLICT'));assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,20);
  const read=await x.adminCall('read',{case_id:x.caseId,device_id:x.identity.device_id});assert.equal(read.data.operations.length,20);assert.ok(read.data.operations.every(o=>o.operation.state==='canceled'));
});

test('R4c-2 runtime restoration received first keeps its terminal state when the old apply report arrives after a new proposal',async t=>{
  const x=await setup(t),o=await x.ready();x.advance(10);const apply=await x.report(o,'applied'),restored=await x.report(o,'restored');
  const first=await ok(await x.config('operations/report',restored));assert.equal(first.operation.state,'restored');assert.equal(first.operation.slot_held,false);
  const next=await x.propose(),late=await ok(await x.config('operations/report',apply));assert.equal(late.disposition,'history');assert.equal(late.operation.state,'restored');assert.equal(x.row(next.id).slot_held,1);
  same(await ok(await x.config('operations/report',restored)),first);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_reports WHERE operation_id=?').get(o.id).n,2);
});

test('R4c-2 runtime incompatible facts at one sequence set a durable integrity hold without replacing the accepted report',async t=>{
  const x=await setup(t),o=await x.ready();x.advance(10);const original=await x.report(o,'applied');await ok(await x.config('operations/report',original));
  const changed=await x.report(o,'applied');changed.apply.applied_revision=9;changed.revision=9;
  const error=await denied(await x.config('operations/report',changed),409);assert.equal(error.code,'SUPPORT_CONFIG_INTEGRITY_HOLD');assert.equal(x.row(o.id).forward_report_id,original.report_id);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_integrity_holds').get().n,1);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_reports').get().n,1);
  const status=await ok(await x.config('operations/status',x.status(o)));assert.equal(status.operation.integrity_hold,true);assert.equal(status.operation.slot_held,true);
});

test('R4c-2 runtime definite prewrite failure and restore conflict require the matching durable terminal writer receipt',async t=>{
  for(const state of ['failed','restore_conflict']) {
    const x=await setup(t),o=await x.ready();x.advance(10);const report=await x.report(o,state),missing={...report,terminal_receipt:null};
    await denied(await x.config('operations/report',missing),400);assert.equal(x.row(o.id).slot_held,1);
    const ack=await ok(await x.config('operations/report',report));assert.equal(ack.operation.state,state);assert.equal(ack.operation.slot_held,false);assert.notEqual(ack.operation.state,'restored');
  }
});

test('R4c-2 runtime unknown apply and restore remain unresolved and cannot advance back to an earlier execution phase',async t=>{
  for(const [state,backwards] of [['unknown','applying'],['restore_unknown','restore_pending']]) {
    const x=await setup(t),o=await x.ready();x.advance(10);const report=await x.report(o,state);await ok(await x.config('operations/report',report));assert.equal(x.row(o.id).slot_held,1);
    const changed=await x.report(o,backwards,{sequence:report.sequence+1});await denied(await x.config('operations/report',changed),409);assert.equal(x.row(o.id).state,state);assert.equal(x.row(o.id).slot_held,1);
  }
});

test('R4c-2 runtime a canceled pregrant receipt remains queryable as metadata and cannot become a grant',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'});const before=await ok(await x.config('operations/status',x.status(o)));assert.equal(before.report,null);assert.equal(before.operation.state,'locally_admitted');
  await x.close();x.env.SUPPORT_CONFIG_ENABLED='false';const after=await ok(await x.config('operations/status',x.status(o)));assert.equal(after.operation.state,'canceled');assert.equal(after.operation.state_revision,0);assert.equal(after.report,null);assert.equal(after.operation.slot_held,false);
  await denied(await x.config('operations/grant',x.grantBody(o)));await denied(await x.config('operations/status',{...x.status(o),receipt_id:uuid()}));assert.equal(x.row(o.id).grant_id,null);
});

test('R4c-2 runtime flags policy and consent expiry do not erase consumed metadata after a key rotated through ingest',async t=>{
  // The case closes before rotation: the rotation advances the device epoch, after which the old case can no longer be operated through the normal API.
  const x=await setup(t),o=await x.ready();await x.close();
  const ingest=createIngest(()=>x.now()),old={...x.identity},rotation_id=uuid(),key='b2'.repeat(32);
  const send=async(path,body,identity,options={})=>ingest.fetch(await fleetRequest(path,body,identity,{now:x.now(),...options}),x.env);
  const prepared=await send('/v2/keys/prepare',{rotation_id,key},old);assert.equal(prepared.status,200,JSON.stringify(await prepared.clone().json()));
  const next=(await prepared.json()).key_id;assert.equal((await send('/v2/keys/commit',{rotation_id},{...old,key_id:next},{key})).status,200);
  // The production rotation path never rewrites the enrollment: it keeps the original claim key and only adds the credential lineage and a new device epoch.
  assert.equal(x.db.sqlite.prepare('SELECT key_id FROM enrollments WHERE tenant_id=? AND claim_id=?').get(x.s.tenant,x.claimId).key_id,old.key_id);
  assert.equal(x.db.sqlite.prepare('SELECT previous_key_id FROM device_credentials WHERE tenant_id=? AND key_id=?').get(x.s.tenant,next).previous_key_id,old.key_id);
  assert.equal(x.db.sqlite.prepare('SELECT policy_epoch FROM devices WHERE tenant_id=? AND device_id=?').get(x.s.tenant,old.device_id).policy_epoch,2);
  x.env.SUPPORT_ENABLED='false';x.env.SUPPORT_CONFIG_ENABLED='false';delete x.env.SUPPORT_CONFIG_PRIVATE_KEY;
  x.env.SUPPORT_CONFIG_POLICY=canonical({...x.policy,policy_revision:2,registrations:[],device_registrations:[]});
  x.db.sqlite.prepare('UPDATE tenant_contracts SET consent_expires_at=? WHERE tenant_id=?').run(NOW+1,x.s.tenant);x.advance(31000);
  x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked',ciphertext='SYNTHETIC_RETIRED' WHERE tenant_id=? AND key_id=?").run(x.s.tenant,old.key_id);
  x.identity.key_id=next;const call=(path,body)=>x.config(path,body,{key});
  const applied=await x.report(o,'applied'),ack=await ok(await call('operations/report',applied));assert.equal(ack.operation.state,'applied');assert.equal(ack.operation.slot_held,true);
  await denied(await call('requests/poll',{schema_version:'sdc.support.config-poll.v1',poll_id:uuid(),case_id:x.caseId}),403);
  const restored=await x.report(o,'restored');await ok(await call('operations/report',restored));const saved=x.row(o.id);assert.equal(saved.slot_held,0);
  x.db.sqlite.prepare('UPDATE device_credentials SET previous_key_id=NULL WHERE tenant_id=? AND key_id=?').run(x.s.tenant,next);await denied(await call('operations/status',x.status(o)),403);
  assert.deepEqual(x.row(o.id),saved);x.db.sqlite.prepare('UPDATE device_credentials SET previous_key_id=? WHERE tenant_id=? AND key_id=?').run(old.key_id,x.s.tenant,next);
  const status=await ok(await call('operations/status',x.status(o)));assert.equal(status.operation.state,'restored');assert.equal(status.operation.slot_held,false);
  x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked' WHERE tenant_id=? AND key_id=?").run(x.s.tenant,next);await denied(await call('operations/status',x.status(o)),403);
});

test('R4c-2 runtime the existing support broker and admin mutation delegate configuration routes, keeping metadata while support is off',async t=>{
  const x=await setup(t),o=await x.ready(),viaSupport=async body=>x.oldBroker.fetch(await fleetRequest('/v2/support/configurations/operations/status',body,x.identity,{now:x.now(),host:'support.invalid'}),x.env);
  const delegated=await ok(await viaSupport(x.status(o))),direct=await ok(await x.config('operations/status',x.status(o)));same(delegated.operation,direct.operation);same(delegated.report,direct.report);
  const read={case_id:x.caseId,device_id:x.identity.device_id};same((await x.mutate('configurations/operations/read',read)).data,(await x.adminCall('read',read)).data);
  x.env.SUPPORT_ENABLED='false';const off=await ok(await viaSupport(x.status(o)));assert.equal(off.operation.state,'grant_consumed');
  const proposal={proposal_id:uuid(),operation_id:uuid(),case_id:x.caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,excerpt_transfer_id:x.excerpt.transfer_id,config_profile_id:'support-poll',changes:[{key:'poll_interval_seconds',from:60,to:30}],duration_ms:1800000};
  await assert.rejects(x.mutate('configurations/operations/propose',proposal,x.support),rejected(403));assert.equal(x.row(proposal.operation_id),undefined);
});

for(const self of [false,true])test(`R4c-2 runtime ${self?'self':'customer'} Console rejects a BOM and binds the original raw bytes to the proposal ID`,async t=>{
  const x=await setup(t,{self}),jwt=await accessFixture(x.env),controller=createConsole(()=>x.now(),jwt.fetcher),prefix=self?'':'/tenants/'+x.s.tenant+'/'+x.s.installation;
  const consoleEnv={...x.env};for(const name of ['FLEET_KEK','SUPPORT_PRIVATE_KEY','SUPPORT_RESTART_PRIVATE_KEY','SUPPORT_TRANSFER_PRIVATE_KEY','SUPPORT_CONFIG_PRIVATE_KEY'])delete consoleEnv[name];
  const token=await jwt.token({sub:x.support.subject}),csrf=await csrfToken(x.env,{issuer:x.support.issuer,subject:x.support.subject},x.now(),x.s.tenant);
  const post=raw=>controller.fetch(new Request('https://console.invalid'+prefix+'/admin/v1/support/configurations/operations/propose',{method:'POST',headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':token},body:raw}),consoleEnv);
  const count=()=>x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n;
  const body={proposal_id:uuid(),operation_id:uuid(),case_id:x.caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,excerpt_transfer_id:x.excerpt.transfer_id,config_profile_id:'support-poll',changes:[{key:'poll_interval_seconds',from:60,to:30}],duration_ms:1800000,csrf};
  const bom=await post('﻿'+JSON.stringify(body));assert.equal(bom.status,400);assert.equal((await bom.json()).code,'INVALID_JSON');assert.equal(count(),0);
  const first=await post(JSON.stringify(body));assert.equal(first.status,200,JSON.stringify(await first.clone().json()));const saved=await first.json();
  // The request hash is the SHA-256 of the exact bytes received, so an identical replay is the saved result and a whitespace-only change is a conflict.
  assert.equal(x.row(body.operation_id).request_hash,await digest(JSON.stringify(body)));
  const replay=await post(JSON.stringify(body));assert.equal(replay.status,200);same((await replay.json()).intent,saved.intent);
  const spaced=await post(JSON.stringify(body,null,2));assert.equal(spaced.status,409);assert.equal((await spaced.json()).code,'SUPPORT_CONFIG_CONFLICT');assert.equal(count(),1);
  const approval={approval_id:uuid(),operation_id:body.operation_id,intent_hash:await hashConfigIntent(saved.intent)};
  const accepted=await configurationAdminMutation('/admin/v1/support/configurations/operations/approve',approval,consoleEnv,x.s,x.repo,x.admin,uuid(),x.now());
  assert.equal(accepted.data.approval.approval_id,approval.approval_id);assert.equal(x.row(body.operation_id).state,'approved');
});

test('R4c-2 runtime a proposal can use an available excerpt after the signed transfer request window has passed',async t=>{
  const x=await setup(t);x.advance(360000);assert.ok(JSON.parse(x.excerpt.signed_request).expires_at<=x.now());
  const o=await x.propose();assert.equal(o.intent.excerpt_transfer_id,x.excerpt.transfer_id);assert.equal(x.row(o.id).state,'proposed');
});

test('R4c-2 runtime an expired local consent row of another epoch neither caps nor blocks the current epoch grant',async t=>{
  const x=await setup(t),current=x.db.sqlite.prepare('SELECT * FROM support_local_consents WHERE tenant_id=? AND case_id=?').get(x.s.tenant,x.caseId);
  insert(x.db,'support_local_consents',{...current,accept_id:uuid(),local_receipt_id:uuid(),local_consent_epoch:9,created_at:NOW-2000,expires_at:NOW-1000});
  const o=await x.ready();assert.equal(x.row(o.id).grant_id,o.grant.grant_id);assert.ok(o.grant.expires_at>x.now());
});

test('R4c-2 runtime effect expiry is clamped once to the case deadline, never recomputed by later steps, and under one minute is refused',async t=>{
  const deadline=v=>Math.min(v.db.sqlite.prepare('SELECT expires_at FROM support_cases WHERE case_id=?').get(v.caseId).expires_at,v.db.sqlite.prepare('SELECT expires_at FROM support_case_consents WHERE case_id=? AND case_epoch=1').get(v.caseId).expires_at);
  const x=await setup(t);x.advance(600000);const o=await x.propose({duration:1800000});assert.equal(o.intent.effect_expires_at,deadline(x));assert.ok(o.intent.effect_expires_at<x.now()+1800000);
  for(const step of [x.approve,x.preview,x.accept,x.poll,x.admit,x.grant]){x.advance(1000);await step(o);}
  for(const record of [o.approval,o.preview,o.acceptance,o.operation,o.admission,o.grant])assert.equal(record.effect_expires_at,o.intent.effect_expires_at);
  const y=await setup(t);y.advance(deadline(y)-y.now()-30000);
  await assert.rejects(y.propose(),rejected(400,'SUPPORT_INVALID_CONFIG_CONTRACT'));assert.equal(y.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,0);
});

test('R4c-2 runtime grant expiry is capped by the shortest current requester grant, credential and local consent',async t=>{
  for(const [name,shorten] of [
    ['requester support.operate grant',(x,until)=>x.db.sqlite.prepare("UPDATE admin_scope_grants SET expires_at=? WHERE tenant_id=? AND subject=? AND permission='support.operate'").run(until,x.s.tenant,x.support.subject)],
    ['credential',(x,until)=>x.db.sqlite.prepare('UPDATE device_credentials SET expires_at=? WHERE tenant_id=? AND key_id=?').run(until,x.s.tenant,x.identity.key_id)],
    ['local consent',(x,until)=>x.db.sqlite.prepare('UPDATE support_local_consents SET expires_at=? WHERE tenant_id=? AND case_id=?').run(until,x.s.tenant,x.caseId)],
  ]) {
    const x=await setup(t),o=await x.ready({stage:'admit'}),until=x.now()+10000;shorten(x,until);await x.grant(o);assert.equal(o.grant.expires_at,until,name);
  }
});

test('R4c-2 runtime revoking a consumed grant only requests cleanup, keeps the slot and still accepts reports',async t=>{
  const x=await setup(t),o=await x.ready(),revoked=await x.revoke(o);
  assert.deepEqual(pick(revoked.data.operation,['state','slot_held','cleanup_requested']),{state:'grant_consumed',slot_held:true,cleanup_requested:true});
  assert.deepEqual(pick(x.row(o.id),['state','slot_held','cleanup_requested']),{state:'grant_consumed',slot_held:1,cleanup_requested:1});
  x.advance(10);const ack=await ok(await x.config('operations/report',await x.report(o,'applied')));assert.equal(ack.operation.state,'applied');assert.equal(ack.operation.slot_held,true);assert.equal(ack.operation.cleanup_requested,true);
  assert.equal((await ok(await x.config('operations/status',x.status(o)))).operation.cleanup_requested,true);await assert.rejects(x.oldPropose(),rejected(409));
});

test('R4c-2 runtime a realm quarantine landing before the commit closes both a proposal and a grant',async t=>{
  const quarantine=x=>()=>x.db.sqlite.prepare('UPDATE realm_settings SET quarantine=1').run();
  const x=await setup(t);x.db.beforeBatch=quarantine(x);await assert.rejects(x.propose(),e=>[403,409].includes(e.status));assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_operations').get().n,0);
  const y=await setup(t),o=await y.ready({stage:'admit'}),body=y.grantBody(o);y.db.beforeBatch=quarantine(y);
  const closed=await y.config('operations/grant',body);assert.ok([403,409].includes(closed.status),String(closed.status));await denied(closed);assert.equal(y.row(o.id).grant_id,null);
});

test('R4c-2 runtime two different reports racing on one sequence leave one accepted report and a durable integrity hold',async t=>{
  const x=await setup(t),o=await x.ready();x.advance(10);const a=await x.report(o,'applied'),b=await x.report(o,'applied');b.apply.applied_revision=9;b.revision=9;
  const results=await Promise.all([x.config('operations/report',a),x.config('operations/report',b)]);assert.deepEqual(results.map(r=>r.status).sort(),[200,409]);
  assert.equal((await results.find(r=>r.status===409).json()).code,'SUPPORT_CONFIG_INTEGRITY_HOLD');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_reports WHERE operation_id=?').get(o.id).n,1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_config_integrity_holds').get().n,1);assert.equal(x.row(o.id).slot_held,1);
});
test('R4c-2 runtime delegated storage faults emit one bounded fixed observer event without private input',async()=>{
  const events=[],env={...fleetEnv({prepare(){throw new Error('SYNTHETIC_PRIVATE_FAILURE');}}),SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-fault-realm',DIAGNOSTICS_ENABLED:'true'};
  const broker=createSupportBroker(()=>NOW,{observer:async event=>{events.push(event);return true;}});
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()},body={schema_version:'sdc.support.config-status.v1',status_id:crypto.randomUUID(),operation_id:crypto.randomUUID(),payload_hash:'a'.repeat(64),receipt_id:crypto.randomUUID()};
  const request=await fleetRequest('/v2/support/configurations/operations/status',body,identity,{host:'support.invalid'}),r=await broker.fetch(request,env),v=await r.json();
  assert.equal(r.status,503);assert.equal(v.code,'SUPPORT_UNAVAILABLE');assert.equal(events.length,1);
  assert.deepEqual(Object.keys(events[0]).sort(),['bucket_start','code','component','schema_version']);assert.equal(events[0].component,'support');assert.equal(events[0].code,'UNEXPECTED');assert.ok(!JSON.stringify(events).includes('PRIVATE'));
});
