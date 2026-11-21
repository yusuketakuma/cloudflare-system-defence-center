import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, accessFixture } from './support.js';
import { digest } from '../src/security.js';
import { FleetRepository } from '../fleet/repository.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { csrfToken } from '../fleet/access.js';
import { createConsole } from '../fleet/console.js';
import { runRetention, requestTenantStop, quarantineRealm } from '../fleet/retention.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { SUPPORT_CONSENT, canonical, actorRef } from '../fleet/support/contracts.js';
import { verifyRestartEnvelope } from '../fleet/support/restart-signatures.js';
import { RESTART_EXPECTED_FIELDS, validateRestartAcceptance, validateRestartRegistration, validateRestartAuthorization, validateRestartOutcome, hashRestartIntent, hashRestartApproval, hashRestartPayload, hashRestartPreview, hashRestartLocalReceipt } from '../fleet/support/restart-wire.js';

// Every identity, owner witness and result below is synthetic. No owner is restarted.
const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const GEN='11111111111141118111111111111111',NEXT='22222222222242228222222222222222';
const CONTROL='sdc.support.restart-control.v1',VERSION='sdc.support.restart-response.v1';
const pick=(v,keys)=>Object.fromEntries(keys.map(k=>[k,v[k]]));
const clean=v=>{const {request_id,...body}=v;return body;};
const same=(a,b)=>assert.equal(canonical(a),canonical(b));
const b64=v=>Buffer.from(v).toString('base64url');
async function signingFixture(kid,purposes) {
  const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  return {kid,privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),keys:[{kid,spki:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),purposes,not_before:NOW-DAY,expires_at:NOW+10*DAY}]};
}
const keysPromise=Promise.all([signingFixture('synthetic-diagnostic',['operation','execution-grant','consent-preview']),signingFixture('synthetic-restart',['restart-operation','restart-execution-grant','restart-consent-preview'])]);
async function ok(response,status=200) {assert.equal(response.status,status,JSON.stringify(await response.clone().json()));return clean(await response.json());}
async function denied(response) {assert.ok(response.status>=400&&response.status<500,JSON.stringify(await response.clone().json()));const b=await response.json();assert.equal(b.operation,undefined);assert.equal(b.grant,undefined);return b;}

async function setup(t,{self=false,local=true}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const [oldSigning,signing]=await keysPromise;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-restart-realm',
    SUPPORT_SIGNING_KID:oldSigning.kid,SUPPORT_PRIVATE_KEY:oldSigning.privateKey,SUPPORT_PINNED_KEYS:JSON.stringify(oldSigning.keys),
    SUPPORT_RESTART_SIGNING_KID:signing.kid,SUPPORT_RESTART_PRIVATE_KEY:signing.privateKey,SUPPORT_RESTART_PINNED_KEYS:JSON.stringify(signing.keys)};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,10000,100000)');
  const tenant=self?'self':'tenant-a',installation=self?'self':'installation-a',s={tenant,installation,environment:'synthetic'};
  if(!self) {
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);db.sqlite.prepare("INSERT INTO installations VALUES(?,?,'synthetic','Synthetic')").run(tenant,installation);
    db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(tenant);
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,NOW-1,NOW+10*DAY,NOW,NOW);
  }
  const support={issuer:ISSUER,subject:self?'synthetic-owner':'synthetic-support',expiresAt:NOW+10*DAY,csrfExpiresAt:NOW+10*DAY},admin={...support,subject:self?'synthetic-owner':'synthetic-admin'};
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()},claimId=crypto.randomUUID();
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)").run(tenant,identity.device_id,installation,NOW);
  db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)").run(tenant,identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,pending_expires_at,consent_revision,realm_epoch)
    VALUES(?,?,?,'synthetic','Synthetic',?,?,?,'active',?,?,?,?,'sdc-consent-v1',?)`).run(tenant,crypto.randomUUID(),installation,'f'.repeat(64),NOW,NOW+DAY,claimId,identity.device_id,identity.key_id,NOW-1,env.REALM_EPOCH);
  if(!self)for(const who of [support,admin]) {
    db.sqlite.prepare('INSERT INTO admin_memberships VALUES(?,?,?,?,1)').run(tenant,who.issuer,who.subject,who===admin?'tenant_admin':'support_operator');
    for(const permission of ['support.read','support.operate','lifecycle.manage'])db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,1,?,?,?,?)`).run(tenant,crypto.randomUUID(),who.issuer,who.subject,installation,'synthetic',permission==='lifecycle.manage'?'installation':'device',permission==='lifecycle.manage'?null:identity.device_id,permission,env.REALM_EPOCH,NOW-1,NOW+10*DAY,NOW);
  }
  const repo=new FleetRepository(db,()=>now,{tenant,globalLimits:true}),broker=createSupportBroker(()=>now);
  const x={db,env,s,repo,support,admin,identity,claimId,signing,oldSigning,broker,now:()=>now,advance:ms=>{now+=ms;}};
  x.mutate=(path,body,who=admin,options={})=>supportAdminMutation('/admin/v1/support/'+path,body,env,s,repo,who,crypto.randomUUID(),now,options);
  x.send=async(path,body,options={})=>broker.fetch(await fleetRequest('/v2/support/'+path,body,options.identity??identity,{now,host:'support.invalid',...options}),env);
  x.restart=(path,body,options)=>x.send('restarts/'+path,body,options);
  x.row=id=>db.sqlite.prepare('SELECT * FROM support_restart_operations WHERE operation_id=?').get(id);
  x.close=()=>x.mutate('cases/close',{close_id:crypto.randomUUID(),case_id:x.caseId,case_epoch:1,state:'closed',customer_confirmed:false});
  x.caseId=crypto.randomUUID();await x.mutate('cases/open',{case_id:x.caseId,device_id:identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},support);
  await x.mutate('cases/consent',{consent_id:crypto.randomUUID(),case_id:x.caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
  x.baseAccept=async()=>{
    const first=await ok(await x.send('cases/preview',{schema_version:'sdc.support.v1',preview_id:crypto.randomUUID(),case_id:x.caseId}));
    const p=JSON.parse(Buffer.from(first.preview.payload,'base64url').toString('utf8'));
    x.baseReceiptBody={schema_version:'sdc.support.v1',accept_id:crypto.randomUUID(),preview_id:p.preview_id,consent_binding_hash:p.consent_binding_hash,local_consent_epoch:1,local_receipt_id:crypto.randomUUID()};
    await ok(await x.send('cases/accept',x.baseReceiptBody));
  };
  if(local)await x.baseAccept();
  x.preflight=(changes={})=>({schema_version:'sdc.support.restart-preflight.v1',product:'hermes-mcs',...s,tenant:s.tenant,installation:s.installation,device_id:identity.device_id,case_id:x.caseId,service_id:'mcs.standalone',runtime_generation:GEN,started_at:NOW-60000,observed_at:now,owner_alive:true,update_in_progress:false,command_intake_in_progress:false,restarting:false,...changes});
  // Expected authority comes from the enrolled fixture, never from a signed response.
  x.expected={audience:env.AUDIENCE,...s,device_id:identity.device_id,case_id:x.caseId,claim_id:claimId,key_id:identity.key_id,realm_epoch:env.REALM_EPOCH,policy_epoch:1,device_epoch:1,case_epoch:1,local_consent_epoch:1,service_revision:1,params:{service_id:'mcs.standalone',expected_runtime_generation:GEN,effects_profile:'mcs.standalone.restart.v1'}};
  x.register=async(causal=true)=>{x.registrationBody={registration_id:crypto.randomUUID(),case_id:x.caseId,device_id:identity.device_id,service_revision:1,causal_evidence_supported:causal};const r=await x.mutate('restarts/services/register',x.registrationBody);x.registration=r.data.registration;validateRestartRegistration(x.registration,{now});return r;};
  x.inspectionBody=(changes={})=>({schema_version:CONTROL,inspection_id:crypto.randomUUID(),case_id:x.caseId,service_revision:1,local_planning_consent_id:crypto.randomUUID(),preflight:x.preflight(),...changes});
  x.inspect=async()=>{x.inspection=x.inspectionBody();await ok(await x.restart('inspections/report',x.inspection));return x.inspection;};
  x.propose=async()=>{x.proposalBody={operation_id:crypto.randomUUID(),inspection_id:x.inspection.inspection_id};const p=await x.mutate('restarts/operations/propose',x.proposalBody,support);return {operationId:p.data.operation_id};};
  x.approve=async o=>{x.approvalBody={operation_id:o.operationId,approval_id:crypto.randomUUID(),intent_hash:x.row(o.operationId).intent_hash};await x.mutate('restarts/operations/approve',x.approvalBody);return o;};
  x.preview=async o=>{o.previewBody={schema_version:CONTROL,preview_id:crypto.randomUUID(),operation_id:o.operationId};const r=await ok(await x.restart('cases/preview',o.previewBody));o.preview=await verifyRestartEnvelope(r.preview,{purpose:'restart-consent-preview',keys:signing.keys,now,expected:{...x.expected,operation_id:o.operationId,preview_id:o.previewBody.preview_id}});o.registration=r.registration;return o;};
  x.acceptBody=async o=>{
    const p=o.preview,localReceipt={schema_version:'sdc.support.restart-local-change-receipt.v1',...pick(p,['product',...RESTART_EXPECTED_FIELDS,'capability_revision','consent_revision']),operation_id:o.operationId,intent_hash:p.intent_hash,approval_hash:p.approval.approval_hash,change_consent_id:p.change_consent_id,change_binding_hash:p.change_binding_hash,preview_id:p.preview_id,preview_payload_hash:await hashRestartPreview(p),local_change_receipt_id:crypto.randomUUID(),change_accept_id:crypto.randomUUID(),confirmed_at:now,expires_at:Math.min(p.intent.expires_at,p.approval.expires_at),receipt_hash:'0'.repeat(64)};
    localReceipt.receipt_hash=await hashRestartLocalReceipt(localReceipt);o.localReceipt=localReceipt;
    return {schema_version:CONTROL,accept_id:localReceipt.change_accept_id,preview_id:p.preview_id,change_consent_id:p.change_consent_id,change_binding_hash:p.change_binding_hash,local_change_receipt_id:localReceipt.local_change_receipt_id,preview_payload_hash:localReceipt.preview_payload_hash,local_change_receipt_hash:localReceipt.receipt_hash};
  };
  x.accept=async o=>{o.acceptBody=await x.acceptBody(o);o.acceptance=await ok(await x.restart('cases/accept',o.acceptBody));validateRestartAcceptance(o.acceptance,{now});return o;};
  x.pollBody=()=>({schema_version:CONTROL,poll_id:crypto.randomUUID(),case_id:x.caseId});
  x.poll=async o=>{o.pollBody=x.pollBody();const r=await ok(await x.restart('requests/poll',o.pollBody));o.operation=await verifyRestartEnvelope(r.operation,{purpose:'restart-operation',keys:signing.keys,now,expected:{...x.expected,operation_id:o.operationId,local_change_receipt_hash:o.localReceipt.receipt_hash,preview_payload_hash:o.localReceipt.preview_payload_hash}});o.approval=r.approval;o.registration=r.registration;same(r.acceptance,o.acceptance);return o;};
  x.admit=async o=>{o.admitBody={schema_version:CONTROL,admission_id:crypto.randomUUID(),operation_id:o.operationId,payload_hash:o.operation.payload_hash,receipt_id:crypto.randomUUID(),owner_generation:'cd'.repeat(16)};o.admission=pick(o.admitBody,['receipt_id','admission_id','owner_generation']);o.admitAck=await ok(await x.restart('operations/admit',o.admitBody));return o;};
  x.grantBody=o=>({schema_version:CONTROL,grant_request_id:crypto.randomUUID(),operation_id:o.operationId,payload_hash:o.operation.payload_hash,receipt_id:o.admission.receipt_id,admission_id:o.admission.admission_id,preflight:x.preflight()});
  x.grant=async o=>{o.grantBody=x.grantBody(o);o.grantAck=await ok(await x.restart('operations/grant',o.grantBody));o.grant=await verifyRestartEnvelope(o.grantAck.grant,{purpose:'restart-execution-grant',keys:signing.keys,now,expected:{...x.expected,operation_id:o.operationId,...o.admission}});return o;};
  x.authorize=o=>validateRestartAuthorization({operation:o.operation,approval:o.approval,preview:o.preview,localReceipt:o.localReceipt,acceptance:o.acceptance,registration:o.registration,preflight:x.preflight(),expected:x.expected,grant:o.grant??null,admission:o.admission??null,now});
  x.ready=async({causal=true,stage='grant',fractional=false}={})=>{await x.register(causal);await x.inspect();const o=await x.propose();await x.approve(o);await x.preview(o);if(fractional)x.advance(500);await x.accept(o);await x.poll(o);if(stage==='poll')return o;await x.admit(o);if(stage==='admit')return o;await x.grant(o);return o;};
  x.result=(o,changes={})=>{const start=crypto.randomUUID(),launch=crypto.randomUUID();return {schema_version:'sdc.support.restart-result.v1',operation_id:o.operationId,payload_hash:o.operation.payload_hash,receipt_id:o.admission.receipt_id,grant_id:o.grant.grant_id,service_revision:1,params:x.expected.params,generated_at:now,start_receipt_id:start,started_at:now,drain_completed_at:now,old_owner_exit_at:now,handoff_receipt_id:crypto.randomUUID(),handoff_parent_receipt_id:start,successor_runtime_generation:NEXT,supervisor_launch_id:launch,successor_launch_id:launch,ready_observed_at:now,readiness:'ready',error_code:'NONE',...changes};};
  x.report=(o,changes={})=>({schema_version:CONTROL,report_id:crypto.randomUUID(),operation_id:o.operationId,payload_hash:o.operation.payload_hash,receipt_id:o.admission.receipt_id,state_revision:1,state:'unknown',observed_at:now,result:null,...changes});
  x.statusBody=(o,reportId=crypto.randomUUID())=>({schema_version:CONTROL,status_id:crypto.randomUUID(),operation_id:o.operationId,payload_hash:o.operation.payload_hash,receipt_id:o.admission.receipt_id,report_id:reportId});
  x.oldPropose=()=>x.mutate('operations/propose',{operation_id:crypto.randomUUID(),case_id:x.caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'},support);
  return x;
}

for(const self of [false,true])test(`R4b ${self?'self':'customer'} signed individual consent admission and grant bind the complete causal result`,async t=>{
  const x=await setup(t,{self}),o=await x.ready({fractional:true});
  assert.equal(o.acceptance.accepted_at,NOW+500);assert.ok(o.localReceipt.confirmed_at<=o.acceptance.accepted_at);assert.ok(o.acceptance.accepted_at<=o.grant.issued_at);
  assert.ok(o.grant.expires_at-o.grant.issued_at<=30000);await x.authorize(o);
  assert.equal(await hashRestartIntent(o.preview.intent),o.operation.intent_hash);assert.equal(await hashRestartApproval(o.approval),o.operation.approval_hash);assert.equal(await hashRestartPayload(o.operation),o.operation.payload_hash);
  const result=x.result(o);await validateRestartOutcome(result,{operation:o.operation,grant:o.grant,registration:o.registration,admission:o.admission,now:x.now()});
  const report=x.report(o,{state:'succeeded',result}),ack=await ok(await x.restart('operations/report',report));assert.equal(ack.state,'succeeded');assert.equal(ack.state_revision,1);
  const status=await ok(await x.restart('operations/status',x.statusBody(o,report.report_id)));assert.equal(status.schema_version,VERSION);assert.equal(status.operation.state,'succeeded');assert.equal(status.report.body_hash,await digest(JSON.stringify(report)));assert.equal(status.report.state_revision,1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_operations').get().n,0);
  const view=await x.mutate('restarts/operations/read',{case_id:x.caseId,device_id:x.identity.device_id},x.support);assert.equal(view.data.operations[0].state,'succeeded');assert.equal(view.data.operations[0].result,undefined);
});

test('R4b diagnostic consent alone neither publishes nor admits a restart and missing local case acceptance blocks inspection',async t=>{
  const x=await setup(t,{local:false});await x.register();await denied(await x.restart('inspections/report',x.inspectionBody()));
  await x.baseAccept();await x.inspect();const o=await x.propose();
  await assert.rejects(x.mutate('restarts/operations/approve',{operation_id:o.operationId,approval_id:crypto.randomUUID(),intent_hash:x.row(o.operationId).intent_hash},x.support));await x.approve(o);
  const empty=await ok(await x.restart('requests/poll',x.pollBody()));for(const k of ['operation','approval','acceptance','registration'])assert.equal(empty[k],null);
  await denied(await x.restart('operations/admit',{schema_version:CONTROL,operation_id:o.operationId,payload_hash:'a'.repeat(64),admission_id:crypto.randomUUID(),receipt_id:crypto.randomUUID(),owner_generation:'a'.repeat(32)}));
  assert.equal(x.row(o.operationId).grant_id,null);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_restart_acceptances').get().n,0);
});

test('R4b new purpose pins have no diagnostic fallback and Console approval needs no restart private key',async t=>{
  const x=await setup(t);await x.register();await x.inspect();const o=await x.propose(),key=x.env.SUPPORT_RESTART_PRIVATE_KEY;delete x.env.SUPPORT_RESTART_PRIVATE_KEY;await x.approve(o);
  const body={schema_version:CONTROL,preview_id:crypto.randomUUID(),operation_id:o.operationId};assert.equal((await x.restart('cases/preview',body)).status,503);
  x.env.SUPPORT_RESTART_PRIVATE_KEY=key;x.env.SUPPORT_RESTART_PINNED_KEYS=JSON.stringify(x.oldSigning.keys);assert.equal((await x.restart('cases/preview',body)).status,401);
  x.env.SUPPORT_RESTART_PINNED_KEYS=JSON.stringify(x.signing.keys);await x.preview(o);
  await assert.rejects(verifyRestartEnvelope({purpose:'operation',...o.preview},{purpose:'restart-consent-preview',keys:x.oldSigning.keys,now:x.now(),expected:x.expected}));
});

test('R4b strict transport rejects BOM unknown fields oversize Range wrong host and GET before storage',async t=>{
  const x=await setup(t);await x.register();const b=x.inspectionBody(),path='/v2/support/restarts/inspections/report';
  for(const options of [{raw:'\uFEFF'+JSON.stringify(b)},{raw:JSON.stringify({...b,extra:1})},{raw:' '.repeat(16385)+JSON.stringify(b)},{host:'other.invalid'}])await denied(await x.restart('inspections/report',b,options));
  const signed=await fleetRequest(path,b,x.identity,{now:x.now(),host:'support.invalid'}),headers=new Headers(signed.headers);headers.set('range','bytes=0-1');await denied(await x.broker.fetch(new Request(signed,{headers}),x.env));
  await denied(await x.broker.fetch(new Request('https://support.invalid'+path,{method:'GET'}),x.env));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_restart_inspections').get().n,0);
});

test('R4b inspection refuses stale future busy dead and foreign owner witnesses without extending replay freshness',async t=>{
  const x=await setup(t);await x.register();
  for(const changes of [{observed_at:NOW-15001},{observed_at:NOW+1},{owner_alive:false},{update_in_progress:true},{command_intake_in_progress:true},{restarting:true},{tenant:'other'},{case_id:crypto.randomUUID()}])await denied(await x.restart('inspections/report',x.inspectionBody({preflight:x.preflight(changes)})));
  const b=x.inspectionBody(),first=await ok(await x.restart('inspections/report',b));x.advance(20000);same(await ok(await x.restart('inspections/report',b)),first);
  assert.equal((await x.restart('inspections/report',b,{raw:JSON.stringify(b,null,1)})).status,409);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_restart_inspections').get().n,1);
});

test('R4b preview first acceptance expires in five minutes but an accepted exact replay retains its original consent deadline',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'}),original=o.acceptance.expires_at;x.advance(301000);
  same(await ok(await x.restart('cases/accept',o.acceptBody)),o.acceptance);await x.authorize(o);assert.equal(x.row(o.operationId).expires_at,original);
  const y=await setup(t);await y.register();await y.inspect();const p=await y.propose();await y.approve(p);await y.preview(p);const b=await y.acceptBody(p);y.advance(300000);await denied(await y.restart('cases/accept',b));assert.equal(y.row(p.operationId).accept_id,null);
});

test('R4b raw replay conflicts and changed receipt admission owner or grant ID never create a second start',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'});
  same(await ok(await x.restart('operations/admit',o.admitBody)),o.admitAck);
  assert.equal((await x.restart('operations/admit',o.admitBody,{raw:JSON.stringify(o.admitBody,null,1)})).status,409);
  for(const b of [{...o.admitBody,owner_generation:'ab'.repeat(16)},{...o.admitBody,admission_id:crypto.randomUUID(),receipt_id:crypto.randomUUID()}])await denied(await x.restart('operations/admit',b));
  await x.grant(o);same(await ok(await x.restart('operations/grant',o.grantBody)),o.grantAck);
  assert.equal((await x.restart('operations/grant',o.grantBody,{raw:JSON.stringify(o.grantBody,null,1)})).status,409);
  await denied(await x.restart('operations/grant',{...o.grantBody,grant_request_id:crypto.randomUUID()}));assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_restart_requests WHERE kind='grant'").get().n,1);
});

test('R4b current grant replay reconciles the same signed bytes after witness ages and does not renew expiry',async t=>{
  const x=await setup(t),o=await x.ready(),expiry=o.grant.expires_at;x.advance(20000);
  same(await ok(await x.restart('operations/grant',o.grantBody)),o.grantAck);assert.equal(x.row(o.operationId).grant_expires_at,expiry);
  x.advance(10000);await denied(await x.restart('operations/grant',o.grantBody));assert.equal(x.row(o.operationId).grant_expires_at,expiry);
});

test('R4b fresh grant requires the exact ready runtime and fifteen-second freshness both before and at CAS',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'});
  for(const changes of [{runtime_generation:NEXT},{observed_at:x.now()-15001},{observed_at:x.now()+1},{owner_alive:false},{update_in_progress:true},{command_intake_in_progress:true},{restarting:true}])await denied(await x.restart('operations/grant',{...x.grantBody(o),preflight:x.preflight(changes)}));
  const b=x.grantBody(o);x.db.beforeBatch=()=>x.advance(16000);await denied(await x.restart('operations/grant',b));assert.equal(x.row(o.operationId).grant_id,null);
});

test('R4b every current authority can revoke a pending grant at its final commit boundary',async t=>{
  for(const change of ['case','assignee','approver','consent','registry','credential','realm','epoch','policy','deadline','credential_expiry']) {
    const x=await setup(t),o=await x.ready({stage:'admit'}),b=x.grantBody(o);
    x.db.beforeBatch=async()=>{
      if(change==='case')await x.close();
      if(change==='assignee')x.db.sqlite.prepare("UPDATE support_case_assignees SET revoked_at=? WHERE permission='case.operate'").run(x.now());
      if(change==='approver')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.admin.subject);
      if(change==='consent')x.db.sqlite.prepare('UPDATE support_case_consents SET revoked_at=?').run(x.now());
      if(change==='registry')x.db.sqlite.prepare("UPDATE support_restart_registrations SET state='revoked'").run();
      if(change==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
      if(change==='realm')x.db.sqlite.prepare("UPDATE realm_settings SET realm_epoch='synthetic-other-realm'").run();
      if(change==='epoch')x.db.sqlite.prepare('UPDATE devices SET policy_epoch=policy_epoch+1').run();
      if(change==='policy')x.db.sqlite.prepare('UPDATE tenant_contracts SET policy_epoch=policy_epoch+1').run();
      if(change==='deadline')x.advance(1800001);
      if(change==='credential_expiry')x.db.sqlite.prepare('UPDATE device_credentials SET expires_at=?').run(x.now());
    };
    const r=await x.restart('operations/grant',b);assert.notEqual(r.status,200,change);assert.equal((await r.json()).grant,undefined,change);assert.equal(x.row(o.operationId).grant_id,null,change);
  }
});

test('R4b device environment operation receipt and payload scope cannot be substituted',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'});
  for(const changes of [{operation_id:crypto.randomUUID()},{receipt_id:crypto.randomUUID()},{payload_hash:'e'.repeat(64)},{admission_id:crypto.randomUUID()}])await denied(await x.restart('operations/grant',{...x.grantBody(o),...changes}));
  await denied(await x.restart('requests/poll',{...x.pollBody(),case_id:crypto.randomUUID()}));
  await denied(await x.restart('operations/status',x.statusBody(o),{identity:{device_id:crypto.randomUUID(),key_id:x.identity.key_id}}));
  x.env.ENVIRONMENT='other';await denied(await x.restart('operations/status',x.statusBody(o)));assert.equal(x.row(o.operationId).grant_id,null);
});

test('R4b restart and diagnostic operations reserve the same device slot in both directions',async t=>{
  const x=await setup(t);await x.register();await x.inspect();await x.oldPropose();await assert.rejects(x.propose());assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_restart_operations').get().n,0);
  const y=await setup(t),o=await y.ready();await assert.rejects(y.oldPropose());await ok(await y.restart('operations/report',y.report(o)));await assert.rejects(y.propose());await assert.rejects(y.oldPropose());assert.equal(y.row(o.operationId).state,'unknown');
});

test('R4b grant ACK loss converges on one stored grant and audit failure rolls the whole start reservation back',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'});x.db.afterCommit=()=>{throw new Error('SYNTHETIC_ACK_LOSS');};await x.grant(o);
  same(await ok(await x.restart('operations/grant',o.grantBody)),o.grantAck);assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_restart_requests WHERE kind='grant'").get().n,1);
  const y=await setup(t),p=await y.ready({stage:'admit'});y.db.failSQL=/INSERT INTO audit_events/;const r=await y.restart('operations/grant',y.grantBody(p));assert.equal(r.status,503);assert.equal((await r.json()).grant,undefined);assert.equal(y.row(p.operationId).grant_id,null);assert.equal(y.db.sqlite.prepare("SELECT COUNT(*) n FROM support_restart_requests WHERE kind='grant'").get().n,0);
});

test('R4b case cancellation after grant accepts only new unknown metadata while preserving prior report ACKs',async t=>{
  const x=await setup(t),o=await x.ready(),running=x.report(o,{state:'running'}),ack=await ok(await x.restart('operations/report',running));await x.close();
  same(await ok(await x.restart('operations/report',running)),ack);
  for(const body of [x.report(o,{state_revision:2,state:'running'}),x.report(o,{state_revision:2,state:'succeeded',result:x.result(o)}),x.report(o,{state_revision:2,state:'failed',result:x.result(o,{readiness:'not_ready',error_code:'READINESS_FAILED'})}),x.report(o,{state_revision:2,result:x.result(o,{readiness:'unknown',error_code:'RESULT_UNKNOWN'})})])await denied(await x.restart('operations/report',body));
  const unknown=x.report(o,{state_revision:2});await ok(await x.restart('operations/report',unknown));const s=await ok(await x.restart('operations/status',x.statusBody(o,running.report_id)));assert.equal(s.operation.state,'unknown');assert.equal(s.operation.state_revision,2);assert.equal(s.report.state,'running');assert.equal(s.report.body_hash,await digest(JSON.stringify(running)));await assert.rejects(x.oldPropose());
});

test('R4b full readiness failure alone terminates failed and partial drain or handoff evidence remains unknown',async t=>{
  const x=await setup(t),o=await x.ready(),partial=x.result(o,{old_owner_exit_at:null,handoff_receipt_id:null,handoff_parent_receipt_id:null,successor_runtime_generation:null,supervisor_launch_id:null,successor_launch_id:null,ready_observed_at:null,readiness:'unknown',error_code:'HANDOFF_UNKNOWN'});
  await denied(await x.restart('operations/report',x.report(o,{state:'failed',result:partial})));assert.equal(x.row(o.operationId).state,'grant_consumed');
  await ok(await x.restart('operations/report',x.report(o,{result:partial})));assert.equal(x.row(o.operationId).state,'unknown');await assert.rejects(x.propose());
  const failed=x.result(o,{readiness:'not_ready',error_code:'READINESS_FAILED'});await ok(await x.restart('operations/report',x.report(o,{state_revision:2,state:'failed',result:failed})));assert.equal(x.row(o.operationId).state,'failed');
  await denied(await x.restart('operations/report',x.report(o,{state_revision:3,state:'running'})));
});

test('R4b causal capability and launch identity prevent success from marker-only or foreign-grant evidence',async t=>{
  const x=await setup(t),o=await x.ready();
  for(const changes of [{grant_id:crypto.randomUUID()},{service_revision:2},{successor_launch_id:crypto.randomUUID()},{supervisor_launch_id:null,successor_launch_id:null}])await denied(await x.restart('operations/report',x.report(o,{state:'succeeded',result:x.result(o,changes)})));
  x.advance(30000);await denied(await x.restart('operations/report',x.report(o,{state:'succeeded',result:x.result(o)})));
  assert.equal(x.row(o.operationId).state,'grant_consumed');
  const y=await setup(t),p=await y.ready({causal:false});await denied(await y.restart('operations/report',y.report(p,{state:'succeeded',result:y.result(p)})));await denied(await y.restart('operations/report',y.report(p,{state:'failed',result:y.result(p,{readiness:'not_ready',error_code:'READINESS_FAILED'})})));await ok(await y.restart('operations/report',y.report(p)));assert.equal(y.row(p.operationId).state,'unknown');
});

test('R4b unknown cannot return to running and a late older terminal observation keeps the larger watermark',async t=>{
  const x=await setup(t),o=await x.ready(),terminal=x.result(o);x.advance(1000);const unknown=x.report(o);await ok(await x.restart('operations/report',unknown));
  await denied(await x.restart('operations/report',x.report(o,{state_revision:2,state:'running'})));await denied(await x.restart('operations/report',x.report(o,{state_revision:1})));
  await ok(await x.restart('operations/report',x.report(o,{state_revision:2,state:'succeeded',observed_at:terminal.generated_at,result:terminal})));assert.equal(x.row(o.operationId).observed_at,unknown.observed_at);assert.equal(x.row(o.operationId).state_revision,2);
});

test('R4b report raw conflict and audit rollback never store unacknowledged success',async t=>{
  const x=await setup(t),o=await x.ready(),b=x.report(o,{state:'succeeded',result:x.result(o)});x.db.failSQL=/INSERT INTO audit_events/;assert.equal((await x.restart('operations/report',b)).status,503);assert.equal(x.row(o.operationId).state,'grant_consumed');assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_restart_results').get().n,0);
  const first=await ok(await x.restart('operations/report',b));same(await ok(await x.restart('operations/report',b)),first);assert.equal((await x.restart('operations/report',b,{raw:JSON.stringify(b,null,1)})).status,409);
});

test('R4b saved pregrant admission status remains metadata-only after close and expiry and rejects invented receipts',async t=>{
  for(const terminal of ['canceled','expired']) {
    const x=await setup(t),o=await x.ready({stage:'admit'}),body=x.statusBody(o);if(terminal==='canceled')await x.close();else{x.advance(1800000);await runRetention(x.env,x.s,x.repo);}
    const r=await ok(await x.restart('operations/status',body));assert.equal(r.operation.state,terminal);assert.equal(r.operation.state_revision,0);assert.equal(r.report,null);assert.equal(r.grant,undefined);assert.equal(r.result,undefined);assert.equal(x.row(o.operationId).grant_id,null);
    for(const change of [{receipt_id:crypto.randomUUID()},{operation_id:crypto.randomUUID()},{payload_hash:'b'.repeat(64)}])await denied(await x.restart('operations/status',{...body,status_id:crypto.randomUUID(),...change}));
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_restart_requests WHERE kind='report'").get().n,0);
  }
  const y=await setup(t),p=await y.ready({stage:'poll'});p.admission={receipt_id:crypto.randomUUID()};await denied(await y.restart('operations/status',y.statusBody(p)));assert.equal(y.row(p.operationId).receipt_id,null);
});

test('R4b receipt status rechecks active key ciphertext realm scope epoch tenant nonce and time around commit',async t=>{
  for(const phase of ['beforeBatch','afterCommit'])for(const change of ['credential','ciphertext','realm','epoch','tenant','claim','scope','nonce','time']) {
    const x=await setup(t),o=await x.ready({stage:'admit'}),nonce=crypto.randomUUID().replaceAll('-','');
    x.db[phase]=()=>{
      if(change==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
      if(change==='ciphertext')x.db.sqlite.prepare("UPDATE device_credentials SET ciphertext='synthetic-swapped'").run();
      if(change==='realm')x.db.sqlite.prepare("UPDATE realm_settings SET realm_epoch='synthetic-restored'").run();
      if(change==='epoch')x.db.sqlite.prepare('UPDATE devices SET policy_epoch=policy_epoch+1').run();
      if(change==='tenant')x.db.sqlite.prepare("UPDATE tenant_contracts SET state='stopping'").run();
      if(change==='claim')x.db.sqlite.prepare("UPDATE enrollments SET state='expired'").run();
      if(change==='scope'){x.db.sqlite.prepare("INSERT INTO installations VALUES(?,'other','other','Synthetic other')").run(x.s.tenant);x.db.sqlite.prepare("UPDATE devices SET installation_id='other',environment='other'").run();}
      if(change==='nonce')x.db.sqlite.prepare("INSERT INTO nonces(tenant_id,device_id,nonce,request_hash,expires_at) VALUES(?,?,?,'synthetic-other',?) ON CONFLICT(tenant_id,device_id,nonce) DO UPDATE SET request_hash=excluded.request_hash").run(x.s.tenant,x.identity.device_id,nonce,NOW+600000);
      if(change==='time')x.advance(301000);
    };
    const r=await x.restart('operations/status',x.statusBody(o),{nonce});assert.notEqual(r.status,200,phase+'/'+change);assert.equal((await r.json()).operation,undefined,phase+'/'+change);
  }
});

test('R4b result retention removes content after seven days while immutable receipt metadata and unknown state remain',async t=>{
  const x=await setup(t),o=await x.ready(),partial=x.result(o,{readiness:'unknown',error_code:'RESULT_UNKNOWN'}),report=x.report(o,{result:partial});await ok(await x.restart('operations/report',report));
  x.advance(7*DAY);await runRetention(x.env,x.s,x.repo);assert.equal(x.db.sqlite.prepare('SELECT result FROM support_restart_results').get().result,null);const s=await ok(await x.restart('operations/status',x.statusBody(o,report.report_id)));assert.equal(s.operation.state,'unknown');assert.equal(s.report.body_hash,await digest(JSON.stringify(report)));assert.equal(s.result,undefined);
  await denied(await x.restart('operations/report',x.report(o,{state_revision:2,state:'succeeded',result:x.result(o)})));assert.equal(x.db.sqlite.prepare('SELECT result FROM support_restart_results').get().result,null);
});

test('R4b tenant stop and realm quarantine cancel only pregrant work and revoke subsequent receipt access',async t=>{
  for(const consumed of [false,true])for(const change of ['tenant','realm']) {
    const x=await setup(t),o=await x.ready({stage:consumed?'grant':'admit'});
    if(change==='tenant')await requestTenantStop({stop_id:crypto.randomUUID(),confirm_tenant:x.s.tenant,reason_code:'CONSENT_WITHDRAWN',return_delete_ref:null,delete_after:null},x.env,x.s,x.repo,x.admin,crypto.randomUUID(),x.now());
    else{const expected=x.env.REALM_EPOCH;x.env.REALM_EPOCH='synthetic-next-realm';await quarantineRealm(x.env,new FleetRepository(x.db,()=>x.now()),{expected_epoch:expected,new_epoch:x.env.REALM_EPOCH,approval_id:crypto.randomUUID()});}
    assert.equal(x.row(o.operationId).state,consumed?'grant_consumed':'canceled');await denied(await x.restart('operations/status',x.statusBody(o)));assert.equal(x.row(o.operationId).grant_id!==null,consumed);
  }
});

test('R4b Console requires Access current membership CSRF Origin and binds admin replay to exact raw bytes',async t=>{
  const x=await setup(t),jwt=await accessFixture(x.env),controller=createConsole(()=>x.now(),jwt.fetcher),prefix='/tenants/'+x.s.tenant+'/'+x.s.installation;
  const post=async(body,{raw,origin='https://console.invalid',csrf=true,subject=x.admin.subject}={})=>{const who={...x.admin,subject},b={...body,...(csrf?{csrf:await csrfToken(x.env,who,x.now(),x.s.tenant)}:{})};return controller.fetch(new Request('https://console.invalid'+prefix+'/admin/v1/support/restarts/services/register',{method:'POST',headers:{'content-type':'application/json',origin,'cf-access-jwt-assertion':await jwt.token({sub:subject})},body:raw??JSON.stringify(b)}),x.env);};
  const body={registration_id:crypto.randomUUID(),case_id:x.caseId,device_id:x.identity.device_id,service_revision:1,causal_evidence_supported:true};
  await denied(await post(body,{csrf:false}));await denied(await post(body,{origin:'https://other.invalid'}));await denied(await post(body,{subject:'synthetic-unassigned'}));
  const full={...body,csrf:await csrfToken(x.env,x.admin,x.now(),x.s.tenant)};await denied(await post(body,{raw:'\uFEFF'+JSON.stringify(full)}));await ok(await post(body),201);await ok(await post(body));assert.equal((await post(body,{raw:JSON.stringify(full,null,1)})).status,409);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_restart_registrations').get().n,1);
});

test('R4b Console shows target effects operation ID and unknown verification without acting on GET',async t=>{
  const x=await setup(t);await x.register();await x.inspect();const o=await x.propose();
  await x.mutate('cases/assign',{assignment_id:crypto.randomUUID(),case_id:x.caseId,case_epoch:1,assignee_ref:await actorRef(x.admin),permissions:['case.read'],enabled:true});
  const jwt=await accessFixture(x.env),controller=createConsole(()=>x.now(),jwt.fetcher),url='https://console.invalid/tenants/'+x.s.tenant+'/'+x.s.installation+'/support/'+x.caseId+'/'+x.identity.device_id;
  const get=()=>controller.fetch(new Request(url,{headers:{'cf-access-jwt-assertion':jwt.jwt}}),x.env);
  // The fixture token's default self principal has no customer membership.
  await denied(await get());const token=await jwt.token({sub:x.admin.subject});const r=await controller.fetch(new Request(url,{headers:{'cf-access-jwt-assertion':token}}),x.env);assert.equal(r.status,200);const html=await r.text();
  for(const text of ['サービスの再起動','mcs.standalone.restart.v1',GEN,o.operationId,'技術検証結果は未取得','最大30秒'])assert.ok(html.includes(text),text);assert.equal(x.row(o.operationId).state,'proposed');assert.equal(x.row(o.operationId).approval_id,null);
  x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.admin.subject);const revoked=await controller.fetch(new Request(url,{headers:{'cf-access-jwt-assertion':token}}),x.env);assert.equal(revoked.status,403);
});

test('R4b service revocation is idempotent cancels only unconsumed work and requires a new monotonic registration',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'}),body={revocation_id:crypto.randomUUID(),case_id:x.caseId,device_id:x.identity.device_id,service_revision:1};
  const first=await x.mutate('restarts/services/revoke',body);assert.equal(first.data.registration.state,'revoked');same((await x.mutate('restarts/services/revoke',body)).data,first.data);assert.equal(x.row(o.operationId).state,'canceled');
  await assert.rejects(x.mutate('restarts/services/revoke',{...body,revocation_id:crypto.randomUUID()}),e=>e.status===409);
  await assert.rejects(x.mutate('restarts/services/register',{...x.registrationBody,registration_id:crypto.randomUUID()}));
  const reg=await x.mutate('restarts/services/register',{...x.registrationBody,registration_id:crypto.randomUUID(),service_revision:2});assert.equal(reg.data.registration.service_revision,2);assert.equal(reg.data.registration.state,'active');
  const status=await ok(await x.restart('operations/status',x.statusBody(o)));assert.equal(status.operation.state,'canceled');assert.equal(status.report,null);
  const y=await setup(t),p=await y.ready();await y.mutate('restarts/services/revoke',{revocation_id:crypto.randomUUID(),case_id:y.caseId,device_id:y.identity.device_id,service_revision:1});assert.equal(y.row(p.operationId).state,'grant_consumed');await denied(await y.restart('operations/grant',p.grantBody));await ok(await y.restart('operations/report',y.report(p)));assert.equal(y.row(p.operationId).state,'unknown');
});

test('R4b every Console mutation keeps its original raw request hash including CSRF and whitespace',async t=>{
  const x=await setup(t),jwt=await accessFixture(x.env),controller=createConsole(()=>x.now(),jwt.fetcher),prefix='https://console.invalid/tenants/'+x.s.tenant+'/'+x.s.installation+'/admin/v1/support/restarts/';
  const post=async(path,body,who,pretty=false)=>controller.fetch(new Request(prefix+path,{method:'POST',headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':await jwt.token({sub:who.subject})},body:JSON.stringify({...body,csrf:await csrfToken(x.env,who,x.now(),x.s.tenant)},null,pretty?1:undefined)}),x.env);
  const register={registration_id:crypto.randomUUID(),case_id:x.caseId,device_id:x.identity.device_id,service_revision:1,causal_evidence_supported:true};
  await ok(await post('services/register',register,x.admin),201);assert.equal((await post('services/register',register,x.admin,true)).status,409);await x.inspect();
  const propose={operation_id:crypto.randomUUID(),inspection_id:x.inspection.inspection_id};await ok(await post('operations/propose',propose,x.support),201);assert.equal((await post('operations/propose',propose,x.support,true)).status,409);
  const approve={operation_id:propose.operation_id,approval_id:crypto.randomUUID(),intent_hash:x.row(propose.operation_id).intent_hash};await ok(await post('operations/approve',approve,x.admin));assert.equal((await post('operations/approve',approve,x.admin,true)).status,409);
  const revoke={revocation_id:crypto.randomUUID(),case_id:x.caseId,device_id:x.identity.device_id,service_revision:1};await ok(await post('services/revoke',revoke,x.admin));assert.equal((await post('services/revoke',revoke,x.admin,true)).status,409);
});

test('R4b cancellation before preview or operation publication commits exposes no new signed authority',async t=>{
  for(const phase of ['preview','poll']) {
    const x=await setup(t);await x.register();await x.inspect();const o=await x.propose();await x.approve(o);
    if(phase==='poll'){await x.preview(o);await x.accept(o);}
    x.db.beforeBatch=()=>x.close();
    const r=phase==='preview'?await x.restart('cases/preview',{schema_version:CONTROL,preview_id:crypto.randomUUID(),operation_id:o.operationId}):await x.restart('requests/poll',x.pollBody());
    assert.notEqual(r.status,200,phase);const b=await r.json();assert.equal(b.preview,undefined);assert.equal(b.operation,undefined);assert.equal(x.row(o.operationId).state,'canceled');assert.equal(x.row(o.operationId).envelope,null);
  }
});

test('R4b concurrent identical grant requests share the first committed envelope and one consumption receipt',async t=>{
  const x=await setup(t),o=await x.ready({stage:'admit'}),b=x.grantBody(o);let competing;
  x.db.beforeBatch=async()=>{competing=await x.restart('operations/grant',b);};
  const first=await ok(await x.restart('operations/grant',b)),second=await ok(competing);same(first,second);assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_restart_requests WHERE kind='grant'").get().n,1);assert.equal(x.row(o.operationId).state,'grant_consumed');
});

test('R4b concurrent poll publication preserves the first envelope and classifies a different request conflict',async t=>{
  for(const identical of [false,true]) {
    const x=await setup(t);await x.register();await x.inspect();const o=await x.propose();await x.approve(o);await x.preview(o);await x.accept(o);
    const outerBody=x.pollBody(),innerBody=identical?outerBody:x.pollBody();let competing;
    x.db.beforeBatch=async()=>{competing=await x.restart('requests/poll',innerBody);};
    const outer=await x.restart('requests/poll',outerBody),first=await ok(competing);
    if(identical)same(await ok(outer),first);
    else {assert.equal(outer.status,409);assert.equal((await outer.json()).operation,undefined);same(await ok(await x.restart('requests/poll',outerBody)),first);}
    same(await ok(await x.restart('requests/poll',innerBody)),first);same(JSON.parse(x.row(o.operationId).envelope),first.operation);
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_restart_requests WHERE kind='poll'").get().n,identical?1:2);
  }
});

const registrationReadBody=(x,changes={})=>({schema_version:'sdc.support.restart-registration-read.v1',case_id:x.caseId,local_receipt_id:x.baseReceiptBody?.local_receipt_id??crypto.randomUUID(),...changes});
const registrationRead=(x,body=registrationReadBody(x),options)=>x.restart('services/read',body,options);
const registrationUsage=x=>x.db.sqlite.prepare('SELECT count FROM admission_usage WHERE tenant_id=? AND resource=? AND bucket=?').get(x.s.tenant,'restart-registration:'+x.identity.device_id,new Date(x.now()).toISOString().slice(0,10))?.count??0;
const heartbeatUsage=x=>x.db.sqlite.prepare("SELECT tenant_id,resource,bucket,count FROM admission_usage WHERE resource NOT LIKE 'restart-registration:%' ORDER BY tenant_id,resource,bucket").all();
const emptyRestartWork=x=>{
  for(const table of ['support_operations','support_restart_inspections','support_restart_operations','support_restart_previews','support_restart_acceptances','support_restart_requests','support_restart_results'])assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM '+table).get().n,0,table);
};

for(const self of [false,true])test(`R4b registration read ${self?'self':'customer'} returns only the current scoped DTO before inspection without signing keys`,async t=>{
  const x=await setup(t,{self});await x.register();const before=heartbeatUsage(x),b=registrationReadBody(x);
  for(const name of ['SUPPORT_PRIVATE_KEY','SUPPORT_SIGNING_KID','SUPPORT_PINNED_KEYS','SUPPORT_RESTART_PRIVATE_KEY','SUPPORT_RESTART_SIGNING_KID','SUPPORT_RESTART_PINNED_KEYS'])delete x.env[name];
  const response=await registrationRead(x,b);assert.equal(response.headers.get('cache-control'),'no-store');assert.equal(response.status,200,JSON.stringify(await response.clone().json()));
  const raw=await response.json();assert.deepEqual(Object.keys(raw).sort(),['schema_version','case_id','local_receipt_id','registration','request_id'].sort());assert.match(raw.request_id,/^[0-9a-f-]{36}$/);
  const result=clean(raw);same(pick(result,['schema_version','case_id','local_receipt_id']),{schema_version:'sdc.support.restart-registration-response.v1',case_id:x.caseId,local_receipt_id:b.local_receipt_id});same(result.registration,x.registration);validateRestartRegistration(result.registration,{now:x.now()});
  assert.equal(result.registration.case_epoch,undefined);assert.equal(result.registration.local_consent_epoch,undefined);assert.equal(result.registration.key_id,undefined);assert.equal(result.preview,undefined);assert.equal(result.grant,undefined);
  assert.equal(registrationUsage(x),1);same(heartbeatUsage(x),before);emptyRestartWork(x);
});

test('R4b registration read non-one revision binds independent case identity and local target before the signed preview',async t=>{
  const x=await setup(t);await x.register();await x.mutate('restarts/services/revoke',{revocation_id:crypto.randomUUID(),case_id:x.caseId,device_id:x.identity.device_id,service_revision:1});
  await x.mutate('restarts/services/register',{...x.registrationBody,registration_id:crypto.randomUUID(),service_revision:2});
  const result=await ok(await registrationRead(x));assert.equal(result.registration.service_revision,2);emptyRestartWork(x);
  // Case identity/epochs remain the independently established case fixture. Only the registered revision comes from this authenticated read; runtime generation stays local.
  const savedCase=structuredClone(x.expected);x.expected={...savedCase,service_revision:result.registration.service_revision};
  x.inspection=x.inspectionBody({service_revision:result.registration.service_revision});const inspected=await ok(await x.restart('inspections/report',x.inspection));same(inspected.registration,result.registration);
  const o=await x.propose();await x.approve(o);await x.preview(o);assert.equal(o.preview.service_revision,2);assert.equal(o.preview.intent.service_revision,2);same(pick(o.preview,RESTART_EXPECTED_FIELDS),x.expected);
  await x.accept(o);await x.poll(o);await x.admit(o);await x.grant(o);await x.authorize(o);assert.equal(o.grant.service_revision,2);assert.equal(o.grant.params.expected_runtime_generation,GEN);assert.equal(savedCase.case_epoch,x.expected.case_epoch);assert.equal(savedCase.key_id,x.expected.key_id);
});

test('R4b registration read rejects missing unknown and wrong-case local receipts without existence disclosure',async t=>{
  const x=await setup(t,{local:false});await x.register();const missing=await denied(await registrationRead(x));assert.equal(registrationUsage(x),0);
  await x.baseAccept();const a=registrationReadBody(x),unknown=[];
  for(const body of [{...a,local_receipt_id:crypto.randomUUID()},{...a,case_id:crypto.randomUUID()}])unknown.push(await denied(await registrationRead(x,body)));
  const secondCase=crypto.randomUUID();await x.mutate('cases/open',{case_id:secondCase,device_id:x.identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},x.support);
  await x.mutate('cases/consent',{consent_id:crypto.randomUUID(),case_id:secondCase,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
  const firstCase=x.caseId;x.caseId=secondCase;await x.baseAccept();const b=registrationReadBody(x);x.caseId=firstCase;
  unknown.push(await denied(await registrationRead(x,{...a,local_receipt_id:b.local_receipt_id})));unknown.push(await denied(await registrationRead(x,{...b,local_receipt_id:a.local_receipt_id})));
  for(const error of [missing,...unknown]){assert.equal(error.code,'SCOPE_DENIED');assert.deepEqual(Object.keys(error).sort(),['code','request_id']);}
  assert.equal(registrationUsage(x),0);emptyRestartWork(x);
});

test('R4b registration read refuses missing revoked and expired service registration without producing work',async t=>{
  const x=await setup(t);const absent=await denied(await registrationRead(x));await x.register();const body=registrationReadBody(x),first=await ok(await registrationRead(x,body));assert.equal(first.registration.state,'active');
  await x.mutate('restarts/services/revoke',{revocation_id:crypto.randomUUID(),case_id:x.caseId,device_id:x.identity.device_id,service_revision:1});const revoked=await denied(await registrationRead(x,body));assert.equal(revoked.code,absent.code);assert.equal(registrationUsage(x),1);emptyRestartWork(x);
  const y=await setup(t);await y.register();y.advance(1800000);await denied(await registrationRead(y));assert.equal(registrationUsage(y),0);emptyRestartWork(y);
});

test('R4b registration read rechecks current case registration revision expiry key claim realm epoch tenant and receipt in the final CAS',async t=>{
  for(const change of ['case','registration','revision','registration_expiry','expiry','key','credential','claim','realm','epoch','tenant','receipt','receipt_key','receipt_claim','receipt_expiry','assignee','approver']) {
    const x=await setup(t);await x.register();
    if(change==='registration_expiry') {
      x.advance(1740000);x.caseId=crypto.randomUUID();
      await x.mutate('cases/open',{case_id:x.caseId,device_id:x.identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},x.support);
      await x.mutate('cases/consent',{consent_id:crypto.randomUUID(),case_id:x.caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
      await x.baseAccept();
    }
    const body=registrationReadBody(x);
    x.db.beforeBatch=async()=>{
      if(change==='case')await x.close();
      if(change==='registration')await x.mutate('restarts/services/revoke',{revocation_id:crypto.randomUUID(),case_id:x.caseId,device_id:x.identity.device_id,service_revision:1});
      if(change==='revision'){await x.mutate('restarts/services/revoke',{revocation_id:crypto.randomUUID(),case_id:x.caseId,device_id:x.identity.device_id,service_revision:1});await x.mutate('restarts/services/register',{...x.registrationBody,registration_id:crypto.randomUUID(),service_revision:2});}
      if(change==='registration_expiry')x.advance(60000);
      if(change==='expiry')x.advance(1800000);
      if(change==='key')x.db.sqlite.prepare("UPDATE device_credentials SET ciphertext='synthetic-swapped-ciphertext'").run();
      if(change==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
      if(change==='claim')x.db.sqlite.prepare("UPDATE enrollments SET state='expired'").run();
      if(change==='realm')x.db.sqlite.prepare("UPDATE realm_settings SET realm_epoch='synthetic-other-realm'").run();
      if(change==='epoch')x.db.sqlite.prepare('UPDATE devices SET policy_epoch=policy_epoch+1').run();
      if(change==='tenant')x.db.sqlite.prepare("UPDATE tenant_contracts SET state='stopping'").run();
      if(change==='receipt')x.db.sqlite.prepare('UPDATE support_local_consents SET local_receipt_id=? WHERE local_receipt_id=?').run(crypto.randomUUID(),body.local_receipt_id);
      if(change==='receipt_key')x.db.sqlite.prepare('UPDATE support_local_consents SET key_id=? WHERE local_receipt_id=?').run(crypto.randomUUID(),body.local_receipt_id);
      if(change==='receipt_claim')x.db.sqlite.prepare('UPDATE support_local_consents SET claim_id=? WHERE local_receipt_id=?').run(crypto.randomUUID(),body.local_receipt_id);
      if(change==='receipt_expiry'){x.db.sqlite.prepare('UPDATE support_local_consents SET expires_at=? WHERE local_receipt_id=?').run(x.now()+1,body.local_receipt_id);x.advance(1000);}
      if(change==='assignee')x.db.sqlite.prepare("UPDATE support_case_assignees SET revoked_at=? WHERE permission='case.operate'").run(x.now());
      if(change==='approver')x.db.sqlite.prepare('UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND subject=?').run(x.s.tenant,x.admin.subject);
    };
    const response=await registrationRead(x,body);assert.ok(response.status>=400&&response.status<500,change+': '+JSON.stringify(await response.clone().json()));const error=await response.json();assert.equal(error.registration,undefined,change);assert.equal(error.local_receipt_id,undefined,change);assert.equal(registrationUsage(x),0,change);emptyRestartWork(x);
  }
});

test('R4b registration read preserves immutable registration times and causal capability across concurrent mutation attempts',async t=>{
  const x=await setup(t);await x.register();
  x.db.beforeBatch=async()=>{
    for(const mutation of ['expires_at=expires_at-1000','not_before=not_before-1000','causal_evidence_supported=0'])
      assert.throws(()=>x.db.sqlite.prepare('UPDATE support_restart_registrations SET '+mutation).run(),/SUPPORT_RESTART_IMMUTABLE/);
  };
  const result=await ok(await registrationRead(x));same(result.registration,x.registration);assert.equal(registrationUsage(x),1);emptyRestartWork(x);
});

test('R4b registration read rejects scope injection old control schema BOM duplicate keys oversize and non-POST requests',async t=>{
  const x=await setup(t);await x.register();const b=registrationReadBody(x),path='/v2/support/restarts/services/read';
  const {local_receipt_id,...withoutReceipt}=b;
  for(const body of [{...b,environment:'other'},{...b,device_id:crypto.randomUUID()},{...b,service_revision:1},{...b,schema_version:CONTROL},withoutReceipt,{...b,local_receipt_id:null}])assert.equal((await registrationRead(x,body)).status,400);
  for(const raw of ['\uFEFF'+JSON.stringify(b),JSON.stringify(b).replace('"case_id":','"case_id":"'+b.case_id+'","case_id":'),' '.repeat(16385)+JSON.stringify(b)])await denied(await registrationRead(x,b,{raw}));
  const signed=await fleetRequest(path,b,x.identity,{now:x.now(),host:'support.invalid'}),headers=new Headers(signed.headers);headers.set('range','bytes=0-1');assert.equal((await x.broker.fetch(new Request(signed,{headers}),x.env)).status,400);
  for(const method of ['GET','HEAD'])assert.equal((await x.broker.fetch(new Request('https://support.invalid'+path,{method}),x.env)).status,400);
  assert.equal(registrationUsage(x),0);emptyRestartWork(x);
});

test('R4b registration read consumes a separate sixty-read UTC-day budget including a competing sixty-first request',async t=>{
  const x=await setup(t);await x.register();const b=registrationReadBody(x),day=new Date(x.now()).toISOString().slice(0,10),resource='restart-registration:'+x.identity.device_id;
  x.db.sqlite.prepare('INSERT INTO admission_usage VALUES(?,?,?,7)').run(x.s.tenant,'fleet',day);x.db.sqlite.prepare('INSERT INTO admission_usage VALUES(?,?,?,9)').run(x.s.tenant,x.identity.device_id,day);
  const before=heartbeatUsage(x),beforeAudits=x.db.sqlite.prepare('SELECT COUNT(*) n FROM audit_events').get().n,beforeGlobal=x.db.sqlite.prepare('SELECT * FROM global_admission_usage ORDER BY bucket').all();
  for(let i=0;i<59;i++)await ok(await registrationRead(x,b));assert.equal(registrationUsage(x),59);
  let competing;x.db.beforeBatch=async()=>{competing=await registrationRead(x,b);};const outer=await registrationRead(x,b);await ok(competing);assert.equal(outer.status,409);assert.equal((await outer.json()).registration,undefined);
  assert.equal((await registrationRead(x,b)).status,409);assert.equal(registrationUsage(x),60);same(x.db.sqlite.prepare('SELECT resource,bucket,count FROM admission_usage WHERE resource=?').all(resource),[{resource,bucket:day,count:60}]);
  same(heartbeatUsage(x),before);same(x.db.sqlite.prepare('SELECT * FROM global_admission_usage ORDER BY bucket').all(),beforeGlobal);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM audit_events').get().n-beforeAudits,60);emptyRestartWork(x);
});

test('R4b registration read audit failure rolls back its counter nonce and commit without exposing registration',async t=>{
  const x=await setup(t);await x.register();const b=registrationReadBody(x),nonce=crypto.randomUUID().replaceAll('-',''),before={audit:x.db.sqlite.prepare('SELECT COUNT(*) n FROM audit_events').get().n,commit:x.db.sqlite.prepare('SELECT COUNT(*) n FROM request_commits').get().n,heartbeat:heartbeatUsage(x)};
  x.db.failSQL=/INSERT INTO audit_events/;const failed=await registrationRead(x,b,{nonce});assert.equal(failed.status,503);assert.equal((await failed.json()).registration,undefined);assert.equal(registrationUsage(x),0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM nonces WHERE nonce=?').get(nonce).n,0);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM audit_events').get().n,before.audit);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM request_commits').get().n,before.commit);same(heartbeatUsage(x),before.heartbeat);emptyRestartWork(x);
  await ok(await registrationRead(x,b));assert.equal(registrationUsage(x),1);
});
