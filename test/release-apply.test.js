import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { createIngest, CONSENT } from '../fleet/ingest.js';
import { csrfToken } from '../fleet/access.js';
import { configureProvisionAuthority } from '../fleet/provision.js';
import { digest } from '../src/security.js';
import { FleetRepository } from '../fleet/repository.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { canonical, SUPPORT_CONSENT } from '../fleet/support/contracts.js';
import { hashReleaseTrust, hashReleaseManifest, hashReleasePreconditions } from '../fleet/releases/contracts.js';
import { configureApplyAuthority } from '../fleet/releases/apply.js';
import { verifyApplyEnvelope } from '../fleet/releases/apply-signatures.js';
import { APPLY_VERSIONS as V, APPLY_PURPOSES, APPLY_EXPECTED_FIELDS, hashApplyPreview, hashApplyLocalReceipt } from '../fleet/releases/apply-wire.js';
import { runRetention, quarantineRealm } from '../fleet/retention.js';

// Self-test tenant only, synthetic rows and public gold release vectors; no product, owner journal or device is exercised.
const DAY=86400000,uuid=()=>crypto.randomUUID(),pick=(v,ks)=>Object.fromEntries(ks.map(k=>[k,v[k]]));
const gold=JSON.parse(readFileSync(new URL('../contracts/releases/signature-vectors.json',import.meta.url),'utf8')),S=gold.scope;
const sql=n=>readFileSync(new URL('../fleet/migrations/'+n,import.meta.url),'utf8');
const clean=v=>{const {request_id,...d}=v;return d;},decode=e=>JSON.parse(Buffer.from(e.payload,'base64url').toString('utf8'));
async function ok(r){assert.equal(r.status,200,JSON.stringify(await r.clone().json()));return clean(await r.json());}
async function refused(r,status,code){assert.equal(r.status,status,JSON.stringify(await r.clone().json()));const v=await r.json();if(code)assert.equal(v.code,code);for(const k of ['grant','preview','operation','intent'])assert.equal(v[k],undefined);return v;}
const rejected=(status,code)=>e=>e.status===status&&(!code||e.code===code);
function insert(db,table,row){const n=Object.keys(row);db.sqlite.prepare(`INSERT INTO ${table}(${n.join(',')}) VALUES(${n.map(()=>'?').join(',')})`).run(...Object.values(row));}
let material;
const signer=()=>material??=(async()=>{
  const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']),b64=v=>Buffer.from(v).toString('base64url');
  return {kid:'synthetic-apply',privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),keys:[{kid:'synthetic-apply',purposes:[...APPLY_PURPOSES],spki:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),not_before:NOW-DAY,expires_at:NOW+10*DAY}]};
})();

async function setup(t,{registered=true,flags=true}={}) {
  const db=fleetDatabase();t.after(()=>db.close());db.sqlite.exec(sql('0018_releases.sql'));db.sqlite.exec(sql('0019_release_apply.sql'));let now=NOW;db.clock=()=>now;
  const pins=await signer(),s={tenant:'self',installation:'self',environment:'synthetic'};
  const env={...fleetEnv(db),SUPPORT_ENABLED:'true',RELEASE_ENABLED:flags?'true':'false',RELEASE_APPLY_ENABLED:flags?'true':'false',REALM_EPOCH:'synthetic-apply-realm',SUPPORT_HOST:'support.invalid',
    RELEASE_APPLY_SIGNING_KID:pins.kid,RELEASE_APPLY_PRIVATE_KEY:pins.privateKey,RELEASE_APPLY_PINNED_KEYS:canonical(pins.keys)};
  // Base R4a case consent keys (the plan report entry reuses the R4a consent preview).
  const base=await (async()=>{const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']),b64=v=>Buffer.from(v).toString('base64url');
    return {kid:'synthetic-case',privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),keys:[{kid:'synthetic-case',purposes:['operation','execution-grant','consent-preview'],spki:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),not_before:NOW-DAY,expires_at:NOW+10*DAY}]};})();
  Object.assign(env,{SUPPORT_SIGNING_KID:base.kid,SUPPORT_PRIVATE_KEY:base.privateKey,SUPPORT_PINNED_KEYS:canonical(base.keys)});
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  const owner={issuer:'https://synthetic.cloudflareaccess.com',subject:'synthetic-owner',expiresAt:NOW+10*DAY,csrfExpiresAt:NOW+10*DAY};
  const identity={device_id:uuid(),key_id:uuid()},claimId=uuid(),enrollmentId=uuid();
  insert(db,'devices',{tenant_id:'self',device_id:identity.device_id,installation_id:'self',environment:'synthetic',alias:'Synthetic release device',state:'active',created_at:NOW});
  insert(db,'device_credentials',{tenant_id:'self',device_id:identity.device_id,key_id:identity.key_id,generation:1,status:'active',ciphertext:await encryptKey(env,s,identity.device_id,identity.key_id,KEY),kek_id:env.KEK_ID,fingerprint:await digest(bytes(KEY)),created_at:NOW,realm_epoch:env.REALM_EPOCH});
  insert(db,'enrollments',{tenant_id:'self',enrollment_id:enrollmentId,installation_id:'self',environment:'synthetic',alias:'Synthetic',token_hash:'f'.repeat(64),issued_at:NOW,token_expires_at:NOW+DAY,state:'active',claim_id:claimId,device_id:identity.device_id,key_id:identity.key_id,pending_expires_at:NOW-1,consent_revision:'sdc-self-monitoring-v1',realm_epoch:env.REALM_EPOCH});
  // Gold Trust v1 -> v2 (rotated) and the signed 'refreshed' attestation, stored as R5a would after verification.
  const v1=gold.trusts.bootstrap,v2=gold.trusts.rotated,d1=await hashReleaseTrust(v1),d2=await hashReleaseTrust(v2),proof=n=>'['+gold.proofs[n].map(canonical).join(',')+']';
  for(const [t,d,n] of [[v1,d1,'bootstrap'],[v2,d2,'rotated']])db.sqlite.prepare('INSERT INTO release_trust_versions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1)').run(S.product,S.trust_domain,S.environment,S.stream_id,t.root_version,d,t.previous_trust_digest,t.metadata_epoch,t.not_before,t.expires_at,canonical(t),proof(n));
  db.sqlite.prepare('INSERT INTO release_trust_current VALUES(?,?,?,?,1,?,1,1)').run(S.product,S.trust_domain,S.environment,S.stream_id,d1);
  db.sqlite.prepare('UPDATE release_trust_current SET root_version=2,trust_digest=?,metadata_epoch=1,updated_at=2').run(d2);
  const a=gold.attestations.refreshed,payload=a.value,key=v2.release_keys[0],manifest=await hashReleaseManifest(payload);
  db.sqlite.prepare('INSERT INTO release_bindings VALUES(?,?,?,?,?,?,?,1)').run(S.product,S.trust_domain,S.environment,S.stream_id,payload.core.code_seq,payload.release_id,payload.metadata_epoch);
  db.sqlite.prepare('INSERT INTO release_attestations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)').run(manifest,d2,S.product,S.trust_domain,S.environment,S.stream_id,payload.core.code_seq,payload.release_id,payload.metadata_epoch,key.kid,payload.issued_at,payload.not_before,payload.expires_at,key.not_before,key.expires_at,canonical(a.envelope));
  const repo=new FleetRepository(db,()=>now,{tenant:'self',globalLimits:true}),broker=createSupportBroker(()=>now);
  const x={db,env,s,repo,owner,identity,claimId,enrollmentId,pins,now:()=>now,advance:ms=>{now+=ms;},d2,v2,manifest,payload};
  x.mutate=(path,body,who=owner,options={})=>supportAdminMutation('/admin/v1/support/'+path,body,env,s,repo,who,uuid(),now,options);
  x.admin=(kind,body,who=owner)=>x.mutate('releases/operations/'+kind,body,who);
  x.adminOk=async(kind,body)=>{const r=await x.admin(kind,body);assert.equal(r.status,200);return r.data;};
  x.call=async(path,body,o={})=>broker.fetch(await fleetRequest(path,body,o.identity??identity,{now,host:'support.invalid'}),env);
  x.device=(path,body)=>x.call('/v2/releases/apply/'+path,{schema_version:V.control,...body});
  x.row=id=>db.sqlite.prepare('SELECT * FROM release_apply_operations WHERE operation_id=?').get(id);
  x.caseId=uuid();await x.mutate('cases/open',{case_id:x.caseId,device_id:identity.device_id,product:'hermes-mcs',purpose_code:'UPDATE_FAILURE'});
  await x.mutate('cases/consent',{consent_id:uuid(),case_id:x.caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
  const r=await ok(await x.call('/v2/support/cases/preview',{schema_version:'sdc.support.v1',preview_id:uuid(),case_id:x.caseId})),p=decode(r.preview);
  await ok(await x.call('/v2/support/cases/accept',{schema_version:'sdc.support.v1',accept_id:uuid(),preview_id:p.preview_id,consent_binding_hash:p.consent_binding_hash,local_consent_epoch:1,local_receipt_id:uuid()}));
  x.policy={schema_version:V.policy,policy_revision:1,owners:registered?[{product:'hermes-mcs',owner_id:'mcs.updater',owner_revision:1,owner_evidence_sha256:'d'.repeat(64)}]:[],
    device_registrations:registered?[{registration_id:uuid(),product:'hermes-mcs',...s,device_id:identity.device_id,claim_id:claimId,key_id:identity.key_id,realm_epoch:env.REALM_EPOCH,policy_epoch:1,device_epoch:1,
      owner_id:'mcs.updater',owner_revision:1,capability_revision:'sdc-release-apply-capabilities-v1',verified_result_supported:false,device_evidence_sha256:'c'.repeat(64),not_before:NOW-1,expires_at:NOW+10*DAY}]:[]};
  env.RELEASE_APPLY_POLICY=canonical(x.policy);
  if(flags)await configureApplyAuthority(env,repo,{approval_id:uuid(),expected_policy_revision:0,expected_policy_hash:null});
  // The device's own read of its journal (H/I/F) and preconditions, as the R5a plan contract states them.
  x.state=()=>({schema_version:'sdc.release.state.v1',...S,tenant:'self',installation:'self',device_id:identity.device_id,realm_epoch:env.REALM_EPOCH,trust_digest:d2,root_version:2,metadata_epoch:1,
    highest_seen:{code_seq:42,release_id:payload.release_id},installed:{code_seq:40,release_id:'3'.repeat(64)},highest_installed:{code_seq:41,release_id:'4'.repeat(64)},unresolved:null});
  x.preconditions=(o={})=>({current_commit:'d'.repeat(40),hand_edited:false,installed_lock_sha256:'e'.repeat(64),free_bytes:2**31,platform:{os:'macos',cpu:'arm64',python:[3,14]},updater:[1,4,2],installed_schema:1,backup_verified:true,backup_sha256:'f'.repeat(64),observed_at:now-1000,...o});
  x.plan=async()=>{const c=x.preconditions(),st=x.state();
    return {schema_version:'sdc.release.plan.v1',plan_id:uuid(),...S,...pick(st,['tenant','installation','device_id','realm_epoch','trust_digest','root_version','metadata_epoch','highest_seen','installed','highest_installed']),
      release_id:payload.release_id,manifest_digest:manifest,target_code_seq:42,preconditions:c,precondition_sha256:await hashReleasePreconditions(c),window:{starts_at:NOW-60000,ends_at:NOW+3600000},
      canary_stage:'self_test',modes:[],issued_at:now,expires_at:payload.expires_at};};
  x.report=async(plan)=>{plan??=await x.plan();const id=uuid();return {id,plan,res:await x.device('plans/report',{report_id:id,case_id:x.caseId,local_planning_consent_id:uuid(),state:x.state(),plan})};};
  return x;
}
// Drive one operation up to the point the test needs; returns the records the device saw.
async function through(x,stage) {
  const {id:report}=await x.report().then(async r=>{await ok(r.res);return r;}),operation_id=uuid(),out={operation_id};
  out.propose=await (x.adminOk('propose',{schema_version:V.admin,proposal_id:uuid(),operation_id,plan_report_id:report}));if(stage==='propose')return out;
  out.approve=await (x.adminOk('approve',{schema_version:V.admin,approval_id:uuid(),operation_id,intent_hash:x.row(operation_id).intent_hash}));if(stage==='approve')return out;
  out.preview=await ok(await x.device('cases/preview',{preview_id:uuid(),operation_id}));const pv=decode(out.preview.preview);if(stage==='preview')return out;
  const i=out.preview.intent,a=out.preview.approval,local={schema_version:V.receipt,...pick(pv,['product',...APPLY_EXPECTED_FIELDS,'capability_revision','consent_revision']),operation_id,intent_hash:pv.intent_hash,approval_hash:a.approval_hash,
    change_consent_id:pv.change_consent_id,change_binding_hash:pv.change_binding_hash,preview_id:pv.preview_id,preview_payload_hash:await hashApplyPreview(pv),local_change_receipt_id:uuid(),change_accept_id:uuid(),
    confirmed_at:x.now(),expires_at:Math.min(i.expires_at,a.expires_at),receipt_hash:'0'.repeat(64)};
  local.receipt_hash=await hashApplyLocalReceipt(local);out.local=local;
  out.accept=await ok(await x.call('/v2/releases/apply/cases/accept',{control:{schema_version:V.control,...pick(local,['preview_id','change_consent_id','change_binding_hash','local_change_receipt_id','preview_payload_hash']),accept_id:local.change_accept_id,local_change_receipt_hash:local.receipt_hash},receipt:local}));
  if(stage==='accept')return out;
  out.poll=await ok(await x.device('requests/poll',{poll_id:uuid(),case_id:x.caseId}));const o=decode(out.poll.context.operation);out.operation=o;
  out.admit=await ok(await x.device('operations/admit',{admission_id:uuid(),operation_id,payload_hash:o.payload_hash,receipt_id:uuid(),owner_generation:'ab'.repeat(16)}));if(stage==='admit')return out;
  out.grantBody={grant_request_id:uuid(),operation_id,payload_hash:o.payload_hash,receipt_id:out.admit.admission.receipt_id,admission_id:out.admit.admission.admission_id,preconditions:x.preconditions(),state:x.state()};
  out.grant=await ok(await x.device('operations/grant',out.grantBody));return out;
}
const result=(x,out,o={})=>({schema_version:V.result,operation_id:out.operation_id,payload_hash:out.operation.payload_hash,receipt_id:out.admit.admission.receipt_id,grant_id:decode(out.grant.grant).grant_id,
  release_id:x.payload.release_id,manifest_digest:x.manifest,target_code_seq:42,generated_at:x.now(),start_receipt_id:uuid(),started_at:x.now()-500,installed_release_id:x.payload.release_id,installed_code_seq:42,
  verified_at:x.now()-100,readiness:'ready',error_code:'NONE',...o});
const reportBody=(x,out,sequence,state,r)=>({report_id:uuid(),operation_id:out.operation_id,payload_hash:out.operation.payload_hash,receipt_id:out.admit.admission.receipt_id,grant_id:decode(out.grant.grant).grant_id,sequence,state,observed_at:x.now(),result:r});

test('R5b central is off by default, refuses an empty policy and never addresses a customer tenant',async t=>{
  const off=await setup(t,{flags:false});const {res}=await off.report();await refused(res,403);
  assert.equal(off.db.sqlite.prepare('SELECT COUNT(*) n FROM release_apply_plan_reports').get().n,0);
  const empty=await setup(t,{registered:false});
  const {res:r2}=await empty.report();await refused(r2,403);
  // A customer-tenant registration cannot even be configured: the policy is refused before any authority exists.
  empty.env.RELEASE_APPLY_POLICY=canonical({...empty.policy,owners:[{product:'hermes-mcs',owner_id:'mcs.updater',owner_revision:1,owner_evidence_sha256:'d'.repeat(64)}],device_registrations:[{registration_id:uuid(),product:'hermes-mcs',tenant:'tenant-a',installation:'installation-a',
    environment:'synthetic',device_id:uuid(),claim_id:uuid(),key_id:uuid(),realm_epoch:empty.env.REALM_EPOCH,policy_epoch:1,device_epoch:1,owner_id:'mcs.updater',owner_revision:1,capability_revision:'sdc-release-apply-capabilities-v1',verified_result_supported:false,device_evidence_sha256:'c'.repeat(64),not_before:NOW-1,expires_at:NOW+DAY}]});
  await assert.rejects(configureApplyAuthority(empty.env,empty.repo,{approval_id:uuid(),expected_policy_revision:0,expected_policy_hash:null}),rejected(503,'RELEASE_APPLY_POLICY_UNAVAILABLE'));
});

test('R5b central runs plan report through grant with signed records bound to the plan, the current Trust and the fresh witness',async t=>{
  const x=await setup(t),out=await through(x,'grant'),row=x.row(out.operation_id);
  assert.equal(row.state,'grant_consumed');assert.equal(row.slot_held,1);assert.equal(row.trust_digest,x.d2);
  const expected=pick(out.propose.intent,APPLY_EXPECTED_FIELDS),v=(env,purpose,now)=>verifyApplyEnvelope(env,{purpose,keys:x.pins.keys,now,expected});
  assert.equal(canonical(await v(out.preview.preview,'release-apply-consent-preview',x.now())),canonical(decode(out.preview.preview)));
  assert.equal((await v(out.poll.context.operation,'release-apply-operation',x.now())).payload_hash,out.operation.payload_hash);
  const g=await v(out.grant.grant,'release-apply-execution-grant',x.now());
  assert.ok(g.expires_at-g.issued_at<=30000);assert.equal(g.state_sha256.length,64);assert.equal(g.plan_hash,out.propose.intent.plan_hash);
  assert.ok(out.propose.intent.expires_at<=x.payload.expires_at,'E never outlives the attestation');
  // Replays of the same IDs return the saved bytes and do not sign again.
  assert.equal(canonical(await ok(await x.device('operations/grant',out.grantBody))),canonical(out.grant));
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM release_apply_requests WHERE kind='grant'").get().n,1);
});

test('R5b grant refuses a stale witness and a changed Trust, and a Trust change ends pregrant reservations',async t=>{
  const x=await setup(t),out=await through(x,'admit'),o=out.poll?decode(out.poll.context.operation):null;
  const body=over=>({grant_request_id:uuid(),operation_id:out.operation_id,payload_hash:o.payload_hash,receipt_id:out.admit.admission.receipt_id,admission_id:out.admit.admission.admission_id,preconditions:x.preconditions(),state:x.state(),...over});
  await refused(await x.device('operations/grant',body({state:{...x.state(),highest_seen:{code_seq:43,release_id:'5'.repeat(64)}}})),409,'RELEASE_PLAN_STALE');
  await refused(await x.device('operations/grant',body({preconditions:x.preconditions({hand_edited:true})})),409,'RELEASE_PLAN_STALE');
  await refused(await x.device('operations/grant',body({preconditions:x.preconditions({observed_at:x.now()-300001})})),409,'RELEASE_PLAN_STALE');
  await refused(await x.device('operations/grant',body({state:{...x.state(),unresolved:{operation_id:uuid(),plan_sha256:'1'.repeat(64),phase:'unknown'}}})),409,'RELEASE_PLAN_STALE');
  assert.equal(x.row(out.operation_id).grant_id,null);
  // Trust v3 adopted (design §5): no trigger on R5a; the reservation keeps its slot, every step and the grant are refused as
  // RELEASE_TRUST_STALE, and retention ends it at its expiry. A consumed grant is never released by expiry.
  const v3={...structuredClone(x.v2),root_version:3,previous_trust_digest:x.d2},d3=await hashReleaseTrust(v3);
  x.db.sqlite.prepare('INSERT INTO release_trust_versions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1)').run(S.product,S.trust_domain,S.environment,S.stream_id,3,d3,x.d2,1,v3.not_before,v3.expires_at,canonical(v3),'[]');
  x.db.sqlite.prepare('UPDATE release_trust_current SET root_version=3,trust_digest=?,updated_at=3').run(d3);
  assert.deepEqual([x.row(out.operation_id).state,x.row(out.operation_id).slot_held],['locally_admitted',1]);
  await refused(await x.device('operations/grant',body()),409,'RELEASE_TRUST_STALE');
  assert.equal(x.row(out.operation_id).grant_id,null);
  x.advance(x.row(out.operation_id).expires_at-x.now());await runRetention(x.env,x.s,x.repo);
  assert.deepEqual([x.row(out.operation_id).state,x.row(out.operation_id).slot_held],['expired',0]);
});

test('R5b reports: an unsupported success form stays unknown and holds the slot; a contradiction is a device hold',async t=>{
  const x=await setup(t),out=await through(x,'grant');x.advance(1000);
  const r1=await ok(await x.device('operations/report',reportBody(x,out,1,'succeeded',result(x,out))));
  assert.deepEqual([r1.disposition,r1.operation.state,r1.operation.slot_held],['advanced','unknown',true]);
  const st=await ok(await x.device('operations/status',{status_id:uuid(),operation_id:out.operation_id,payload_hash:out.operation.payload_hash,receipt_id:out.admit.admission.receipt_id,report_id:uuid()}));
  assert.deepEqual([st.report.reported_state,st.report.state],['succeeded','unknown']);
  // A later report with a different start receipt contradicts a known fact: 409 and a device hold, state kept.
  x.advance(1000);await refused(await x.device('operations/report',reportBody(x,out,2,'succeeded',result(x,out))),409,'RELEASE_APPLY_REPORT_CONFLICT');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM release_apply_integrity_holds').get().n,1);assert.equal(x.row(out.operation_id).state,'unknown');
  const {res}=await x.report();await refused(res,403);
});

test('R5b install evidence from an earlier report keeps the slot when a pre-start failure arrives later',async t=>{
  const x=await setup(t),out=await through(x,'grant');x.advance(1000);
  const installed=result(x,out,{error_code:'RESULT_UNKNOWN',readiness:'unknown',start_receipt_id:null,started_at:null,verified_at:null});
  assert.equal((await ok(await x.device('operations/report',reportBody(x,out,1,'unknown',installed)))).operation.state,'unknown');
  x.advance(1000);const pre=result(x,out,{error_code:'PRECHECK_FAILED',readiness:'unknown',start_receipt_id:null,started_at:null,installed_release_id:null,installed_code_seq:null,verified_at:null});
  const r=await ok(await x.device('operations/report',reportBody(x,out,2,'failed',pre)));
  assert.deepEqual([r.operation.state,r.operation.slot_held,x.row(out.operation_id).released_prestart],['failed',true,0]);
  // The slot stays held for the next family as well, and the DB refuses a forced release on install evidence.
  assert.throws(()=>x.db.sqlite.prepare("INSERT INTO support_restart_operations(tenant_id,device_id,state) VALUES('self',?,'proposed')").run(x.identity.device_id),/SUPPORT_DEVICE_UNRESOLVED/);
  assert.throws(()=>x.db.sqlite.prepare('UPDATE release_apply_operations SET slot_held=0,released_prestart=1 WHERE operation_id=?').run(out.operation_id),/CHECK constraint failed/);
});

test('R5b a definite pre-start failure frees the slot; a later start fact is a hold, not a quiet history',async t=>{
  const x=await setup(t),out=await through(x,'grant');x.advance(1000);
  const pre=result(x,out,{error_code:'PRECHECK_FAILED',readiness:'unknown',start_receipt_id:null,started_at:null,installed_release_id:null,installed_code_seq:null,verified_at:null});
  const r=await ok(await x.device('operations/report',reportBody(x,out,2,'failed',pre)));
  assert.deepEqual([r.operation.state,r.operation.slot_held,x.row(out.operation_id).released_prestart],['failed',false,1]);
  x.advance(1000);await refused(await x.device('operations/report',reportBody(x,out,1,'running',result(x,out,{error_code:'RESULT_UNKNOWN',readiness:'unknown',installed_release_id:null,installed_code_seq:null,verified_at:null}))),409);
  assert.equal(x.db.sqlite.prepare("SELECT reason FROM release_apply_integrity_holds").get().reason,'PRESTART_CONFLICT');
  // The slot is free, so only the hold can refuse: every family is stopped through the DB, including a first grant of an old row.
  for(const table of ['support_operations','support_restart_operations'])assert.throws(()=>x.db.sqlite.prepare(`INSERT INTO ${table}(tenant_id,device_id,state) VALUES('self',?,'proposed')`).run(x.identity.device_id),/RELEASE_APPLY_INTEGRITY_HOLD/);
  assert.throws(()=>x.db.sqlite.prepare("INSERT INTO support_config_operations(tenant_id,device_id,slot_held) VALUES('self',?,1)").run(x.identity.device_id),/RELEASE_APPLY_INTEGRITY_HOLD/);
  const {res}=await x.report();await refused(res,403);
  assert.throws(()=>x.db.sqlite.prepare('UPDATE release_apply_operations SET released_prestart=0 WHERE operation_id=?').run(out.operation_id),/RELEASE_APPLY_STATE|CHECK/);
});

test('R5b shares one device slot with R4a, R4b and R4c-2, and case close or retention ends pregrant reservations',async t=>{
  const x=await setup(t),out=await through(x,'approve');
  for(const table of ['support_operations','support_restart_operations'])assert.throws(()=>x.db.sqlite.prepare(`INSERT INTO ${table}(tenant_id,device_id,state) VALUES('self',?,'proposed')`).run(x.identity.device_id),/SUPPORT_DEVICE_UNRESOLVED/);
  assert.throws(()=>x.db.sqlite.prepare("INSERT INTO support_config_operations(tenant_id,device_id,slot_held) VALUES('self',?,1)").run(x.identity.device_id),/SUPPORT_DEVICE_UNRESOLVED/);
  // The older callers see the same slot before the trigger: an R4a diagnostic proposal is a known conflict.
  await assert.rejects(x.mutate('operations/propose',{operation_id:uuid(),case_id:x.caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'}),rejected(409));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_operations').get().n,0);
  // A second apply proposal for the same device is refused while the slot is held.
  const {id}=await x.report().then(async r=>{await ok(r.res);return r;});
  await assert.rejects(x.admin('propose',{schema_version:V.admin,proposal_id:uuid(),operation_id:uuid(),plan_report_id:id}),rejected(409,'SUPPORT_DEVICE_UNRESOLVED'));
  await x.mutate('cases/close',{close_id:uuid(),case_id:x.caseId,case_epoch:1,state:'closed',customer_confirmed:false});
  assert.deepEqual([x.row(out.operation_id).state,x.row(out.operation_id).slot_held],['canceled',0]);
  // Identity and history rows are immutable and retained.
  assert.throws(()=>x.db.sqlite.prepare("UPDATE release_apply_operations SET release_id=? WHERE operation_id=?").run('9'.repeat(64),out.operation_id),/RELEASE_APPLY_IDENTITY/);
  assert.throws(()=>x.db.sqlite.prepare('DELETE FROM release_apply_operations').run(),/RELEASE_APPLY_RETAINED/);
  await runRetention(x.env,x.s,x.repo);
});

test('R5b revoke before grant releases the slot; an expired pregrant reservation is ended by retention',async t=>{
  const x=await setup(t),a=await through(x,'approve');
  const r=await x.admin('revoke',{schema_version:V.admin,revoke_id:uuid(),operation_id:a.operation_id});assert.equal(r.data.operation.state,'canceled');
  assert.deepEqual([x.row(a.operation_id).state,x.row(a.operation_id).slot_held],['canceled',0]);
  const b=await through(x,'propose');x.advance(x.row(b.operation_id).expires_at-x.now());await runRetention(x.env,x.s,x.repo);
  assert.deepEqual([x.row(b.operation_id).state,x.row(b.operation_id).slot_held],['expired',0]);
});

test('R5b Console shows stored apply state and the individual approval form only when the feature is on',async t=>{
  const x=await setup(t),out=await through(x,'propose'),jwt=await accessFixture(fleetEnv(null),NOW);
  const page=async env=>{const r=await createConsole(()=>x.now(),jwt.fetcher).fetch(new Request(`https://console.invalid/support/${x.caseId}/${x.identity.device_id}`,{headers:{'cf-access-jwt-assertion':await jwt.token({exp:Math.floor(x.now()/1000)+3600})}}),env);assert.equal(r.status,200);return r.text();};
  const on=await page(x.env);
  assert.match(on,/リリース更新/);assert.match(on,new RegExp(out.operation_id));assert.match(on,/admin\/v1\/support\/releases\/operations\/approve/);
  assert.doesNotMatch(on,/releases\/operations\/propose/,'the plan report is already used by this operation');
  const off=await page({...x.env,RELEASE_APPLY_ENABLED:'false'});assert.doesNotMatch(off,/リリース更新/);
});

test('R5b plan reports outside the v1 scope are refused before anything is stored',async t=>{
  const x=await setup(t),base=await x.plan(),c=base.preconditions;
  const variant=async over=>{const plan={...structuredClone(base),plan_id:uuid(),...over};if(over.preconditions)plan.precondition_sha256=await hashReleasePreconditions(plan.preconditions);return (await x.report(plan)).res;};
  await refused(await variant({canary_stage:'consented_single'}),409,'RELEASE_PLAN_STALE');
  await refused(await variant({preconditions:{...c,hand_edited:true}}),409,'RELEASE_PLAN_STALE');
  await refused(await variant({preconditions:{...c,free_bytes:0}}),409,'RELEASE_PLAN_STALE');
  await refused(await variant({trust_digest:'f'.repeat(64)}),409);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM release_apply_plan_reports').get().n,0);
});

test('R5b grant: commit-time revocation stores nothing, and only one of two grant requests wins',async t=>{
  const x=await setup(t),out=await through(x,'admit'),o=decode(out.poll.context.operation);
  const body=()=>({grant_request_id:uuid(),operation_id:out.operation_id,payload_hash:o.payload_hash,receipt_id:out.admit.admission.receipt_id,admission_id:out.admit.admission.admission_id,preconditions:x.preconditions(),state:x.state()});
  // The credential is revoked between the read checks and the batch: the grant CAS refuses and no request row is kept.
  x.db.beforeBatch=async()=>x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked' WHERE key_id=?").run(x.identity.key_id);
  const r=await x.device('operations/grant',body());assert.ok(r.status>=400&&r.status<500);
  assert.equal(x.row(out.operation_id).grant_id,null);assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM release_apply_requests WHERE kind='grant'").get().n,0);
  x.db.sqlite.prepare("UPDATE device_credentials SET status='active' WHERE key_id=?").run(x.identity.key_id);
  const results=await Promise.all([x.device('operations/grant',body()),x.device('operations/grant',body())]);
  assert.deepEqual(results.map(r=>r.status).sort(),[200,409]);assert.ok(x.row(out.operation_id).grant_id);
});

test('R5b an apply hold also blocks the first grant of an older-family row through the DB',async t=>{
  const x=await setup(t),out=await through(x,'grant');x.advance(1000);
  await ok(await x.device('operations/report',reportBody(x,out,1,'failed',result(x,out,{error_code:'PRECHECK_FAILED',readiness:'unknown',start_receipt_id:null,started_at:null,installed_release_id:null,installed_code_seq:null,verified_at:null}))));
  // A support_operations row created before the hold (triggers bypassed only for this synthetic seed).
  x.db.sqlite.exec('PRAGMA foreign_keys=OFF');x.db.sqlite.exec('PRAGMA ignore_check_constraints=ON');
  for(const t of ['support_operations_release_apply_cross_insert','support_operations_release_apply_limit','support_operations_release_apply_hold_insert'])x.db.sqlite.exec(`DROP TRIGGER ${t}`);
  x.db.sqlite.prepare("INSERT INTO support_operations(tenant_id,operation_id,case_id,installation_id,environment,device_id,request_hash,requested_by,requester_issuer,requester_subject,intent,intent_hash,state,created_at,expires_at,updated_at) VALUES('self','old-op',?,'self','synthetic',?,?,?,'i','s','{}',?,'locally_admitted',0,1,0)").run(x.caseId,x.identity.device_id,'a'.repeat(64),'b'.repeat(64),'c'.repeat(64));
  x.db.sqlite.exec('PRAGMA ignore_check_constraints=OFF');x.db.sqlite.exec('PRAGMA foreign_keys=ON');x.db.sqlite.exec(sql('0019_release_apply.sql').match(/CREATE TRIGGER support_operations_release_apply_hold_insert[\s\S]*?END;/)[0]);
  x.advance(1000);await refused(await x.device('operations/report',reportBody(x,out,3,'running',result(x,out,{error_code:'RESULT_UNKNOWN',readiness:'unknown',installed_release_id:null,installed_code_seq:null,verified_at:null}))),409);
  assert.throws(()=>x.db.sqlite.prepare("UPDATE support_operations SET grant_id='g' WHERE operation_id='old-op'").run(),/RELEASE_APPLY_INTEGRITY_HOLD/);
});

test('R5b plan reports are fully validated before anything is stored (R5BCEN-1)',async t=>{
  const x=await setup(t),base=await x.plan(),count=()=>['release_apply_plan_reports','release_apply_requests'].map(n=>x.db.sqlite.prepare(`SELECT COUNT(*) n FROM ${n}`).get().n);
  const before=count(),audits=x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action LIKE 'RELEASE_APPLY%'").get().n;
  await refused((await x.report({...structuredClone(base),precondition_sha256:'0'.repeat(64)})).res,400);
  await refused((await x.report({...structuredClone(base),installed:{code_seq:39,release_id:'2'.repeat(64)}})).res,400);
  await refused((await x.report({...structuredClone(base),private_note:'synthetic-refused'})).res,400);
  assert.deepEqual(count(),before);assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action LIKE 'RELEASE_APPLY%'").get().n,audits);
});

test('R5b a stored report at the same sequence is compared even when it is not the latest (R5BCEN-2)',async t=>{
  const x=await setup(t),out=await through(x,'grant');x.advance(1000);
  const unknown=(seq)=>reportBody(x,out,seq,'unknown',null);
  assert.equal((await ok(await x.device('operations/report',unknown(3)))).disposition,'advanced');
  const late=reportBody(x,out,1,'running',null);assert.equal((await ok(await x.device('operations/report',late))).disposition,'history');
  // Another report ID at the stored history sequence 1 with different content: 409 and a SEQUENCE_CONFLICT hold, not a 503.
  await refused(await x.device('operations/report',{...unknown(1)}),409,'RELEASE_APPLY_REPORT_CONFLICT');
  assert.equal(x.db.sqlite.prepare('SELECT reason FROM release_apply_integrity_holds').get().reason,'SEQUENCE_CONFLICT');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM release_apply_reports').get().n,2);assert.equal(x.row(out.operation_id).state,'unknown');
});

test('R5b revoke replays converge on the saved Result; a changed body or a revoke after grant is 409 (R5BCEN-3)',async t=>{
  const x=await setup(t),a=await through(x,'approve'),body={schema_version:V.admin,revoke_id:uuid(),operation_id:a.operation_id};
  const first=await x.admin('revoke',body),again=await x.admin('revoke',body);
  assert.deepEqual([first.status,again.status],[200,200]);assert.equal(canonical(again.data),canonical(first.data));
  await assert.rejects(x.admin('revoke',{...body,operation_id:uuid()}),e=>e.status===403||e.status===409);
  const b=await through(x,'grant');await assert.rejects(x.admin('revoke',{schema_version:V.admin,revoke_id:uuid(),operation_id:b.operation_id}),rejected(409));
});

test('R5b provision gate: a configured but invalid provision refuses new work while known report/status continue',async t=>{
  const x=await setup(t),out=await through(x,'grant');
  x.db.sqlite.prepare("INSERT INTO provision_authority VALUES(1,?,'https://console.invalid','1',?,1)").run(x.env.REALM_EPOCH,'a'.repeat(64));
  const {res}=await x.report();await refused(res,403);
  await refused(await x.device('requests/poll',{poll_id:uuid(),case_id:x.caseId}),403);
  x.advance(1000);assert.equal((await ok(await x.device('operations/report',reportBody(x,out,1,'running',null)))).disposition,'advanced');
  const st=await ok(await x.device('operations/status',{status_id:uuid(),operation_id:out.operation_id,payload_hash:out.operation.payload_hash,receipt_id:out.admit.admission.receipt_id,report_id:uuid()}));assert.equal(st.operation.state,'running');
});

test('R5b status needs a stored admission but not a grant; a pre-admission or foreign query is refused',async t=>{
  const x=await setup(t),out=await through(x,'admit');
  const st=await ok(await x.device('operations/status',{status_id:uuid(),operation_id:out.operation_id,payload_hash:out.operation.payload_hash,receipt_id:out.admit.admission.receipt_id,report_id:uuid()}));
  assert.deepEqual([st.operation.state,st.report],['locally_admitted',null]);
  await refused(await x.device('operations/status',{status_id:uuid(),operation_id:out.operation_id,payload_hash:out.operation.payload_hash,receipt_id:uuid(),report_id:uuid()}),403);
  await refused(await x.device('operations/report',reportBody(x,{...out,grant:{grant:{payload:Buffer.from(JSON.stringify({grant_id:uuid()})).toString('base64url')}}},1,'running',null)),403);
});

test('R5b case total across the four families stops at 20, and quarantine cancels only pregrant reservations',async t=>{
  const x=await setup(t);
  // 19 terminal rows of the older families (constraints relaxed only for these synthetic seeds; the limit triggers stay active).
  x.db.sqlite.exec('PRAGMA foreign_keys=OFF');x.db.sqlite.exec('PRAGMA ignore_check_constraints=ON');
  for(let i=0;i<19;i++)x.db.sqlite.prepare("INSERT INTO support_operations(tenant_id,operation_id,case_id,installation_id,environment,device_id,request_hash,requested_by,requester_issuer,requester_subject,intent,intent_hash,state,created_at,expires_at,updated_at) VALUES('self',?,?,'self','synthetic',?,?,?,'i','s','{}',?,'canceled',0,1,0)").run('seed-'+i,x.caseId,x.identity.device_id,'a'.repeat(64),'b'.repeat(64),'c'.repeat(64));
  x.db.sqlite.exec('PRAGMA ignore_check_constraints=OFF');x.db.sqlite.exec('PRAGMA foreign_keys=ON');
  const a=await through(x,'propose');assert.equal(x.row(a.operation_id).state,'proposed');
  x.db.sqlite.exec('PRAGMA foreign_keys=OFF');x.db.sqlite.exec('PRAGMA ignore_check_constraints=ON');
  for(const [table,cols] of [['support_operations',"tenant_id,operation_id,case_id,device_id,state"],['support_restart_operations',"tenant_id,operation_id,case_id,device_id,state"]])
    assert.throws(()=>x.db.sqlite.prepare(`INSERT INTO ${table}(${cols}) VALUES('self','over',?,?,'canceled')`).run(x.caseId,x.identity.device_id),/SUPPORT_CASE_OPERATION_LIMIT/);
  assert.throws(()=>x.db.sqlite.prepare("INSERT INTO support_config_operations(tenant_id,operation_id,case_id,device_id,slot_held) VALUES('self','over',?,?,0)").run(x.caseId,x.identity.device_id),/SUPPORT_CASE_OPERATION_LIMIT/);
  x.db.sqlite.exec('PRAGMA ignore_check_constraints=OFF');x.db.sqlite.exec('PRAGMA foreign_keys=ON');
  await x.admin('revoke',{schema_version:V.admin,revoke_id:uuid(),operation_id:a.operation_id});
  const {id}=await x.report().then(async r=>{await ok(r.res);return r;});
  await assert.rejects(x.admin('propose',{schema_version:V.admin,proposal_id:uuid(),operation_id:uuid(),plan_report_id:id}),e=>e.status===409);
  // Quarantine: a pregrant reservation is canceled, a consumed grant keeps its slot.
  const y=await setup(t),p=await through(y,'approve'),z=await setup(t),g=await through(z,'grant');
  for(const w of [y,z]){const options={expected_epoch:w.env.REALM_EPOCH,new_epoch:'synthetic-apply-realm-2',approval_id:uuid()};w.env.REALM_EPOCH=options.new_epoch;await quarantineRealm(w.env,new FleetRepository(w.db,()=>w.now()),options);}
  assert.deepEqual([y.row(p.operation_id).state,y.row(p.operation_id).slot_held],['canceled',0]);
  assert.deepEqual([z.row(g.operation_id).state,z.row(g.operation_id).slot_held],['grant_consumed',1]);
});

// Real provision v1 support profile: issued from the Console, ACKed by the device, then revoked (same flow as test/provision.test.js).
async function provisionOn(x) {
  const pins=n=>JSON.parse(readFileSync(new URL('../contracts/support/'+n,import.meta.url),'utf8')).pinned_keys;
  const policy={schema_version:'sdc.provision.policy.v1',issuer_ref:'synthetic-console',policy_revision:uuid(),channel_ref:'authenticated-console-manual-v1',profiles:[
    {profile_id:'monitor',origin:'https://ingest.invalid',audience:'sdc:synthetic',pins:[]},
    {profile_id:'support',origin:'https://support.invalid',audience:'sdc:synthetic',pins:pins('signature-vectors.json').map(p=>({...structuredClone(p),purposes:['operation','execution-grant','consent-preview']}))},
    {profile_id:'restart',origin:'https://support.invalid',audience:'sdc:synthetic',pins:structuredClone(pins('restart-signature-vectors.json'))}]};
  Object.assign(x.env,{PROVISION_ENABLED:'true',PROVISION_POLICY:JSON.stringify(policy)});
  x.db.sqlite.prepare(`INSERT OR IGNORE INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
    VALUES('self','active',?,'version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(CONSENT,x.now()-1,x.now()+60*DAY,x.now(),x.now());
  await configureProvisionAuthority(x.env,new FleetRepository(x.db,()=>x.now(),{globalLimits:true}),{expected_policy_hash:null,expected_policy_revision:null,approval_id:uuid()});
  const jwt=await accessFixture(fleetEnv(null),NOW),console=createConsole(()=>x.now(),jwt.fetcher),ingest=createIngest(()=>x.now());
  const admin=async(path,body)=>console.fetch(new Request('https://console.invalid'+path,{method:'POST',headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':await jwt.token({exp:Math.floor(x.now()/1000)+3600})},
    body:JSON.stringify({...body,csrf:await csrfToken(x.env,{issuer:'https://synthetic.cloudflareaccess.com',subject:'synthetic-owner'},x.now())})}),x.env);
  const body={schema_version:'sdc.provision.issue.v1',issue_id:uuid(),root_id:uuid(),profile_id:'support',enrollment_id:x.enrollmentId,device_id:x.identity.device_id,expected_generation:0,expected_provision_id:null};
  const r=await admin('/admin/v1/provisioning/issue',body);assert.equal(r.status,201,JSON.stringify(await r.clone().json()));const o=clean(await r.json());
  const ack={schema_version:'sdc.provision.ack.v1',ack_id:uuid(),provision_id:o.bundle.provision_id,root_id:o.bundle.root_id,bundle_hash:o.bundle_hash,local_receipt_id:uuid(),applied_at:x.now()};
  await ok(await ingest.fetch(await fleetRequest('/v2/provisioning/ack',ack,x.identity,{now:x.now()}),x.env));
  return {revoke:async()=>{const v=await admin('/admin/v1/provisioning/revoke',{schema_version:'sdc.provision.revoke.v1',revoke_id:uuid(),provision_id:o.bundle.provision_id,root_id:o.bundle.root_id,bundle_hash:o.bundle_hash,expected_generation:o.bundle.generation});assert.equal(v.status,200,JSON.stringify(await v.clone().json()));}};
}

test('R5b with provision on: a current support head allows new work; after its revocation new poll/grant are refused and known receipts continue',async t=>{
  // Phase 1: everything up to admission under a current head, then revoke: grant is refused and nothing is stored; status continues.
  const x=await setup(t),head=await provisionOn(x),out=await through(x,'admit'),o=decode(out.poll.context.operation);
  await head.revoke();
  await refused(await x.device('operations/grant',{grant_request_id:uuid(),operation_id:out.operation_id,payload_hash:o.payload_hash,receipt_id:out.admit.admission.receipt_id,admission_id:out.admit.admission.admission_id,preconditions:x.preconditions(),state:x.state()}),403);
  await refused(await x.device('requests/poll',{poll_id:uuid(),case_id:x.caseId}),403);
  assert.equal(x.row(out.operation_id).grant_id,null);assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM release_apply_requests WHERE kind='grant'").get().n,0);
  const st=await ok(await x.device('operations/status',{status_id:uuid(),operation_id:out.operation_id,payload_hash:o.payload_hash,receipt_id:out.admit.admission.receipt_id,report_id:uuid()}));assert.equal(st.operation.state,'locally_admitted');
  // Phase 2: a grant consumed under a current head; after revocation its report and status continue, a new plan report is refused.
  const y=await setup(t),h2=await provisionOn(y),g=await through(y,'grant');await h2.revoke();y.advance(1000);
  assert.equal((await ok(await y.device('operations/report',reportBody(y,g,1,'running',null)))).disposition,'advanced');
  assert.equal((await ok(await y.device('operations/status',{status_id:uuid(),operation_id:g.operation_id,payload_hash:g.operation.payload_hash,receipt_id:g.admit.admission.receipt_id,report_id:uuid()}))).operation.state,'running');
  const {res}=await y.report();await refused(res,403);
});
