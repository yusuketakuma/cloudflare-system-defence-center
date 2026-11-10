import { reportPlatformFailure } from '../diagnostics/platform-logs.js';
import { HttpError, readJSON, strictJSON, digest, exactFields } from '../../src/security.js';
import { FleetRepository } from '../repository.js';
import { boundary, scope as envScope, response, verifyDevice, uuid } from '../crypto.js';
import { resolveDeviceScope, adminScopeGuard, tenantRealmGuard } from '../tenancy.js';
import { canonical, actorRef } from '../support/contracts.js';
import { caseGuard } from '../support/cases.js';
import { consentPreviewContext } from '../support/preview.js';
import { localConsentGuard } from '../support/consent.js';
import { provisionDeviceGuard } from '../provision.js';
import { grantWindow, autoUnresolvedSlot } from '../support/operations.js';
import { configDeviceAuth, resolveConfigMetadataScope } from '../support/config-state.js';
import { all, where, packed, permitted } from '../diagnostics/shared.js';
import { RELEASE_EXPECTED_FIELDS, validateReleasePlan, validateReleaseState, releasePlanBlockers, hashReleasePlan } from './contracts.js';
import { verifyReleaseAttestation } from './signatures.js';
import { readCurrent, currentIs, bindingFree } from './state.js';
import { APPLY_VERSIONS as V, APPLY_EXPECTED_FIELDS, APPLY_CAPABILITY_REVISION, APPLY_CONSENT_REVISION, APPLY_COMPLETION_TIMEOUT_MS, APPLY_PURPOSES,
  validateApplyIntent, validateApplyApproval, validateApplyPreview, validateApplyLocalReceipt, validateApplyAcceptance, validateApplyAdmission, validateApplyControl,
  validateApplyAdmin, validateApplyPolicy, validateApplyAuthorization, validateApplyGrantWitness, validateApplyOutcome, decideApplyReport,
  hashApplyIntent, hashApplyApproval, hashApplyChangeBinding, hashApplyPreview, hashApplyLocalReceipt, hashApplyPayload, hashApplyReport } from './apply-wire.js';
import { signApplyPayload, signRegistrationPayload } from './apply-signatures.js';
import { REGISTRATION_PURPOSE, REGISTRATION_PROOF, REGISTRATION_RESPONSE, REGISTRATION_TTL_MS, validateRegistrationRequest } from './registration.js';

// R5b central (docs/design/r5b-central-layout.md): individual approval, plan binding and grant CAS. Default OFF; an empty
// RELEASE_APPLY_POLICY refuses every new operation. It never writes H/I/F and never treats a report as the owner's journal.
const NOW='(unixepoch()*1000)',DEVICE='/v2/releases/apply/',ADMIN='/admin/v1/support/releases/operations/',ZERO='0'.repeat(64);
const PREGRANT="('proposed','approved','queued','locally_admitted')",UNRESOLVED="('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')";
const COMMON=['product',...APPLY_EXPECTED_FIELDS,'capability_revision','consent_revision'];
const BOUND=['operation_id','intent_hash','payload_hash','approval_hash','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash'];
const check=(ok,status=403,code='SCOPE_DENIED')=>{if(!ok)throw new HttpError(status,code);};
const conflict=(ok,code='RELEASE_APPLY_CONFLICT')=>check(ok,409,code);
const json=strictJSON,pick=(v,ks)=>Object.fromEntries(ks.map(k=>[k,v[k]]));
const one=(repo,sql,args=[])=>repo.db.prepare(sql).bind(...args).first();
const rows=async(repo,sql,args=[])=>(await repo.db.prepare(sql).bind(...args).all()).results;
const clock=async repo=>(await one(repo,'SELECT '+NOW+' AS now')).now;
const result=(kind,value)=>({schema_version:'sdc.release.apply-'+kind+'-response.v1',...value});
const integer=v=>Number.isSafeInteger(v)&&v>=0,hash=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v),epoch=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(v);
const PUBLIC=new Set(['RELEASE_REGISTRATION_INVALID','RELEASE_APPLY_INVALID_CONTRACT','RELEASE_APPLY_CONFLICT','RELEASE_APPLY_BINDING_CONFLICT','RELEASE_APPLY_EXPIRED','RELEASE_APPLY_REPORT_CONFLICT','RELEASE_APPLY_INTEGRITY_HOLD',
  'RELEASE_TRUST_STALE','RELEASE_PLAN_STALE','RELEASE_APPLY_POLICY_UNAVAILABLE','RELEASE_APPLY_UNAVAILABLE','RELEASE_APPLY_RESPONSE_TOO_LARGE','SUPPORT_SIGNING_UNAVAILABLE','SUPPORT_DEVICE_UNRESOLVED',
  'SUPPORT_SIGNATURE_INVALID','SUPPORT_SIGNATURE_KEY_DENIED','SUPPORT_SIGNATURE_SCOPE_DENIED','INVALID_JSON','INVALID_FIELDS','BODY_TOO_LARGE','UNSUPPORTED_MEDIA_TYPE','UNKNOWN_ROUTE','UNAUTHENTICATED',
  'DEVICE_DENIED','SCOPE_DENIED','ORIGIN_DENIED','CSRF_DENIED','MEMBERSHIP_DENIED','ACCESS_DENIED','STATE_CONFLICT','REQUEST_LIMIT','LIMITS_UNAVAILABLE','GLOBAL_LIMITS_UNAVAILABLE','KEY_UNAVAILABLE']);
function publicError(error) {
  const status=error instanceof HttpError?error.status:503;
  const aliases={EMPTY_BODY:'INVALID_JSON',INVALID_UTF8:'INVALID_JSON',UNSUPPORTED_MEDIA:'UNSUPPORTED_MEDIA_TYPE',UNSUPPORTED_ENCODING:'UNSUPPORTED_MEDIA_TYPE',RELEASE_INVALID_CONTRACT:'RELEASE_APPLY_INVALID_CONTRACT',RELEASE_CONFLICT:'RELEASE_APPLY_CONFLICT'};
  let code=aliases[error?.code]??error?.code;
  if(!PUBLIC.has(code))code=({400:'RELEASE_APPLY_INVALID_CONTRACT',401:'UNAUTHENTICATED',403:'SCOPE_DENIED',409:'RELEASE_APPLY_CONFLICT',413:'BODY_TOO_LARGE',415:'UNSUPPORTED_MEDIA_TYPE',429:'REQUEST_LIMIT'})[status]??'RELEASE_APPLY_UNAVAILABLE';
  return new HttpError(status,code);
}
function bounded(v) {check(new TextEncoder().encode(JSON.stringify({...v,request_id:'00000000-0000-4000-8000-000000000000'})).byteLength<=16384,503,'RELEASE_APPLY_RESPONSE_TOO_LARGE');return v;}
// Only internal table/column literals reach this helper. All values remain bound parameters.
const TIME=Symbol('database time');
const insert=(table,v)=>['INSERT INTO '+table+'('+Object.keys(v).join(',')+') SELECT '+Object.values(v).map(x=>x===TIME?'$TIME':'?').join(',')+' WHERE $COMMIT',Object.values(v).filter(x=>x!==TIME)];

/** All three flags; the default is OFF. */
export function applyEnabled(env) {
  check(env.SUPPORT_ENABLED==='true'&&env.RELEASE_ENABLED==='true'&&env.RELEASE_APPLY_ENABLED==='true');
  check(epoch(env.REALM_EPOCH),503,'RELEASE_APPLY_UNAVAILABLE');
}
const realmGuard=env=>where('EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?)',env.REALM_EPOCH);
function pins(env) {
  try {
    check(typeof env.RELEASE_APPLY_PINNED_KEYS==='string'&&env.RELEASE_APPLY_PINNED_KEYS.length<=16384);
    const keys=json(env.RELEASE_APPLY_PINNED_KEYS),seen=new Set();check(Array.isArray(keys)&&keys.length>0&&keys.length<=16);
    for(const key of keys) {
      exactFields(key,['kid','purposes','spki','not_before','expires_at']);check(typeof key.kid==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(key.kid)&&!seen.has(key.kid));seen.add(key.kid);
      check(Array.isArray(key.purposes)&&key.purposes.length>0&&key.purposes.every(p=>APPLY_PURPOSES.includes(p))&&integer(key.not_before)&&integer(key.expires_at)&&key.not_before<key.expires_at);
    }
    check(seen.has(env.RELEASE_APPLY_SIGNING_KID));return {keys,kid:env.RELEASE_APPLY_SIGNING_KID};
  }catch{throw new HttpError(503,'SUPPORT_SIGNING_UNAVAILABLE');}
}
function signing(env) {
  const p=pins(env);check(typeof env.RELEASE_APPLY_PRIVATE_KEY==='string'&&env.RELEASE_APPLY_PRIVATE_KEY.length<=8192&&/^[A-Za-z0-9_-]+$/.test(env.RELEASE_APPLY_PRIVATE_KEY),503,'SUPPORT_SIGNING_UNAVAILABLE');
  return {...p,privateKey:env.RELEASE_APPLY_PRIVATE_KEY,pin:p.keys.find(k=>k.kid===p.kid)};
}
/** External policy plus the pin set, bound by digest to the deployment (same method as R4c-2's config authority). */
export async function applyPolicy(env) {
  applyEnabled(env);let policy;
  try{policy=validateApplyPolicy(env.RELEASE_APPLY_POLICY);}catch{throw new HttpError(503,'RELEASE_APPLY_POLICY_UNAVAILABLE');}
  const s=pins(env);check(typeof env.AUDIENCE==='string'&&typeof env.SUPPORT_HOST==='string'&&typeof env.CONSOLE_HOST==='string',503,'RELEASE_APPLY_POLICY_UNAVAILABLE');
  const policy_sha256=await digest(canonical(policy)),pins_sha256=await digest(canonical(s.keys));
  return {...policy,hash:await digest(canonical({schema_version:'sdc.release.apply-authority-binding.v1',policy_sha256,pins_sha256,kid:s.kid,audience:env.AUDIENCE,host:env.SUPPORT_HOST,console_host:env.CONSOLE_HOST,realm_epoch:env.REALM_EPOCH}))};
}
const policyGuard=(env,p)=>where('EXISTS(SELECT 1 FROM release_apply_authority WHERE singleton=1 AND realm_epoch=? AND policy_revision=? AND policy_hash=?)',env.REALM_EPOCH,p.policy_revision,p.hash);
const noHold=(s,device)=>where('NOT EXISTS(SELECT 1 FROM release_apply_integrity_holds WHERE tenant_id=? AND device_id=?) AND NOT EXISTS(SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=? AND device_id=?)',s.tenant,device,s.tenant,device);
const REG=['tenant','installation','device_id','environment','claim_id','key_id','realm_epoch','policy_epoch','device_epoch'];
function registration(p,b,now) {
  const found=p.device_registrations.filter(r=>REG.every(k=>r[k]===b[k])&&r.not_before<=now&&now<r.expires_at);check(found.length===1);return found[0];
}
/** Trusted local install only: monotonic revision, a fresh approval ID, never through HTTP. */
export async function configureApplyAuthority(env,repo,{approval_id,expected_policy_revision,expected_policy_hash}) {
  const p=await applyPolicy(env);check(uuid(approval_id)&&integer(expected_policy_revision),400,'RELEASE_APPLY_INVALID_CONTRACT');
  check(expected_policy_revision===0?expected_policy_hash===null:hash(expected_policy_hash),400,'RELEASE_APPLY_INVALID_CONTRACT');
  const payloadHash=await digest(canonical({approval_id,expected_policy_revision,expected_policy_hash,realm_epoch:env.REALM_EPOCH,policy_revision:p.policy_revision,policy_hash:p.hash}));
  const prior=await one(repo,'SELECT payload_hash FROM release_apply_authority_receipts WHERE approval_id=?',[approval_id]);
  if(prior){conflict(prior.payload_hash===payloadHash&&await permitted(repo,all(realmGuard(env),policyGuard(env,p))));return {policy_revision:p.policy_revision,policy_hash:p.hash};}
  conflict(p.policy_revision>expected_policy_revision);const initial=expected_policy_revision===0;
  const g=all(realmGuard(env),initial?where('NOT EXISTS(SELECT 1 FROM release_apply_authority)'):where('EXISTS(SELECT 1 FROM release_apply_authority WHERE singleton=1 AND policy_revision=? AND policy_hash=?)',expected_policy_revision,expected_policy_hash),
    where('NOT EXISTS(SELECT 1 FROM release_apply_authority_receipts WHERE approval_id=? OR realm_epoch=? AND policy_revision=?)',approval_id,env.REALM_EPOCH,p.policy_revision));
  await commit(repo,{tenant:'self'},'authority',g,[
    ['INSERT INTO release_apply_authority_receipts SELECT ?,?,?,?,?,$TIME WHERE $COMMIT',[approval_id,payloadHash,env.REALM_EPOCH,p.policy_revision,p.hash]],
    [initial?'INSERT INTO release_apply_authority SELECT 1,?,?,?,$TIME WHERE $COMMIT':'UPDATE release_apply_authority SET realm_epoch=?,policy_revision=?,policy_hash=?,updated_at=$TIME WHERE singleton=1 AND $COMMIT',[env.REALM_EPOCH,p.policy_revision,p.hash]],
  ],{resource:approval_id});
  return {policy_revision:p.policy_revision,policy_hash:p.hash};
}
async function commit(repo,s,code,g,writes,{auth,admin,authorization,resource,requestId=crypto.randomUUID()}={}) {
  const guard=packed(g);
  if(admin){check(authorization);admin={...admin,subject:await actorRef(admin),guard:packed(authorization)};}
  await repo.commit(s.tenant,requestId,repo.now(),code,guard.sql,guard.args,writes,{auth,admin,globalOnly:true,audit:{action:'RELEASE_APPLY_'+code.toUpperCase(),resource:resource??s.tenant}});
  return repo.acceptedAt;
}
function adminGuard(env,s,admin,{device,read=false,approver=false}={}) {
  check(admin&&typeof admin.issuer==='string'&&typeof admin.subject==='string');
  if(!read){applyEnabled(env);check(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');}
  const grant=adminScopeGuard(env,s,admin,{device,permission:read?'support.read':'support.operate'});
  return s.tenant==='self'||approver?all(grant,where('EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role=?)',s.tenant,admin.issuer,admin.subject,s.tenant==='self'?'operator_owner':'tenant_admin')):grant;
}
const releaseScope=b=>pick(b,RELEASE_EXPECTED_FIELDS);
/** Current Trust head for the bound scope, the attestation stored under it and its signer, all in window at commit (design §3/§4). */
function trustGuard(b,skew) {
  return all(currentIs(releaseScope(b),{root_version:b.root_version,trust_digest:b.trust_digest}),
    where(`EXISTS(SELECT 1 FROM release_trust_versions v WHERE v.trust_digest=? AND ${NOW}+1000<=v.expires_at AND v.not_before<=${NOW}+?)`,b.trust_digest,skew),
    where(`EXISTS(SELECT 1 FROM release_attestations a WHERE a.manifest_digest=? AND a.trust_digest=? AND a.release_id=? AND a.code_seq=? AND ${NOW}+1000<=a.expires_at AND ${NOW}+1000<=a.signer_expires_at
      AND a.not_before<=${NOW}+? AND a.signer_not_before<=${NOW})`,b.manifest_digest,b.trust_digest,b.release_id,b.target_code_seq,skew));
}
/** The release records this binding names, re-read and re-verified (never taken from the request). */
async function release(repo,b,now) {
  const current=await readCurrent(repo.db,releaseScope(b));check(current,409,'RELEASE_TRUST_STALE');
  conflict(current.trust_digest===b.trust_digest&&current.root_version===b.root_version&&current.metadata_epoch===b.metadata_epoch,'RELEASE_TRUST_STALE');
  const row=await one(repo,'SELECT * FROM release_attestations WHERE manifest_digest=? AND trust_digest=?',[b.manifest_digest,b.trust_digest]);check(row,409,'RELEASE_PLAN_STALE');
  const attestation=await verifyReleaseAttestation(json(row.attestation),{trust:current.trust,expected:releaseScope(b),now});
  return {trust:current.trust,attestation,row};
}
function deviceGuard(env,s,repo,b,row,p,{approval=true,accepted=false,auth=null,now}) {
  const reg=registration(p,b,now);check(row.apply_authority_revision===p.policy_revision&&row.apply_authority_hash===p.hash&&row.device_registration_id===reg.registration_id);
  const bound={device:b.device_id,key:b.key_id,epoch:b.device_epoch};if(auth)check(auth.device===bound.device&&auth.key===bound.key&&auth.epoch===bound.epoch);
  const args={caseId:b.case_id,deviceId:b.device_id,caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch};
  const g=[realmGuard(env),tenantRealmGuard(env,s),policyGuard(env,p),noHold(s,b.device_id),caseGuard(env,s,{...args,actor:{issuer:row.requester_issuer,subject:row.requester_subject}}),
    localConsentGuard(s,bound,{...args,requestedBy:row.requested_by}),where('?<='+NOW+' AND ?>'+NOW,reg.not_before,reg.expires_at),
    where("EXISTS(SELECT 1 FROM devices d JOIN device_credentials k ON k.tenant_id=d.tenant_id AND k.device_id=d.device_id JOIN enrollments e ON e.tenant_id=k.tenant_id AND e.device_id=k.device_id AND e.key_id=k.key_id WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active' AND d.policy_epoch=? AND k.key_id=? AND k.status='active' AND k.realm_epoch=? AND (k.expires_at IS NULL OR k.expires_at>"+NOW+") AND e.claim_id=? AND e.state='active' AND e.realm_epoch=k.realm_epoch)",
      s.tenant,b.device_id,s.installation,s.environment,b.device_epoch,b.key_id,b.realm_epoch,b.claim_id),where('?>'+NOW,row.expires_at)];
  if(approval)g.push(caseGuard(env,s,{...args,actor:{issuer:row.approver_issuer,subject:row.approver_subject},permission:'case.approve'}));
  if(accepted)g.push(where('EXISTS(SELECT 1 FROM release_apply_acceptances WHERE tenant_id=? AND operation_id=? AND accept_id=? AND local_change_receipt_hash=? AND key_id=? AND claim_id=? AND expires_at>'+NOW+')',s.tenant,row.operation_id,row.accept_id,row.local_change_receipt_hash,b.key_id,b.claim_id));
  return {g,bound,reg};
}
async function currentGuard(env,s,repo,row,p,o) {
  const b=json(row.intent),{g,bound,reg}=deviceGuard(env,s,repo,b,row,p,o),{trust}=await release(repo,b,o.now);
  g.push(trustGuard(b,trust.policy.max_clock_skew_ms));g.push(await provisionDeviceGuard(env,s,repo,bound,'support'));return {guard:all(...g),b,reg,trust};
}
const snapshot=(s,r)=>where('EXISTS(SELECT 1 FROM release_apply_operations WHERE tenant_id=? AND operation_id=? AND state=? AND state_revision=? AND forward_report_id IS ? AND grant_id IS ? AND accept_id IS ? AND admission_id IS ? AND known_facts=?)',s.tenant,r.operation_id,r.state,r.state_revision,r.forward_report_id,r.grant_id,r.accept_id,r.admission_id,r.known_facts);
async function load(repo,s,id,device=null) {
  const r=await one(repo,'SELECT * FROM release_apply_operations WHERE tenant_id=? AND operation_id=? AND installation_id=? AND environment=?'+(device?' AND device_id=?':''),[s.tenant,id,s.installation,s.environment,...(device?[device]:[])]);check(r);return r;
}
async function view(repo,s,r) {
  return {state:r.state,state_revision:r.state_revision,slot_held:r.slot_held===1,integrity_hold:Boolean(await one(repo,'SELECT 1 AS hold FROM release_apply_integrity_holds WHERE tenant_id=? AND device_id=?',[s.tenant,r.device_id]))};
}
async function reportRef(repo,s,r) {
  if(r.forward_report_id===null)return null;
  const p=await one(repo,'SELECT report_id,report_hash,sequence,reported_state,adopted_state FROM release_apply_reports WHERE tenant_id=? AND operation_id=? AND report_id=?',[s.tenant,r.operation_id,r.forward_report_id]);check(p,503,'RELEASE_APPLY_UNAVAILABLE');
  return {report_id:p.report_id,outcome_hash:p.report_hash,sequence:p.sequence,reported_state:p.reported_state,state:p.adopted_state};
}
const newQuota=(s,device,caseId)=>where("(SELECT COUNT(*) FROM release_apply_requests WHERE tenant_id=? AND device_id=? AND case_id=? AND kind NOT IN ('report','status'))<240",s.tenant,device,caseId);
/** One device slot across all four families, at most 20 operations per case, and no hold of either kind (design §5). */
function availableSlot(s,device,caseId) {
  return where(`NOT EXISTS(SELECT 1 FROM release_apply_operations WHERE tenant_id=? AND device_id=? AND slot_held=1) AND NOT EXISTS(SELECT 1 FROM support_config_operations WHERE tenant_id=? AND device_id=? AND slot_held=1)
    AND NOT EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND device_id=? AND state IN ${UNRESOLVED}) AND NOT EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND device_id=? AND state IN ${UNRESOLVED})
    AND (SELECT COUNT(*) FROM support_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM release_apply_operations WHERE tenant_id=? AND case_id=?)<20`,
    s.tenant,device,s.tenant,device,s.tenant,device,s.tenant,device,s.tenant,caseId,s.tenant,caseId,s.tenant,caseId,s.tenant,caseId);
}
async function priorRequest(repo,s,auth,id,kind,r,{metadata=false}={}) {
  const old=await one(repo,'SELECT * FROM release_apply_requests WHERE tenant_id=? AND device_id=? AND request_id=?',[s.tenant,auth.device,id]);
  if(old){check(old.case_id===(r?.case_id??old.case_id));conflict(old.operation_id===(r?.operation_id??null)&&old.kind===kind&&old.body_hash===auth.bodyHash);if(!metadata)check(old.key_id===auth.key);}
  return old;
}
async function deviceSave(repo,s,auth,id,kind,r,data,g,writes=[],{replayGuard=g,metadata=false,prior=null}={}) {
  bounded(data);
  const saved=async old=>{await commit(repo,s,'replay',replayGuard,[],{auth,resource:r?.operation_id??old.case_id});return json(old.response);};
  if(prior)return saved(prior);
  const record={tenant_id:s.tenant,device_id:auth.device,request_id:id,case_id:r.case_id,kind,body_hash:auth.bodyHash,operation_id:r.operation_id??null,key_id:auth.key,claim_id:r.claim_id,response:canonical(data),commit_id:crypto.randomUUID(),created_at:TIME};
  try{await commit(repo,s,kind,g,[...writes,insert('release_apply_requests',record)],{auth,resource:r.operation_id??r.case_id,requestId:record.commit_id});return data;}
  catch(e){const old=await priorRequest(repo,s,auth,id,kind,r,{metadata});if(!old)throw e;return saved(old);}
}
async function adminSave(repo,s,admin,id,kind,r,hash,data,g,authorization,writes=[]) {
  if(data!==null)bounded(data);const by=await actorRef(admin);
  const saved=async old=>{check(old.actor_ref===by&&old.case_id===r.case_id);conflict(old.operation_id===r.operation_id&&old.kind===kind&&old.body_hash===hash);await commit(repo,s,'admin_replay',g,[],{admin,authorization,resource:r.operation_id});return {status:200,data:json(old.response)};};
  const prior=await one(repo,'SELECT * FROM release_apply_admin_requests WHERE tenant_id=? AND request_id=?',[s.tenant,id]);if(prior)return saved(prior);
  const commitId=crypto.randomUUID();
  try{await commit(repo,s,kind,g,[...writes,insert('release_apply_admin_requests',{tenant_id:s.tenant,request_id:id,case_id:r.case_id,operation_id:r.operation_id,kind,body_hash:hash,actor_ref:by,response:canonical(data),commit_id:commitId,created_at:TIME})],{admin,authorization,resource:r.operation_id,requestId:commitId});return {status:200,data};}
  catch(e){const old=await one(repo,'SELECT * FROM release_apply_admin_requests WHERE tenant_id=? AND request_id=?',[s.tenant,id]);if(!old)throw e;return saved(old);}
}
const expectedOf=b=>pick(b,APPLY_EXPECTED_FIELDS);

// --- device: plan report (R4b inspection entry: consent preview + local consent; the planning consent ID is a declaration) ---
async function planReport(body,env,s,repo,auth,now) {
  const p=await applyPolicy(env),{payload:c,guard:consent}=await consentPreviewContext({case_id:body.case_id,preview_id:body.report_id},env,s,repo,auth,now);
  const plan=body.plan,state=validateReleaseState(body.state);
  check(plan.tenant===s.tenant&&plan.installation===s.installation&&plan.device_id===auth.device&&plan.environment===s.environment&&plan.realm_epoch===env.REALM_EPOCH,403,'SCOPE_DENIED');
  const b0={...releaseScope(plan),...pick(plan,['trust_digest','root_version','metadata_epoch','release_id','manifest_digest','target_code_seq'])},{trust,attestation}=await release(repo,b0,now);
  try{await validateReleasePlan(plan,{trust,attestation,state,now});}catch(e){throw e instanceof HttpError&&e.status===409?new HttpError(409,'RELEASE_PLAN_STALE'):new HttpError(400,'RELEASE_APPLY_INVALID_CONTRACT');}
  // v1: the self-test machine only, an ordinary update, no blocker (design §1-5).
  check(plan.modes.length===0&&plan.canary_stage==='self_test'&&releasePlanBlockers(plan,attestation,trust,state,{now}).length===0,409,'RELEASE_PLAN_STALE');
  const context={audience:env.AUDIENCE,...pick(c,['tenant','installation','device_id','environment','case_id','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','purpose_code','consent_expires_at'])};
  const reg=registration(p,context,now),planHash=await hashReleasePlan(plan),reportHash=await digest(canonical(body));
  const g=all(consent,realmGuard(env),tenantRealmGuard(env,s),policyGuard(env,p),noHold(s,auth.device),localConsentGuard(s,auth,{caseId:c.case_id,caseEpoch:c.case_epoch,consentEpoch:c.local_consent_epoch}),
    where('?<='+NOW+' AND ?>'+NOW,reg.not_before,reg.expires_at),trustGuard({...b0,...pick(plan,RELEASE_EXPECTED_FIELDS)},trust.policy.max_clock_skew_ms),bindingFree(releaseScope(plan),plan.target_code_seq,plan.release_id),
    where(`?<=${NOW}+? AND ${NOW}+1000<=?+? AND ${NOW}+1000<=?`,plan.preconditions.observed_at,trust.policy.max_clock_skew_ms,plan.preconditions.observed_at,trust.policy.preflight_ttl_ms,plan.expires_at),
    await provisionDeviceGuard(env,s,repo,auth,'support'),newQuota(s,auth.device,c.case_id));
  check(await permitted(repo,g));
  const r={case_id:c.case_id,operation_id:null,claim_id:c.claim_id},prior=await priorRequest(repo,s,auth,body.report_id,'plan_report',r);
  const data=result('plan-report',{report_id:body.report_id,plan_hash:planHash,blockers:[]});
  return deviceSave(repo,s,auth,body.report_id,'plan_report',r,data,g,[insert('release_apply_plan_reports',{tenant_id:s.tenant,device_id:auth.device,report_id:body.report_id,case_id:c.case_id,
    installation_id:s.installation,environment:s.environment,key_id:auth.key,claim_id:c.claim_id,local_planning_consent_id:body.local_planning_consent_id,body_hash:auth.bodyHash,report_hash:reportHash,
    plan:canonical(plan),state:canonical(state),context:canonical(context),plan_hash:planHash,trust_digest:plan.trust_digest,response:canonical(data),created_at:TIME,expires_at:plan.expires_at})],{prior});
}

// --- admin ---
async function propose(body,env,s,repo,admin,hash,now) {
  const report=await one(repo,'SELECT * FROM release_apply_plan_reports WHERE tenant_id=? AND report_id=? AND installation_id=? AND environment=?',[s.tenant,body.plan_report_id,s.installation,s.environment]);check(report);
  const authorization=adminGuard(env,s,admin,{device:report.device_id}),p=await applyPolicy(env),by=await actorRef(admin),ctx=json(report.context),plan=json(report.plan);
  const cg=caseGuard(env,s,{caseId:report.case_id,deviceId:report.device_id,actor:admin,caseEpoch:ctx.case_epoch,consentEpoch:ctx.local_consent_epoch});check(await permitted(repo,all(authorization,cg)));
  const existing=await one(repo,'SELECT * FROM release_apply_operations WHERE tenant_id=? AND operation_id=?',[s.tenant,body.operation_id]);
  if(existing){check(existing.case_id===report.case_id&&existing.device_id===report.device_id&&existing.installation_id===s.installation&&existing.environment===s.environment);conflict(existing.request_hash===hash&&existing.proposal_id===body.proposal_id&&existing.requested_by===by);
    const {guard}=await currentGuard(env,s,repo,existing,p,{approval:false,now});return adminSave(repo,s,admin,body.proposal_id,'propose',existing,hash,result('propose',{intent:json(existing.intent),operation:await view(repo,s,existing)}),guard,authorization);}
  const c=await one(repo,'SELECT c.purpose_code,c.expires_at,cc.expires_at AS consent_expires_at,tc.consent_expires_at AS monitoring_expires_at FROM support_cases c JOIN support_case_consents cc ON cc.tenant_id=c.tenant_id AND cc.case_id=c.case_id AND cc.case_epoch=c.case_epoch LEFT JOIN tenant_contracts tc ON tc.tenant_id=c.tenant_id WHERE c.tenant_id=? AND c.case_id=? AND cc.revoked_at IS NULL',[s.tenant,report.case_id]);check(c);
  const t=await clock(repo),b={product:'hermes-mcs',...pick(ctx,['audience','tenant','installation','device_id','environment']),...pick(plan,['trust_domain','stream_id']),...pick(ctx,['case_id','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch']),
    ...pick(plan,['trust_digest','root_version','metadata_epoch','release_id','manifest_digest','target_code_seq','plan_id']),plan_hash:report.plan_hash,capability_revision:APPLY_CAPABILITY_REVISION,consent_revision:APPLY_CONSENT_REVISION};
  const {row:att,trust}=await release(repo,b,t),reg=registration(p,b,t),version=await one(repo,'SELECT expires_at FROM release_trust_versions WHERE trust_digest=?',[b.trust_digest]);
  // E is fixed once, before the intent hash (design §3); preflight freshness is re-proved at grant instead.
  const expires=Math.min(t+1800000,plan.expires_at,plan.window.ends_at,att.expires_at,att.signer_expires_at,version.expires_at,reg.expires_at,c.expires_at,c.consent_expires_at,c.monitoring_expires_at??Number.MAX_SAFE_INTEGER,ctx.consent_expires_at);
  conflict(expires-t>=60000,'RELEASE_APPLY_EXPIRED');conflict(plan.window.ends_at>t+60000,'RELEASE_APPLY_EXPIRED');
  const intent=validateApplyIntent({schema_version:V.intent,...b,operation_id:body.operation_id,type:'release.apply',purpose_code:c.purpose_code,requested_by:by,plan_report_id:report.report_id,plan_report_hash:report.report_hash,
    window:plan.window,canary_stage:'self_test',completion_timeout_ms:APPLY_COMPLETION_TIMEOUT_MS,issued_at:t,not_before:t,expires_at:expires},{now:t});
  const intentHash=await hashApplyIntent(intent),row={tenant_id:s.tenant,operation_id:intent.operation_id,case_id:intent.case_id,installation_id:s.installation,environment:s.environment,
    ...pick(intent,['device_id','key_id','claim_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','product','trust_domain','stream_id','trust_digest','root_version','metadata_epoch','release_id','manifest_digest','target_code_seq','plan_id','plan_hash','plan_report_id']),
    window_starts_at:plan.window.starts_at,window_ends_at:plan.window.ends_at,apply_authority_revision:p.policy_revision,apply_authority_hash:p.hash,device_registration_id:reg.registration_id,verified_result_supported:reg.verified_result_supported?1:0,
    proposal_id:body.proposal_id,request_hash:hash,requested_by:by,requester_issuer:admin.issuer,requester_subject:admin.subject,intent:canonical(intent),intent_hash:intentHash,created_at:TIME,expires_at:expires,updated_at:TIME};
  const probe={...row,intent:canonical(intent),approver_issuer:null,approver_subject:null};
  const slot=all(availableSlot(s,report.device_id,report.case_id),await autoUnresolvedSlot(repo,s,report.device_id));conflict(await permitted(repo,slot),'SUPPORT_DEVICE_UNRESOLVED');
  const {g}=deviceGuard(env,s,repo,b,probe,p,{approval:false,now:t});
  const guard=all(authorization,cg,slot,...g,trustGuard(b,trust.policy.max_clock_skew_ms),await provisionDeviceGuard(env,s,repo,{device:b.device_id,key:b.key_id,epoch:b.device_epoch},'support'),
    where(NOW+'=?',t),where('NOT EXISTS(SELECT 1 FROM release_apply_operations WHERE tenant_id=? AND operation_id=?)',s.tenant,intent.operation_id),
    where('EXISTS(SELECT 1 FROM release_apply_plan_reports WHERE tenant_id=? AND report_id=? AND report_hash=? AND expires_at>'+NOW+')',s.tenant,report.report_id,report.report_hash));
  return adminSave(repo,s,admin,body.proposal_id,'propose',row,hash,result('propose',{intent,operation:{state:'proposed',state_revision:0,slot_held:true,integrity_hold:false}}),guard,authorization,[insert('release_apply_operations',row)]);
}
async function approve(body,env,s,repo,admin,hash,now) {
  const r=await load(repo,s,body.operation_id),p=await applyPolicy(env),authorization=adminGuard(env,s,admin,{device:r.device_id,approver:true}),by=await actorRef(admin);conflict(r.intent_hash===body.intent_hash);
  const {guard:current,b}=await currentGuard(env,s,repo,r,p,{approval:false,now}),g=all(authorization,current,caseGuard(env,s,{caseId:r.case_id,deviceId:r.device_id,actor:admin,permission:'case.approve',caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch}));check(await permitted(repo,g));
  if(r.approval_id!==null){conflict(r.approval_id===body.approval_id&&r.approval_request_hash===hash&&r.approver_issuer===admin.issuer&&r.approver_subject===admin.subject);return adminSave(repo,s,admin,body.approval_id,'approve',r,hash,result('approve',{approval:json(r.approval),operation:await view(repo,s,r)}),g,authorization);}
  conflict(r.state==='proposed');
  const t=await clock(repo),a={schema_version:V.approval,...pick(b,COMMON),approval_id:body.approval_id,intent_hash:r.intent_hash,approved_by:by,approval_kind:'individual',issued_at:t,not_before:t,expires_at:r.expires_at,approval_hash:ZERO};
  a.approval_hash=await hashApplyApproval(a);validateApplyApproval(a,{now:t});
  return adminSave(repo,s,admin,body.approval_id,'approve',r,hash,result('approve',{approval:a,operation:{...await view(repo,s,r),state:'approved'}}),all(g,snapshot(s,r),where(NOW+'=?',t)),authorization,
    [["UPDATE release_apply_operations SET state='approved',approval_id=?,approval_request_hash=?,approval_hash=?,approval=?,approver_issuer=?,approver_subject=?,change_consent_id=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",
      [a.approval_id,hash,a.approval_hash,canonical(a),admin.issuer,admin.subject,crypto.randomUUID(),s.tenant,r.operation_id]]]);
}
async function revoke(body,env,s,repo,admin,hash) {
  const r=await load(repo,s,body.operation_id),authorization=adminGuard(env,s,admin,{device:r.device_id,read:true});check(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');
  const g=all(authorization,caseGuard(env,s,{caseId:r.case_id,deviceId:r.device_id,actor:admin,permission:'case.operate'}));check(await permitted(repo,g));
  // A replay of the same revoke ID is answered from its saved Result (adminSave), whatever the state is now.
  const prior=await one(repo,'SELECT 1 AS seen FROM release_apply_admin_requests WHERE tenant_id=? AND request_id=?',[s.tenant,body.revoke_id]);
  if(prior)return adminSave(repo,s,admin,body.revoke_id,'revoke',r,hash,null,g,authorization);
  // The linearization point is the grant CAS: after it, the in-flight grant cannot be recalled from here.
  conflict(r.grant_id===null&&r.slot_held===1,'RELEASE_APPLY_CONFLICT');
  return adminSave(repo,s,admin,body.revoke_id,'revoke',r,hash,result('revoke',{operation_id:r.operation_id,operation:{...await view(repo,s,r),state:'canceled',slot_held:false}}),all(g,snapshot(s,r)),authorization,
    [["UPDATE release_apply_operations SET state='canceled',slot_held=0,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND grant_id IS NULL AND $COMMIT",[s.tenant,r.operation_id]]]);
}
async function readAdmin(body,env,s,repo,admin) {
  const g=all(adminGuard(env,s,admin,{device:body.device_id,read:true}),caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.read'})),pg=packed(g);check(await permitted(repo,g));
  const found=await rows(repo,'SELECT * FROM release_apply_operations WHERE tenant_id=? AND case_id=? AND device_id=? AND installation_id=? AND environment=? AND ('+pg.sql+') ORDER BY created_at,operation_id LIMIT 20',[s.tenant,body.case_id,body.device_id,s.installation,s.environment,...pg.args]);
  const operations=[];for(const r of found)operations.push({...pick(r,['operation_id','release_id','target_code_seq','intent_hash','approval_hash']),window:{starts_at:r.window_starts_at,ends_at:r.window_ends_at},operation:await view(repo,s,r),report:await reportRef(repo,s,r)});
  return {status:200,data:bounded(result('read',{case_id:body.case_id,device_id:body.device_id,operations}))};
}
export async function releaseApplyAdminMutation(path,body,env,s,repo,admin,_id,now,options={}) {
  try {
    const kind=path.slice(ADMIN.length);check(path.startsWith(ADMIN)&&['propose','approve','revoke','read'].includes(kind),400,'UNKNOWN_ROUTE');body=validateApplyAdmin(kind,body);
    if(kind==='read')return await readAdmin(body,env,s,repo,admin);
    const h=options.requestHash??await digest(canonical(body));check(hash(h),400,'RELEASE_APPLY_INVALID_CONTRACT');
    return await {propose,approve,revoke}[kind](body,env,s,repo,admin,h,now);
  }catch(e){throw publicError(e);}
}

// A request_id is a one-use client challenge, not an effect or an idempotency receipt.
async function registrationSnapshot(body,env,s,repo,auth) {
  check(s.tenant==='self');
  const p=await applyPolicy(env),t=await clock(repo);
  const enrolled=await rows(repo,`SELECT e.claim_id,e.enrollment_id FROM enrollments e JOIN devices d ON d.tenant_id=e.tenant_id AND d.device_id=e.device_id
    WHERE e.tenant_id=? AND e.device_id=? AND e.key_id=? AND e.installation_id=? AND e.environment=? AND e.realm_epoch=? AND e.state='active'
    AND d.state='active' AND d.policy_epoch=? LIMIT 2`,[s.tenant,auth.device,auth.key,s.installation,s.environment,env.REALM_EPOCH,auth.epoch]);
  check(enrolled.length===1&&uuid(enrolled[0].claim_id));
  const b={product:'hermes-mcs',audience:env.AUDIENCE,tenant:s.tenant,installation:s.installation,device_id:auth.device,
    environment:s.environment,claim_id:enrolled[0].claim_id,key_id:auth.key,realm_epoch:env.REALM_EPOCH,policy_epoch:1,device_epoch:auth.epoch};
  const found=p.device_registrations.filter(r=>REG.every(k=>r[k]===b[k]));check(found.length<=1);
  const reg=found[0]??null,owner=reg?p.owners.find(o=>o.owner_id===reg.owner_id&&o.owner_revision===reg.owner_revision):null;
  let status=body.expected_registration_id===null?'not_registered':'revoked';
  if(reg)status=reg.not_before>t||reg.expires_at<=t?'expired':body.expected_registration_id!==null&&body.expected_registration_id!==reg.registration_id?'changed':'registered';
  let sg;
  try {
    check(typeof env.RELEASE_REGISTRATION_PINNED_KEYS==='string'&&env.RELEASE_REGISTRATION_PINNED_KEYS.length<=16384
      &&typeof env.RELEASE_REGISTRATION_PRIVATE_KEY==='string'&&env.RELEASE_REGISTRATION_PRIVATE_KEY.length<=8192);
    const keys=json(env.RELEASE_REGISTRATION_PINNED_KEYS),kid=env.RELEASE_REGISTRATION_SIGNING_KID;
    check(Array.isArray(keys)&&keys.length>0&&keys.length<=16);
    const pin=keys.find(k=>k.kid===kid);check(pin&&integer(pin.expires_at)&&pin.expires_at>t);
    sg={keys,kid,privateKey:env.RELEASE_REGISTRATION_PRIVATE_KEY,pin};
  }catch{throw new HttpError(503,'SUPPORT_SIGNING_UNAVAILABLE');}
  const expires=Math.min(t+REGISTRATION_TTL_MS,sg.pin.expires_at,...(auth.credential.expires_at===null?[]:[auth.credential.expires_at]),...(status==='registered'||status==='changed'?[reg.expires_at]:[]));
  check(expires>t,503,'SUPPORT_SIGNING_UNAVAILABLE');
  const payload={schema_version:REGISTRATION_PROOF,...b,request_id:body.request_id,expected_registration_id:body.expected_registration_id,
    authority_revision:p.policy_revision,authority_sha256:p.hash,status,owner:owner??null,registration:reg,issued_at:t,not_before:t,expires_at:expires};
  const g=all(realmGuard(env),tenantRealmGuard(env,s),policyGuard(env,p),noHold(s,auth.device),
    where("EXISTS(SELECT 1 FROM enrollments e WHERE e.tenant_id=? AND e.enrollment_id=? AND e.device_id=? AND e.key_id=? AND e.claim_id=? AND e.realm_epoch=? AND e.installation_id=? AND e.environment=? AND e.state='active')",
      s.tenant,enrolled[0].enrollment_id,auth.device,auth.key,b.claim_id,b.realm_epoch,s.installation,s.environment),
    where(`${NOW}+1000<=?`,expires),await provisionDeviceGuard(env,s,repo,auth,'support'));
  check(await permitted(repo,g));
  const proof=await signRegistrationPayload(payload,{purpose:REGISTRATION_PURPOSE,...sg,now:t}),guard=packed(g);
  // Snapshot bytes leave only after current authority/credential/provision CAS and ordinary request quotas.
  await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'registration-current',guard.sql,guard.args,[],
    {auth,metered:true,globalOnly:true,audit:{action:'RELEASE_REGISTRATION_READ',resource:body.request_id}});
  return {schema_version:REGISTRATION_RESPONSE,proof};
}

// --- device: preview / accept / poll / admit / grant ---
async function preview(body,env,s,repo,auth,now) {
  const r=await load(repo,s,body.operation_id,auth.device),p=await applyPolicy(env),{guard:g,b}=await currentGuard(env,s,repo,r,p,{auth,now}),prior=await priorRequest(repo,s,auth,body.preview_id,'preview',r);check(await permitted(repo,g));
  if(prior){const saved=await one(repo,'SELECT expires_at FROM release_apply_previews WHERE tenant_id=? AND preview_id=? AND operation_id=?',[s.tenant,body.preview_id,r.operation_id]);check(saved);return deviceSave(repo,s,auth,body.preview_id,'preview',r,json(prior.response),all(g,where('?>'+NOW,saved.expires_at)),[],{prior});}
  conflict(r.state==='approved'&&r.preview_id===null&&r.accept_id===null);
  const t=await clock(repo),i=json(r.intent),a=json(r.approval),sg=signing(env);
  const v={schema_version:V.preview,...pick(i,COMMON),operation_id:r.operation_id,preview_id:body.preview_id,intent:i,approval:a,intent_hash:r.intent_hash,change_consent_id:r.change_consent_id,change_binding_hash:ZERO,
    issued_at:t,not_before:t,expires_at:Math.min(t+300000,i.expires_at,a.expires_at,sg.pin.expires_at)};
  v.change_binding_hash=await hashApplyChangeBinding(v);validateApplyPreview(v,{now:t});
  const envelope=await signApplyPayload(v,{purpose:'release-apply-consent-preview',kid:sg.kid,privateKey:sg.privateKey,keys:sg.keys,now:t}),ph=await hashApplyPreview(v),data=result('preview',{intent:i,approval:a,preview:envelope});
  return deviceSave(repo,s,auth,body.preview_id,'preview',r,data,all(g,snapshot(s,r),newQuota(s,auth.device,r.case_id),where(NOW+'=? AND ?>'+NOW,t,v.expires_at)),[
    insert('release_apply_previews',{tenant_id:s.tenant,device_id:auth.device,preview_id:body.preview_id,operation_id:r.operation_id,case_id:r.case_id,key_id:auth.key,claim_id:b.claim_id,body_hash:auth.bodyHash,payload_hash:ph,payload:canonical(v),envelope:canonical(envelope),response:canonical(data),created_at:TIME,expires_at:v.expires_at}),
    ['UPDATE release_apply_operations SET preview_id=?,preview_payload_hash=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT',[body.preview_id,ph,s.tenant,r.operation_id]],
  ],{replayGuard:all(g,where('?>'+NOW,v.expires_at))});
}
async function accept(body,env,s,repo,auth,now) {
  check(body&&typeof body==='object'&&!Array.isArray(body),400,'RELEASE_APPLY_INVALID_CONTRACT');try{exactFields(body,['control','receipt']);}catch{throw new HttpError(400,'RELEASE_APPLY_INVALID_CONTRACT');}
  const c=validateApplyControl('accept',body.control,{now}),pr=await one(repo,'SELECT operation_id FROM release_apply_previews WHERE tenant_id=? AND device_id=? AND preview_id=?',[s.tenant,auth.device,c.preview_id]);check(pr);
  const r=await load(repo,s,pr.operation_id,auth.device),p=await applyPolicy(env),{guard:g,b,reg}=await currentGuard(env,s,repo,r,p,{auth,now}),prior=await priorRequest(repo,s,auth,c.accept_id,'accept',r);check(await permitted(repo,g));
  if(prior)return deviceSave(repo,s,auth,c.accept_id,'accept',r,json(prior.response),g,[],{prior});
  conflict(r.state==='approved'&&r.accept_id===null&&r.preview_id===c.preview_id&&r.preview_payload_hash===c.preview_payload_hash);
  const saved=await one(repo,'SELECT payload FROM release_apply_previews WHERE tenant_id=? AND device_id=? AND preview_id=? AND operation_id=?',[s.tenant,auth.device,c.preview_id,r.operation_id]);check(saved);
  const t=await clock(repo),i=json(r.intent),a=json(r.approval),pv=json(saved.payload),local=validateApplyLocalReceipt(body.receipt,{now:t}),rh=await hashApplyLocalReceipt(local);
  conflict(local.local_change_receipt_id===c.local_change_receipt_id&&local.change_accept_id===c.accept_id&&rh===c.local_change_receipt_hash&&local.receipt_hash===rh&&local.preview_payload_hash===c.preview_payload_hash&&c.change_binding_hash===pv.change_binding_hash&&c.change_consent_id===pv.change_consent_id);
  const k={schema_version:V.acceptance,...pick(c,['accept_id','preview_id']),operation_id:r.operation_id,...pick(c,['change_consent_id','change_binding_hash','local_change_receipt_id','preview_payload_hash','local_change_receipt_hash']),state:'accepted',accepted_at:t,expires_at:local.expires_at};
  validateApplyAcceptance(k,{now:t});
  const {schema_version:_s,...fields}=i,o={schema_version:V.operation,...fields,intent_hash:r.intent_hash,approval_id:a.approval_id,approval_hash:a.approval_hash,approved_by:a.approved_by,change_consent_id:pv.change_consent_id,change_binding_hash:pv.change_binding_hash,
    local_change_receipt_id:local.local_change_receipt_id,change_accept_id:c.accept_id,preview_id:pv.preview_id,preview_payload_hash:c.preview_payload_hash,local_change_receipt_hash:rh,payload_hash:ZERO};
  o.payload_hash=await hashApplyPayload(o);
  // Pure cross-record binding of everything the device and the operator have seen, before anything is signed.
  await validateApplyAuthorization({operation:o,approval:a,preview:pv,localReceipt:local,acceptance:k,registration:reg,expected:expectedOf(b),now:t});
  const sg=signing(env),envelope=await signApplyPayload(o,{purpose:'release-apply-operation',kid:sg.kid,privateKey:sg.privateKey,keys:sg.keys,now:t}),data=result('accept',{acceptance:k});
  return deviceSave(repo,s,auth,c.accept_id,'accept',r,data,all(g,snapshot(s,r),newQuota(s,auth.device,r.case_id),where(NOW+'=? AND ?>'+NOW+' AND ?>'+NOW,t,local.expires_at,pv.expires_at)),[
    insert('release_apply_acceptances',{tenant_id:s.tenant,device_id:auth.device,accept_id:c.accept_id,operation_id:r.operation_id,preview_id:c.preview_id,case_id:r.case_id,key_id:auth.key,claim_id:b.claim_id,local_change_receipt_id:local.local_change_receipt_id,local_change_receipt_hash:rh,
      local_change_receipt:canonical(local),body_hash:auth.bodyHash,acceptance:canonical(k),response:canonical(data),created_at:TIME,expires_at:k.expires_at}),
    ['UPDATE release_apply_operations SET accept_id=?,local_change_receipt_id=?,local_change_receipt_hash=?,payload=?,payload_hash=?,envelope=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT',[c.accept_id,local.local_change_receipt_id,rh,canonical(o),o.payload_hash,canonical(envelope),s.tenant,r.operation_id]],
  ],{replayGuard:g});
}
async function poll(body,env,s,repo,auth,now) {
  const p=await applyPolicy(env),old=await one(repo,'SELECT * FROM release_apply_requests WHERE tenant_id=? AND device_id=? AND request_id=?',[s.tenant,auth.device,body.poll_id]);
  const r=old?.operation_id?await load(repo,s,old.operation_id,auth.device):await one(repo,'SELECT * FROM release_apply_operations WHERE tenant_id=? AND device_id=? AND case_id=? AND installation_id=? AND environment=? AND slot_held=1 AND accept_id IS NOT NULL ORDER BY created_at LIMIT 1',[s.tenant,auth.device,body.case_id,s.installation,s.environment]);
  if(!r||old?.operation_id===null) {
    const {payload:c,guard:consent}=await consentPreviewContext({case_id:body.case_id,preview_id:body.poll_id},env,s,repo,auth,now),reg=registration(p,{...c,audience:env.AUDIENCE},now);
    const g=all(consent,realmGuard(env),policyGuard(env,p),noHold(s,auth.device),localConsentGuard(s,auth,{caseId:c.case_id,caseEpoch:c.case_epoch,consentEpoch:c.local_consent_epoch}),await provisionDeviceGuard(env,s,repo,auth,'support'),where('?<='+NOW+' AND ?>'+NOW,reg.not_before,reg.expires_at));
    check(await permitted(repo,g));const ctx={operation_id:null,case_id:c.case_id,claim_id:c.claim_id},prior=await priorRequest(repo,s,auth,body.poll_id,'poll',ctx);
    return deviceSave(repo,s,auth,body.poll_id,'poll',ctx,result('poll',{context:null}),all(g,newQuota(s,auth.device,c.case_id)),[],{prior,replayGuard:g});
  }
  check(r.case_id===body.case_id);const {guard:g}=await currentGuard(env,s,repo,r,p,{accepted:true,auth,now});check(await permitted(repo,g));
  const prior=await priorRequest(repo,s,auth,body.poll_id,'poll',r);if(prior)return deviceSave(repo,s,auth,body.poll_id,'poll',r,json(prior.response),g,[],{prior});
  const k=await one(repo,'SELECT acceptance FROM release_apply_acceptances WHERE tenant_id=? AND operation_id=?',[s.tenant,r.operation_id]),n=await one(repo,'SELECT admission FROM release_apply_admissions WHERE tenant_id=? AND operation_id=?',[s.tenant,r.operation_id]);check(k);
  const data=result('poll',{context:{intent:json(r.intent),approval:json(r.approval),acceptance:json(k.acceptance),operation:json(r.envelope),admission:n?json(n.admission):null}});
  return deviceSave(repo,s,auth,body.poll_id,'poll',r,data,all(g,snapshot(s,r),newQuota(s,auth.device,r.case_id)),r.state==='approved'?[["UPDATE release_apply_operations SET state='queued',updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[s.tenant,r.operation_id]]]:[],{replayGuard:g});
}
async function admit(body,env,s,repo,auth,now) {
  const r=await load(repo,s,body.operation_id,auth.device),p=await applyPolicy(env),{guard:g}=await currentGuard(env,s,repo,r,p,{accepted:true,auth,now}),prior=await priorRequest(repo,s,auth,body.admission_id,'admit',r);check(await permitted(repo,g));
  conflict(r.payload_hash===body.payload_hash);if(prior)return deviceSave(repo,s,auth,body.admission_id,'admit',r,json(prior.response),g,[],{prior});
  conflict(r.state==='queued'&&r.admission_id===null);
  const t=await clock(repo),n={schema_version:V.admission,...pick(body,['admission_id','operation_id','payload_hash','receipt_id','owner_generation']),admitted_at:t};validateApplyAdmission(n,{now:t});const data=result('admit',{admission:n});
  return deviceSave(repo,s,auth,body.admission_id,'admit',r,data,all(g,snapshot(s,r),newQuota(s,auth.device,r.case_id),where(NOW+'=?',t)),[
    insert('release_apply_admissions',{tenant_id:s.tenant,device_id:auth.device,...pick(body,['admission_id','receipt_id','owner_generation','payload_hash']),operation_id:r.operation_id,case_id:r.case_id,key_id:auth.key,claim_id:r.claim_id,body_hash:auth.bodyHash,admission:canonical(n),response:canonical(data),created_at:TIME}),
    ["UPDATE release_apply_operations SET state='locally_admitted',receipt_id=?,admission_id=?,owner_generation=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[body.receipt_id,body.admission_id,body.owner_generation,s.tenant,r.operation_id]],
  ],{replayGuard:g});
}
async function grant(body,env,s,repo,auth,now) {
  const r=await load(repo,s,body.operation_id,auth.device),p=await applyPolicy(env),{guard:g,b,reg}=await currentGuard(env,s,repo,r,p,{accepted:true,auth,now}),prior=await priorRequest(repo,s,auth,body.grant_request_id,'grant',r);check(await permitted(repo,g));
  conflict(r.payload_hash===body.payload_hash&&r.receipt_id===body.receipt_id&&r.admission_id===body.admission_id);
  if(prior)return deviceSave(repo,s,auth,body.grant_request_id,'grant',r,json(prior.response),all(g,where('?>'+NOW,r.grant_expires_at)),[],{prior});
  conflict(r.state==='locally_admitted'&&r.grant_id===null);
  const t=await clock(repo),{trust,attestation}=await release(repo,b,t),report=await one(repo,'SELECT plan FROM release_apply_plan_reports WHERE tenant_id=? AND report_id=?',[s.tenant,r.plan_report_id]);check(report,503,'RELEASE_APPLY_UNAVAILABLE');
  const plan=json(report.plan),witness=await validateApplyGrantWitness({plan,attestation,trust,preconditions:body.preconditions,state:body.state,now:t});
  const [pv,kr,nr]=await Promise.all([one(repo,'SELECT payload FROM release_apply_previews WHERE tenant_id=? AND preview_id=?',[s.tenant,r.preview_id]),one(repo,'SELECT local_change_receipt,acceptance FROM release_apply_acceptances WHERE tenant_id=? AND operation_id=?',[s.tenant,r.operation_id]),
    one(repo,'SELECT admission FROM release_apply_admissions WHERE tenant_id=? AND operation_id=? AND admission_id=?',[s.tenant,r.operation_id,body.admission_id])]);check(pv&&kr&&nr,503,'RELEASE_APPLY_UNAVAILABLE');
  const o=json(r.payload),a=json(r.approval),k=json(kr.acceptance),n=json(nr.admission),sg=signing(env),w=grantWindow(env,s,r,'release_apply_operations');
  const lifetime=await one(repo,'SELECT MIN(('+w.sql+'),COALESCE((SELECT expires_at FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=?),9007199254740991)) AS until',[...w.args,s.tenant,auth.device,auth.key]);
  check(Number.isSafeInteger(lifetime?.until)&&lifetime.until>t);
  const v={schema_version:V.grant,...pick(o,COMMON),...pick(o,BOUND),grant_id:crypto.randomUUID(),grant_request_id:body.grant_request_id,receipt_id:n.receipt_id,admission_id:n.admission_id,owner_generation:n.owner_generation,...witness,
    issued_at:t,not_before:t,expires_at:Math.min(t+30000,o.expires_at,a.expires_at,k.expires_at,reg.expires_at,k.accepted_at+o.completion_timeout_ms,sg.pin.expires_at,lifetime.until)};
  await validateApplyAuthorization({operation:o,approval:a,preview:json(pv.payload),localReceipt:json(kr.local_change_receipt),acceptance:k,registration:reg,expected:expectedOf(b),grant:v,admission:n,now:t});
  const skew=trust.policy.max_clock_skew_ms,c=body.preconditions;
  const fresh=where(`?<=${NOW} AND ${NOW}+1000<=? AND ?<=${NOW}+? AND ${NOW}+1000<=?+?`,r.window_starts_at,r.window_ends_at,c.observed_at,skew,c.observed_at,trust.policy.preflight_ttl_ms);
  const envelope=await signApplyPayload(v,{purpose:'release-apply-execution-grant',kid:sg.kid,privateKey:sg.privateKey,keys:sg.keys,now:t}),data=result('grant',{admission:n,grant:envelope});
  const expiry=all(where('?<=('+w.sql+')',v.expires_at,...w.args),where('EXISTS(SELECT 1 FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=? AND (expires_at IS NULL OR expires_at>=?))',s.tenant,auth.device,auth.key,v.expires_at));
  return deviceSave(repo,s,auth,body.grant_request_id,'grant',r,data,all(g,snapshot(s,r),fresh,expiry,newQuota(s,auth.device,r.case_id),where(NOW+'=? AND ?>'+NOW,t,v.expires_at)),
    [["UPDATE release_apply_operations SET state='grant_consumed',grant_request_id=?,grant_id=?,grant_payload=?,grant_hash=?,grant_envelope=?,grant_expires_at=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",
      [v.grant_request_id,v.grant_id,canonical(v),await digest(canonical(v)),canonical(envelope),v.expires_at,s.tenant,r.operation_id]]],{replayGuard:all(g,expiry,where('?>'+NOW,v.expires_at))});
}

// --- device: report / status (known receipts only; limited authentication after close, flags OFF or policy change) ---
async function metadataGuard(env,s,repo,row,auth) {
  const b=json(row.intent);check(row.device_id===auth.device&&b.tenant===s.tenant&&b.installation===s.installation&&b.environment===s.environment&&b.realm_epoch===env.REALM_EPOCH);
  const chain=[],seen=new Set();let key=auth.key,last=Number.MAX_SAFE_INTEGER+1,reached=false;
  for(let i=0;i<64;i++) {
    check(uuid(key)&&!seen.has(key));seen.add(key);
    const c=await one(repo,'SELECT key_id,previous_key_id,generation,realm_epoch FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=?',[s.tenant,auth.device,key]);
    check(c&&c.realm_epoch===env.REALM_EPOCH&&Number.isSafeInteger(c.generation)&&c.generation>0&&c.generation<last);last=c.generation;chain.push([c.key_id,c.previous_key_id,c.generation]);
    if(c.key_id===b.key_id){reached=true;break;}key=c.previous_key_id;
  }
  check(reached);
  const lineage=where("NOT EXISTS(SELECT 1 FROM json_each(?) expected WHERE NOT EXISTS(SELECT 1 FROM device_credentials k WHERE k.tenant_id=? AND k.device_id=? AND k.realm_epoch=? AND k.key_id=json_extract(expected.value,'$[0]') AND k.previous_key_id IS json_extract(expected.value,'$[1]') AND k.generation=json_extract(expected.value,'$[2]')))",canonical(chain),s.tenant,auth.device,env.REALM_EPOCH);
  return all(realmGuard(env),tenantRealmGuard(env,s,{lifecycle:true}),lineage,
    where("EXISTS(SELECT 1 FROM enrollments WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND claim_id=? AND key_id=? AND realm_epoch=? AND state='active')",s.tenant,auth.device,s.installation,s.environment,b.claim_id,b.key_id,env.REALM_EPOCH),
    where('EXISTS(SELECT 1 FROM release_apply_operations o JOIN release_apply_admissions n ON n.tenant_id=o.tenant_id AND n.operation_id=o.operation_id WHERE o.tenant_id=? AND o.operation_id=? AND o.device_id=? AND o.payload_hash=? AND o.receipt_id=? AND o.admission_id=? AND o.grant_id IS ? AND n.admission_id=o.admission_id AND n.receipt_id=o.receipt_id AND n.payload_hash=o.payload_hash)',
      s.tenant,row.operation_id,auth.device,row.payload_hash,row.receipt_id,row.admission_id,row.grant_id));
}
async function metadata(body,env,s,repo,auth,now,kind,reconciled=false) {
  const r=await load(repo,s,body.operation_id,auth.device);check(r.receipt_id===body.receipt_id&&r.payload_hash===body.payload_hash&&r.admission_id!==null);
  const g=await metadataGuard(env,s,repo,r,auth);check(await permitted(repo,g));
  if(kind==='status'){const prior=await priorRequest(repo,s,auth,body.status_id,kind,r,{metadata:true}),data=result('status',{operation_id:r.operation_id,receipt_id:r.receipt_id,report:await reportRef(repo,s,r),operation:await view(repo,s,r)});return deviceSave(repo,s,auth,body.status_id,kind,r,data,g,[],{prior,metadata:true});}
  check(r.grant_id!==null);
  const nr=await one(repo,'SELECT admission FROM release_apply_admissions WHERE tenant_id=? AND operation_id=?',[s.tenant,r.operation_id]);check(nr,503,'RELEASE_APPLY_UNAVAILABLE');
  const report=await validateApplyOutcome(body,{operation:json(r.payload),grant:json(r.grant_payload),admission:json(nr.admission),now}),reportHash=await hashApplyReport(body,{now});
  const prior=await priorRequest(repo,s,auth,body.report_id,kind,r,{metadata:true});if(prior)return deviceSave(repo,s,auth,body.report_id,kind,r,json(prior.response),g,[],{prior,metadata:true});
  try {
    const latest=r.forward_report_id===null?null:{sequence:r.state_revision,hash:r.forward_report_hash,adopted:r.state};
    // A bounded lookup of the one stored row that may share this sequence (UNIQUE(operation,sequence)).
    const same=await one(repo,'SELECT report_hash FROM release_apply_reports WHERE tenant_id=? AND operation_id=? AND sequence=?',[s.tenant,r.operation_id,report.sequence]);
    let d;
    try{
      if(same&&same.report_hash!==reportHash){const e=new HttpError(409,'RELEASE_APPLY_REPORT_CONFLICT');e.hold=true;e.sequence=true;throw e;}
      d=same?{disposition:'duplicate',adopted:r.state,reported:report.state,facts:json(r.known_facts),releaseSlot:false,releasedPrestart:false}
        :decideApplyReport({report,reportHash,stored:{facts:json(r.known_facts),latest,released_prestart:r.released_prestart===1},verifiedResultSupported:r.verified_result_supported===1});
    }
    catch(e) {
      if(!e?.hold)throw e;
      // A proven contradiction of a known receipt: keep the latest correct state, stop the device in the same batch.
      if(!await one(repo,'SELECT 1 AS hold FROM release_apply_integrity_holds WHERE tenant_id=? AND device_id=?',[s.tenant,auth.device]))
        await commit(repo,s,'integrity_conflict',all(g,snapshot(s,r)),[insert('release_apply_integrity_holds',{tenant_id:s.tenant,device_id:auth.device,hold_id:crypto.randomUUID(),operation_id:r.operation_id,case_id:r.case_id,
          installation_id:s.installation,environment:s.environment,realm_epoch:env.REALM_EPOCH,payload_hash:r.payload_hash,receipt_id:r.receipt_id,admission_id:r.admission_id,grant_id:r.grant_id,sequence:report.sequence,incoming_hash:reportHash,
          reason:e.sequence||latest&&latest.sequence===report.sequence?'SEQUENCE_CONFLICT':r.released_prestart===1?'PRESTART_CONFLICT':['succeeded','failed'].includes(r.state)?'TERMINAL_CONFLICT':'FACT_CONFLICT',created_at:TIME})],{auth,resource:r.operation_id});
      throw new HttpError(409,'RELEASE_APPLY_REPORT_CONFLICT');
    }
    const advanced=d.disposition==='advanced',facts=canonical(d.facts),next=advanced?{...r,state:d.adopted,state_revision:report.sequence,slot_held:r.slot_held===1&&!d.releaseSlot?1:0}:r;
    const data=result('report',{operation_id:r.operation_id,receipt_id:r.receipt_id,report_id:report.report_id,outcome_hash:reportHash,disposition:d.disposition,operation:await view(repo,s,next)});
    if(d.disposition==='duplicate')return deviceSave(repo,s,auth,body.report_id,kind,r,data,g,[],{metadata:true});
    return await deviceSave(repo,s,auth,body.report_id,kind,r,data,all(g,snapshot(s,r)),[
      insert('release_apply_reports',{tenant_id:s.tenant,device_id:auth.device,report_id:report.report_id,operation_id:r.operation_id,case_id:r.case_id,receipt_id:report.receipt_id,admission_id:r.admission_id,grant_id:report.grant_id,body_hash:auth.bodyHash,
        report_hash:reportHash,report:canonical(report),sequence:report.sequence,reported_state:report.state,adopted_state:d.adopted,disposition:advanced?'advanced':'history',observed_at:report.observed_at,created_at:TIME}),
      advanced?["UPDATE release_apply_operations SET state=?,state_revision=?,slot_held=?,released_prestart=?,known_facts=?,forward_report_id=?,forward_report_hash=?,observed_at=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",
        [d.adopted,report.sequence,next.slot_held,d.releasedPrestart?1:0,facts,report.report_id,reportHash,report.observed_at,s.tenant,r.operation_id]]
        :["UPDATE release_apply_operations SET known_facts=?,updated_at=MAX(updated_at,$TIME) WHERE tenant_id=? AND operation_id=? AND $COMMIT",[facts,s.tenant,r.operation_id]],
    ],{replayGuard:g,metadata:true});
  }catch(e){
    // A competing immutable report may have won after our read. Reconcile this same ID once; never repeat a device effect.
    if(!reconciled&&e?.code!=='RELEASE_APPLY_REPORT_CONFLICT'&&(!(e instanceof HttpError)||e.status===409||e.status>=500))return metadata(body,env,s,repo,auth,repo.now(),kind,true);
    throw e;
  }
}
export function createReleaseApplyBroker(now=()=>Date.now(),{observer=null}={}) {
  const routes={'registration/current':['registration',registrationSnapshot],'plans/report':['plan_report',planReport],'cases/preview':['preview',preview],'cases/accept':['accept',accept],'requests/poll':['poll',poll],'operations/admit':['admit',admit],'operations/grant':['grant',grant],'operations/report':['report',metadata],'operations/status':['status',metadata]};
  return {async fetch(request,env){const id=crypto.randomUUID();try {
    const path=boundary(request,env,'SUPPORT_HOST'),suffix=path.slice(DEVICE.length),entry=path.startsWith(DEVICE)&&Object.hasOwn(routes,suffix)?routes[suffix]:null;
    check(request.method==='POST'&&entry&&!request.headers.has('range'),400,'UNKNOWN_ROUTE');envScope(env);
    const [kind,handler]=entry,isMetadata=['report','status'].includes(kind);
    // New work needs the three flags; known receipts keep their limited report/status path when the feature is off.
    if(!isMetadata)applyEnabled(env);
    const {raw,body}=await readJSON(request);check(!(raw[0]===239&&raw[1]===187&&raw[2]===191),400,'INVALID_JSON');
    const identity={device_id:request.headers.get('x-sdc-device'),key_id:request.headers.get('x-sdc-key-id')},s=await (isMetadata?resolveConfigMetadataScope:resolveDeviceScope)(env.FLEET_DB,identity,env);check(s.environment===env.ENVIRONMENT);
    const repo=new FleetRepository(env.FLEET_DB,now,{tenant:s.tenant,globalLimits:true}),auth=await verifyDevice(request,raw,env,s,repo,now());configDeviceAuth(env,s,auth,{metadata:isMetadata});
    const value=kind==='accept'?body:kind==='registration'?validateRegistrationRequest(body):validateApplyControl(kind,body,{now:now()}),data=await handler(value,env,s,repo,auth,now(),kind);return response(200,bounded(data),id);
  }catch(e){const failure=publicError(e);await reportPlatformFailure(observer,'support',e,env,now(),{status:failure.status});return response(failure.status,{code:failure.code},id);}}};
}

// --- retention (no effect is settled here; only proven pregrant reservations are released) ---
export function applyRetentionWrites(s,{mode='expire'}={}) {
  check(['expire','stop','destroy'].includes(mode),400,'RELEASE_APPLY_INVALID_CONTRACT');
  const expired="expires_at<=$TIME OR EXISTS(SELECT 1 FROM support_cases c WHERE c.tenant_id=release_apply_operations.tenant_id AND c.case_id=release_apply_operations.case_id AND c.expires_at<=$TIME)";
  return [[`UPDATE release_apply_operations SET state=${mode==='expire'?"'expired'":"'canceled'"},slot_held=0,updated_at=MAX(updated_at,$TIME) WHERE tenant_id=? AND grant_id IS NULL AND state IN ${PREGRANT}
    AND (${mode==='expire'?expired:'1=1'}) AND $COMMIT`,[s.tenant]]];
}
/** A tenant is not destroyed while an apply effect, its slot or a hold is unresolved. */
export function applyDestructionGuard(s) {
  return {sql:'NOT EXISTS(SELECT 1 FROM release_apply_integrity_holds WHERE tenant_id=?) AND NOT EXISTS(SELECT 1 FROM release_apply_operations WHERE tenant_id=? AND slot_held!=0)',args:[s.tenant,s.tenant]};
}
