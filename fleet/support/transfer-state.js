import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { adminScopeGuard, tenantRealmGuard, credentialRealmGuard } from '../tenancy.js';
import { canonical, actorRef } from './contracts.js';
import { caseGuard } from './cases.js';
import { localConsentGuard } from './consent.js';
import { TRANSFER_PAYLOADS } from './transfer-payloads.js';
import { all, where, packed, permitted, usage, below } from '../diagnostics/shared.js';

export { all, where, packed, permitted, usage, below };
export const NOW='(unixepoch()*1000)';
export const check=(ok,status=403,code='SCOPE_DENIED')=>{if(!ok)throw new HttpError(status,code);};
export const conflict=ok=>check(ok,409,'SUPPORT_TRANSFER_CONFLICT');
export const one=(repo,sql,args=[])=>repo.db.prepare(sql).bind(...args).first();
export const rows=async(repo,sql,args=[])=>(await repo.db.prepare(sql).bind(...args).all()).results;
export function transferEnabled(env) {
  check(env.SUPPORT_ENABLED==='true'&&env.SUPPORT_TRANSFER_ENABLED==='true');
  check(typeof env.REALM_EPOCH==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(env.REALM_EPOCH),503,'CONFIG_UNAVAILABLE');
}
function transferPins(env) {
  try {
    const keys=strictJSON(env.SUPPORT_TRANSFER_PINNED_KEYS);
    check(Array.isArray(keys)&&keys.length>0&&keys.length<=16,503,'SUPPORT_SIGNING_UNAVAILABLE');
    check(typeof env.SUPPORT_TRANSFER_SIGNING_KID==='string',503,'SUPPORT_SIGNING_UNAVAILABLE');
    return {keys,kid:env.SUPPORT_TRANSFER_SIGNING_KID};
  } catch {throw new HttpError(503,'SUPPORT_SIGNING_UNAVAILABLE');}
}
export function transferSigning(env) {
  const pins=transferPins(env);
  check(typeof env.SUPPORT_TRANSFER_PRIVATE_KEY==='string'&&env.SUPPORT_TRANSFER_PRIVATE_KEY.length<=8192,503,'SUPPORT_SIGNING_UNAVAILABLE');
  return {...pins,privateKey:env.SUPPORT_TRANSFER_PRIVATE_KEY};
}
/** A static DTO is only a candidate. Effective registration requires this externally approved policy and a D1 CAS. */
export async function transferPolicy(env) {
  transferEnabled(env);
  let policy;
  try {
    check(typeof env.SUPPORT_TRANSFER_POLICY==='string'&&env.SUPPORT_TRANSFER_POLICY.length<=16384);
    policy=strictJSON(env.SUPPORT_TRANSFER_POLICY);exactFields(policy,['schema_version','policy_revision','registrations']);
    check(policy.schema_version==='sdc.support.transfer-policy.v1'&&Number.isSafeInteger(policy.policy_revision)&&policy.policy_revision>=1);
    check(Array.isArray(policy.registrations)&&policy.registrations.length>=1&&policy.registrations.length<=TRANSFER_PAYLOADS.length);
    const seen=new Set();
    for(const r of policy.registrations) {
      exactFields(r,['direction','data_type','payload_schema','generator_id','recipient_id','max_bytes']);
      const candidate=TRANSFER_PAYLOADS.find(c=>['direction','data_type','payload_schema','generator_id','recipient_id'].every(k=>c[k]===r[k]));
      check(candidate&&Number.isSafeInteger(r.max_bytes)&&r.max_bytes>=2&&r.max_bytes<=candidate.max_bytes&&!seen.has(r.payload_schema));seen.add(r.payload_schema);
    }
    check(typeof env.AUDIENCE==='string'&&typeof env.SUPPORT_HOST==='string'&&typeof env.CONSOLE_HOST==='string');
    const signing=transferPins(env);
    return {...policy,hash:await digest(canonical({policy,keys:signing.keys,kid:signing.kid,audience:env.AUDIENCE,host:env.SUPPORT_HOST,console_host:env.CONSOLE_HOST,realm_epoch:env.REALM_EPOCH}))};
  } catch {throw new HttpError(503,'SUPPORT_TRANSFER_POLICY_UNAVAILABLE');}
}
export const policyGuard=(env,p)=>where('EXISTS(SELECT 1 FROM support_transfer_authority WHERE singleton=1 AND realm_epoch=? AND policy_revision=? AND policy_hash=?)',env.REALM_EPOCH,p.policy_revision,p.hash);
export const realmGuard=env=>where('EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?)',env.REALM_EPOCH);
export async function configureTransferAuthority(env,repo,{approval_id,expected_policy_revision,expected_policy_hash}) {
  const p=await transferPolicy(env);check(uuid(approval_id)&&Number.isSafeInteger(expected_policy_revision)&&expected_policy_revision>=0,400,'SUPPORT_INVALID_TRANSFER_CONTRACT');
  check(expected_policy_revision===0?expected_policy_hash===null:typeof expected_policy_hash==='string'&&/^[0-9a-f]{64}$/.test(expected_policy_hash),400,'SUPPORT_INVALID_TRANSFER_CONTRACT');
  const payloadHash=await digest(canonical({approval_id,expected_policy_revision,expected_policy_hash,realm_epoch:env.REALM_EPOCH,policy_revision:p.policy_revision,policy_hash:p.hash}));
  const prior=await one(repo,'SELECT payload_hash FROM support_transfer_authority_receipts WHERE approval_id=?',[approval_id]);
  if(prior){conflict(prior.payload_hash===payloadHash&&await permitted(repo,all(realmGuard(env),policyGuard(env,p))));return {policy_revision:p.policy_revision,policy_hash:p.hash};}
  const initial=expected_policy_revision===0;
  check(p.policy_revision>expected_policy_revision,409,'SUPPORT_TRANSFER_CONFLICT');
  const g=all(realmGuard(env),initial?where('NOT EXISTS(SELECT 1 FROM support_transfer_authority)'):where('EXISTS(SELECT 1 FROM support_transfer_authority WHERE singleton=1 AND policy_revision=? AND policy_hash=?)',expected_policy_revision,expected_policy_hash),
    where('NOT EXISTS(SELECT 1 FROM support_transfer_authority_receipts WHERE approval_id=? OR realm_epoch=? AND policy_revision=?)',approval_id,env.REALM_EPOCH,p.policy_revision));
  await transferCommit(repo,{tenant:'self'},'authority',g,[
    ['INSERT INTO support_transfer_authority_receipts SELECT ?,?,?,?,?, $TIME WHERE $COMMIT',[approval_id,payloadHash,env.REALM_EPOCH,p.policy_revision,p.hash]],
    [initial?'INSERT INTO support_transfer_authority SELECT 1,?,?,?,$TIME WHERE $COMMIT':'UPDATE support_transfer_authority SET realm_epoch=?,policy_revision=?,policy_hash=?,updated_at=$TIME WHERE singleton=1 AND $COMMIT',[env.REALM_EPOCH,p.policy_revision,p.hash]],
  ],{resource:approval_id});
  return {policy_revision:p.policy_revision,policy_hash:p.hash};
}
export function transferAdminGuard(env,s,admin,{device,read=false,approver=false}={}) {
  transferEnabled(env);check(admin&&typeof admin.issuer==='string'&&typeof admin.subject==='string');
  if(!read)check(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');
  const grant=adminScopeGuard(env,s,admin,{device,permission:read?'support.read':'support.operate'});
  return s.tenant==='self'||approver?all(grant,where('EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role=?)',s.tenant,admin.issuer,admin.subject,s.tenant==='self'?'operator_owner':'tenant_admin')):grant;
}
export function transferAuth(env,s,auth) {
  auth.allowed="d.state='active' AND c.status='active' AND d.installation_id=? AND d.environment=?";
  auth.allowedArgs=[s.installation,s.environment];auth.realmGuard=credentialRealmGuard(env,s);
}
/** Every publication rechecks both actors, the separate approval, the local case receipt and all current generations. */
export function transferCurrentGuard(env,s,row,p,{approval=true}={}) {
  const b=strictJSON(row.binding),auth={device:row.device_id,key:b.key_id,epoch:b.device_epoch};
  const guards=[realmGuard(env),tenantRealmGuard(env,s),policyGuard(env,p),
    where('?=? AND ?=?',b.policy_hash,p.hash,b.policy_revision,p.policy_revision),
    caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:{issuer:b.requester_issuer,subject:b.requester_subject},caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch}),
    localConsentGuard(s,auth,{caseId:row.case_id,caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch,requestedBy:b.requested_by}),
    where(`EXISTS(SELECT 1 FROM devices d JOIN device_credentials k ON k.tenant_id=d.tenant_id AND k.device_id=d.device_id
      WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active' AND d.policy_epoch=?
      AND k.key_id=? AND k.status='active' AND k.realm_epoch=? AND (k.expires_at IS NULL OR k.expires_at>${NOW})
      AND EXISTS(SELECT 1 FROM enrollments e WHERE e.tenant_id=k.tenant_id AND e.device_id=k.device_id AND e.key_id=k.key_id AND e.claim_id=? AND e.state='active' AND e.realm_epoch=k.realm_epoch))`,s.tenant,row.device_id,s.installation,s.environment,b.device_epoch,b.key_id,b.realm_epoch,b.claim_id),
    where(`EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND binding=? AND deny_reason='none' AND state!='deleted' AND expires_at>${NOW} AND content_expires_at>${NOW})`,s.tenant,row.transfer_id,row.binding)];
  if(approval)guards.push(caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:{issuer:row.approver_issuer,subject:row.approver_subject},permission:'case.approve',caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch}),
    where(`EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND approval_id=? AND request_hash=? AND json_extract(signed_request,'$.expires_at')>${NOW})`,s.tenant,row.transfer_id,row.approval_id,row.request_hash));
  return all(...guards);
}
export async function transferCommit(repo,s,code,g,writes,{auth,admin,authorization,resource}={}) {
  const pg=packed(g);
  if(admin)admin={...admin,subject:await actorRef(admin),guard:packed(authorization)};
  await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),code,pg.sql,pg.args,writes,{auth,admin,globalOnly:true,audit:{action:'SUPPORT_TRANSFER_'+code.toUpperCase(),resource:resource??s.tenant}});
  return repo.acceptedAt;
}
export function transferView(row) {
  const b=strictJSON(row.binding);
  return {transfer_id:row.transfer_id,artifact_id:row.artifact_id,case_id:row.case_id,device_id:row.device_id,direction:b.direction,data_type:b.data_type,payload_schema:b.payload_schema,
    requested_by:b.requested_by,approved_by:row.approved_by,intent_hash:row.intent_hash,request_hash:row.request_hash,approval_id:row.approval_id,state:row.state,deny_reason:row.deny_reason,attempts_used:row.attempts_used,max_attempts:4,sha256:row.sha256,size:row.size,expires_at:row.expires_at,content_expires_at:row.content_expires_at,available_at:row.available_at};
}
export const transferDescriptor=row=>({sha256:row.sha256,size:row.size,transfer_id:row.transfer_id,attempt_id:row.put_attempt_id,manifest_hash:row.manifest_hash});
