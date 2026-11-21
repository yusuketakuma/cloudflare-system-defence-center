import { HttpError, digest } from '../src/security.js';
import { uuid } from './crypto.js';
import { canonical } from './support/contracts.js';
import { all, where, permitted } from './diagnostics/shared.js';
import { adminScopeGuard } from './tenancy.js';

const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
const hash=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const one=(repo,sql,args=[])=>(repo.db.prepare(sql).bind(...args).first());
const check=(ok,status,code)=>{if(!ok)throw new HttpError(status,code);};

/** Shared authority-configuration CAS skeleton for the singleton `*_authority` families.
 *  policy(env)  — family policy fetch {policy_revision,hash}
 *  realmGuard(env) / policyGuard(env,p) — family guard builders
 *  commitFn(repo,s,code,guard,writes,opts) — family commit wrapper
 *  invalidCode/conflictCode — family error codes. */
export async function configureAuthority(env,repo,{approval_id,expected_policy_revision,expected_policy_hash},
    {policy,invalidCode,conflictCode,authorityTable,receiptsTable,realmGuard,policyGuard,commitFn}) {
  const p=await policy(env);
  check(uuid(approval_id)&&integer(expected_policy_revision),400,invalidCode);
  check(expected_policy_revision===0?expected_policy_hash===null:hash(expected_policy_hash),400,invalidCode);
  const payloadHash=await digest(canonical({approval_id,expected_policy_revision,expected_policy_hash,realm_epoch:env.REALM_EPOCH,policy_revision:p.policy_revision,policy_hash:p.hash}));
  const prior=await one(repo,`SELECT payload_hash FROM ${receiptsTable} WHERE approval_id=?`,[approval_id]);
  if(prior){
    check(prior.payload_hash===payloadHash&&await permitted(repo,all(realmGuard(env),policyGuard(env,p))),409,conflictCode);
    return {policy_revision:p.policy_revision,policy_hash:p.hash};
  }
  check(p.policy_revision>expected_policy_revision,409,conflictCode);
  const initial=expected_policy_revision===0;
  const g=all(realmGuard(env),initial?where(`NOT EXISTS(SELECT 1 FROM ${authorityTable})`):where(`EXISTS(SELECT 1 FROM ${authorityTable} WHERE singleton=1 AND policy_revision=? AND policy_hash=?)`,expected_policy_revision,expected_policy_hash),
    where(`NOT EXISTS(SELECT 1 FROM ${receiptsTable} WHERE approval_id=? OR realm_epoch=? AND policy_revision=?)`,approval_id,env.REALM_EPOCH,p.policy_revision));
  await commitFn(repo,{tenant:'self'},'authority',g,[
    [`INSERT INTO ${receiptsTable} SELECT ?,?,?,?,?,$TIME WHERE $COMMIT`,[approval_id,payloadHash,env.REALM_EPOCH,p.policy_revision,p.hash]],
    [initial?`INSERT INTO ${authorityTable} SELECT 1,?,?,?,$TIME WHERE $COMMIT`:`UPDATE ${authorityTable} SET realm_epoch=?,policy_revision=?,policy_hash=?,updated_at=$TIME WHERE singleton=1 AND $COMMIT`,[env.REALM_EPOCH,p.policy_revision,p.hash]],
  ],{resource:approval_id});
  return {policy_revision:p.policy_revision,policy_hash:p.hash};
}

/** Shared admin authorization guard for the support-family Console mutations.
 *  enabled(env) — feature flag; enabledAlways=true evaluates it for reads too. */
export function authorityAdminGuard(env,s,admin,{device,read=false,approver=false}={},{enabled=null,enabledAlways=false,reject=[403,'SCOPE_DENIED']}={}) {
  if(enabledAlways&&enabled)enabled(env);
  check(admin&&typeof admin.issuer==='string'&&typeof admin.subject==='string',...reject);
  if(!read){if(enabled&&!enabledAlways)enabled(env);check(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');}
  const grant=adminScopeGuard(env,s,admin,{device,permission:read?'support.read':'support.operate'});
  return s.tenant==='self'||approver?all(grant,where('EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role=?)',s.tenant,admin.issuer,admin.subject,s.tenant==='self'?'operator_owner':'tenant_admin')):grant;
}
