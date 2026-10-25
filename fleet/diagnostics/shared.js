import { HttpError, digest } from '../../src/security.js';
import { credentialRealmGuard, adminScopeGuard } from '../tenancy.js';
import { canonical, actorRef } from '../support/contracts.js';

export const CLOCK='(unixepoch()*1000)';
export const check=(ok,status=403,code='SCOPE_DENIED')=>{if(!ok)throw new HttpError(status,code);};
export const conflict=ok=>check(ok,409,'DIAGNOSTIC_CONFLICT');
export const where=(sql,...args)=>({sql,args});
export const all=(...gs)=>({sql:gs.map(g=>`(${g.sql})`).join(' AND '),args:gs.flatMap(g=>g.args)});

export function enabled(env) {
  check(env.DIAGNOSTICS_ENABLED==='true'&&typeof env.REALM_EPOCH==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(env.REALM_EPOCH));
}
// Pack predicates into one JSON parameter so the combined CAS stays under D1's bound-parameter limit.
export function packed(g) {
  let n=0;const sql=g.sql.replaceAll('$NOW',CLOCK).replace(/\?/g,()=>`json_extract(diagnostic_binding.value,'$[${n++}]')`);
  check(n===g.args.length,503,'DIAGNOSTIC_GUARD_UNAVAILABLE');
  return {sql:`EXISTS(SELECT 1 FROM json_each(?) diagnostic_binding WHERE ${sql})`,args:[canonical([g.args])]};
}
export async function permitted(repo,g) {const p=packed(g);return Boolean(await repo.db.prepare('SELECT 1 AS permitted WHERE '+p.sql).bind(...p.args).first());}
export async function selectRows(repo,sql,g,args=[]) {
  const p=packed(g);return (await repo.db.prepare(sql.replace('$GUARD',p.sql)).bind(...args,...p.args).all()).results;
}
export function deviceAuth(env,s,auth) {
  auth.allowed="d.state='active' AND c.status='active' AND d.installation_id=? AND d.environment=?";
  auth.allowedArgs=[s.installation,s.environment];auth.realmGuard=credentialRealmGuard(env,s);
}
/** Every commit passes the shared global admission limit (globalOnly) but never the heartbeat device/fleet metered budget. */
export async function commit(repo,s,code,g,writes,{auth,admin,resource,read=false}) {
  const guard=packed(g);
  if(admin) {
    if(!read)check(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');
    admin={...admin,subject:await actorRef(admin),guard:packed(admin.authorization)};
  }
  await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),code,guard.sql,guard.args,writes,{auth,admin,globalOnly:true,audit:{action:'DIAGNOSTIC_'+code.toUpperCase(),resource}});
  return repo.acceptedAt;
}
export function usage(s,resource) {
  return [`INSERT INTO admission_usage(tenant_id,resource,bucket,count) SELECT ?,?,date($TIME/1000,'unixepoch'),1 WHERE $COMMIT
    ON CONFLICT(tenant_id,resource,bucket) DO UPDATE SET count=count+1`,[s.tenant,resource]];
}
export const below=(s,resource,limit)=>where(`COALESCE((SELECT count FROM admission_usage WHERE tenant_id=? AND resource=? AND bucket=date(${CLOCK}/1000,'unixepoch')),0)<?`,s.tenant,resource,limit);

/** Current admin authority: device grant, plus the self owner or tenant_admin role for every write. */
export function adminGuard(env,s,admin,{device,permission='support.operate',write=false}) {
  enabled(env);
  check(admin&&typeof admin.issuer==='string'&&typeof admin.subject==='string');
  if(write)check(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');
  const grant=adminScopeGuard(env,s,admin,{permission,device});
  if(!write)return grant;
  return all(grant,where('EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role=?)',
    s.tenant,admin.issuer,admin.subject,s.tenant==='self'?'operator_owner':'tenant_admin'));
}
/** A stored result is returned only while the caller still holds current authority; otherwise the original error stands. */
export async function stillPermitted(repo,g,error) {if(!await permitted(repo,g))throw error??new HttpError(403,'SCOPE_DENIED');}
export async function requestHash(body,options) {
  const value=options?.requestHash??await digest(canonical(body));check(typeof value==='string'&&/^[0-9a-f]{64}$/.test(value),400,'INVALID_DIAGNOSTIC');return value;
}
