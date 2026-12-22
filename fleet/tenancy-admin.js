import { HttpError, digest } from '../src/security.js';
import { uuid } from './crypto.js';
import { permissionRoles, TENANT_PERMISSIONS } from './tenancy.js';
import { actorRef } from './support/contracts.js';

// 運営側テナント管理: self scope の operator_owner のみが呼べる内部admin API。
// console.js の既存 identity.guard(operator_owner)と commit の admin 認可で権限を担保し、
// 対象tenantはbodyで明示指定する(クライアント申告のscopeを信用しない)。
// 全書込みは repo.commit の単一batchで、request_commits挿入・guard・auditと不可分。

const id=v=>typeof v==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(v);
const epoch=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(v);
const text=(v,max=256)=>typeof v==='string'&&v.length>=1&&v.length<=max&&!/[\x00-\x1f\x7f]/.test(v);
const int=v=>Number.isSafeInteger(v);
const bad=()=>{throw new HttpError(400,'INVALID_FIELDS');};
const conflict=()=>{throw new HttpError(409,'STATE_CONFLICT');};
export const TENANCY_MEMBER_ROLES=Object.freeze(['tenant_admin','support_operator','auditor']);
const MEMBER_ROLES=TENANCY_MEMBER_ROLES;
export const TENANCY_CONSENT_TEXT=Object.freeze(['consent_revision','consent_scope','administrator_ref','maintenance_ref','notification_ref','incident_ref','stop_ref','return_delete_ref','backup_ref']);
const CONSENT_TEXT=TENANCY_CONSENT_TEXT;
const CONSENT_FIELDS=[...CONSENT_TEXT,'consented_at','consent_expires_at','monthly_cost_limit_minor'];
const LIFECYCLE_CURRENCIES=['JPY','USD'];
// 正式停止は顧客の管理者が概要画面のフォームから行う。どちらかが欠けると、その顧客は止められない。
export const TENANCY_STOP_PERMISSIONS=Object.freeze(['fleet.read','lifecycle.manage']);
const KINDS=['tenants','members','grants','grants/revoke','contracts/lifecycle'];

function pick(b,required,optional=[]) {
  if(!b||typeof b!=='object'||Array.isArray(b))bad();
  const allowed=new Set([...required,...optional]);
  if(required.some(k=>!Object.hasOwn(b,k))||Object.keys(b).some(k=>!allowed.has(k)))bad();
}
// 担当者や権限を足せるのは、停止・失効していない契約だけ。
const OPEN_CONTRACT="EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state IN ('draft','active'))";
const grantInsert=(t,gid,issuer,subject,installation,environment,permission,realm,ttl)=>
  [`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at)
    SELECT ?,?,?,?,?,?,'installation',NULL,?, (SELECT policy_epoch FROM tenant_contracts WHERE tenant_id=?),?, $TIME, $TIME+?*86400000, NULL, $TIME WHERE $COMMIT`,
    [t,gid,issuer,subject,installation,environment,permission,t,realm,ttl]];

async function build(kind,b,env,repo,now) {
  const db=repo.db,one=async(sql,args=[])=>db.prepare(sql).bind(...args).first();
  // 'self' は運営者自身のtenantで、顧客tenant管理の対象外。grant/membershipをselfへ発行すると
  // adminScopeGuardの第2経路(self以外のtenant_admin+grant判定)を通じてself scopeの読取権を拡げ得るため拒否する。
  if(b&&b.tenant_id==='self')throw new HttpError(403,'SCOPE_DENIED');
  if(kind==='tenants') {
    pick(b,['request_id','tenant_id','installation_id','environment','display_name','admin_issuer','admin_subject','permissions','ttl_days']);
    const{tenant_id,installation_id,environment,display_name,admin_issuer,admin_subject,permissions,ttl_days}=b;
    if(!id(tenant_id)||!id(installation_id)||environment!==env.ENVIRONMENT||!text(display_name,200)||admin_issuer!==env.ACCESS_ISSUER||!text(admin_subject,256))bad();
    if(!Array.isArray(permissions)||permissions.length<1||permissions.length>TENANT_PERMISSIONS.length||new Set(permissions).size!==permissions.length||permissions.some(p=>!TENANT_PERMISSIONS.includes(p)))bad();
    if(TENANCY_STOP_PERMISSIONS.some(p=>!permissions.includes(p)))bad();
    if(!int(ttl_days)||ttl_days<1||ttl_days>365)bad();
    if(!epoch(env.REALM_EPOCH))throw new HttpError(403,'SCOPE_DENIED');
    const grantIds=permissions.map(()=>crypto.randomUUID());
    return {status:201,code:'onboarded',guard:`NOT EXISTS(SELECT 1 FROM tenants WHERE tenant_id=?)`,guardArgs:[tenant_id],
      audit:{action:'TENANCY_TENANT_ONBOARDED',resource:tenant_id},
      data:{code:'tenant_onboarded',tenant_id,installation_id,grant_ids:grantIds},
      writes:[
        [`INSERT INTO tenants(tenant_id) SELECT ? WHERE $COMMIT`,[tenant_id]],
        [`INSERT INTO installations(tenant_id,installation_id,environment,display_name) SELECT ?,?,?,? WHERE $COMMIT`,[tenant_id,installation_id,environment,display_name]],
        [`INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) SELECT ?, $TIME, $TIME WHERE $COMMIT`,[tenant_id]],
        [`INSERT INTO admin_memberships(tenant_id,issuer,subject,role,active) SELECT ?,?,?,'tenant_admin',1 WHERE $COMMIT`,[tenant_id,admin_issuer,admin_subject]],
        ...permissions.map((p,i)=>grantInsert(tenant_id,grantIds[i],admin_issuer,admin_subject,installation_id,environment,p,env.REALM_EPOCH,ttl_days)),
      ]};
  }
  if(kind==='members') {
    pick(b,['request_id','tenant_id','issuer','subject','action'],['role']);
    const{tenant_id,issuer,subject,action}=b;
    if(!id(tenant_id)||!text(issuer,512)||!text(subject,256)||!['grant','revoke'].includes(action))bad();
    const resource=`${tenant_id}/${subject}`;
    // 古い権限が再登録や役割変更で復活しないよう、担当者の失効と役割変更ではその人の権限も失効させる。
    const revokeGrants=(when,args)=>[`UPDATE admin_scope_grants SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND issuer=? AND subject=? ${when} AND $COMMIT`,[tenant_id,issuer,subject,...args]];
    if(action==='grant') {
      // Consoleへログインできるissuerは1つだけ。別のissuerでは登録しても使えない。
      if(!MEMBER_ROLES.includes(b.role)||issuer!==env.ACCESS_ISSUER)bad();
      return {status:200,code:'member_granted',guard:OPEN_CONTRACT,guardArgs:[tenant_id],
        audit:{action:'TENANCY_MEMBER_GRANTED',resource},
        data:{code:'member_granted',tenant_id,issuer,subject,role:b.role},
        writes:[revokeGrants('AND NOT EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND role=? AND active=1)',[tenant_id,issuer,subject,b.role]),
          [`INSERT INTO admin_memberships(tenant_id,issuer,subject,role,active) SELECT ?,?,?,?,1 WHERE $COMMIT
          ON CONFLICT(tenant_id,issuer,subject) DO UPDATE SET role=excluded.role,active=1`,[tenant_id,issuer,subject,b.role]]]};
    }
    if(b.role!==undefined)bad();
    return {status:200,code:'member_revoked',guard:`EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=?)`,guardArgs:[tenant_id,issuer,subject],
      audit:{action:'TENANCY_MEMBER_REVOKED',resource},
      data:{code:'member_revoked',tenant_id,issuer,subject},
      writes:[revokeGrants('',[]),[`UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND issuer=? AND subject=? AND $COMMIT`,[tenant_id,issuer,subject]]]};
  }
  if(kind==='grants') {
    pick(b,['request_id','tenant_id','issuer','subject','installation_id','permission','ttl_days']);
    const{tenant_id,issuer,subject,installation_id,permission,ttl_days}=b,environment=env.ENVIRONMENT;
    if(!id(tenant_id)||!text(issuer,512)||!text(subject,256)||!id(installation_id))bad();
    if(!TENANT_PERMISSIONS.includes(permission)||!int(ttl_days)||ttl_days<1||ttl_days>365)bad();
    if(!epoch(env.REALM_EPOCH))throw new HttpError(403,'SCOPE_DENIED');
    const grantId=crypto.randomUUID();
    return {status:200,code:'grant_issued',guard:`${OPEN_CONTRACT}
      AND EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role IN (SELECT value FROM json_each(?)))
      AND EXISTS(SELECT 1 FROM installations WHERE tenant_id=? AND installation_id=? AND environment=?)`,
      guardArgs:[tenant_id,tenant_id,issuer,subject,JSON.stringify(permissionRoles(permission)),tenant_id,installation_id,environment],
      audit:{action:'TENANCY_GRANT_ISSUED',resource:grantId},
      data:{code:'grant_issued',tenant_id,grant_id:grantId,permission},
      writes:[grantInsert(tenant_id,grantId,issuer,subject,installation_id,environment,permission,env.REALM_EPOCH,ttl_days)]};
  }
  if(kind==='grants/revoke') {
    pick(b,['request_id','tenant_id','grant_id']);
    const{tenant_id,grant_id}=b;
    if(!id(tenant_id)||!uuid(grant_id))bad();
    return {status:200,code:'grant_revoked',guard:`EXISTS(SELECT 1 FROM admin_scope_grants WHERE tenant_id=? AND grant_id=?)`,guardArgs:[tenant_id,grant_id],
      audit:{action:'TENANCY_GRANT_REVOKED',resource:grant_id},
      data:{code:'grant_revoked',tenant_id,grant_id},
      writes:[[`UPDATE admin_scope_grants SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND grant_id=? AND $COMMIT`,[tenant_id,grant_id]]]};
  }
  if(kind==='contracts/lifecycle') {
    // 有効な契約の停止は、epoch・鍵・権限・保持期限をまとめて閉じる requestTenantStop だけが行う。ここは下書きの有効化と破棄に限る。
    const activate=b?.target==='active';
    pick(b,['request_id','tenant_id','target',...(activate?CONSENT_FIELDS:[])],activate?['currency']:[]);
    const{tenant_id,target}=b;
    if(!id(tenant_id)||!['active','revoked'].includes(target))bad();
    if(!await one('SELECT state FROM tenant_contracts WHERE tenant_id=?',[tenant_id]))throw new HttpError(404,'NOT_FOUND');
    const guard="EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state='draft')",code=activate?'contract_activated':'contract_discarded';
    const result=(writes,extra='',args=[])=>({status:200,code,guard:guard+extra,guardArgs:[tenant_id,...args],audit:{action:'TENANCY_CONTRACT_LIFECYCLE',resource:tenant_id},data:{code,tenant_id,target_state:target},writes});
    if(!activate)return result([
      ["UPDATE tenant_contracts SET state='revoked',policy_epoch=policy_epoch+1,revoked_at=$TIME,updated_at=$TIME WHERE tenant_id=? AND state='draft' AND $COMMIT",[tenant_id]],
      ['UPDATE admin_scope_grants SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND $COMMIT',[tenant_id]]]);
    if(!epoch(env.REALM_EPOCH))throw new HttpError(403,'SCOPE_DENIED');
    for(const k of CONSENT_TEXT)if(!text(b[k],1024))bad();
    // 正式停止がこの参照をそのまま照合するため、同じ形式に限る。
    if(!epoch(b.return_delete_ref))bad();
    if(!int(b.consented_at)||!int(b.consent_expires_at)||b.consent_expires_at<=b.consented_at||b.consented_at>now||b.consent_expires_at<=now)bad();
    if(!int(b.monthly_cost_limit_minor)||b.monthly_cost_limit_minor<0)bad();
    if(b.currency!==undefined&&!LIFECYCLE_CURRENCIES.includes(b.currency))bad();
    return result([[`UPDATE tenant_contracts SET state='active',consent_revision=?,consent_scope=?,consented_at=?,consent_expires_at=?,administrator_ref=?,maintenance_ref=?,notification_ref=?,incident_ref=?,stop_ref=?,return_delete_ref=?,backup_ref=?,monthly_cost_limit_minor=?,currency=?,updated_at=$TIME
      WHERE tenant_id=? AND state='draft' AND $COMMIT`,[b.consent_revision,b.consent_scope,b.consented_at,b.consent_expires_at,b.administrator_ref,b.maintenance_ref,b.notification_ref,b.incident_ref,b.stop_ref,b.return_delete_ref,b.backup_ref,b.monthly_cost_limit_minor,b.currency??'JPY',tenant_id]]],
      // 停止できる管理者がいない契約は有効にしない。
      ` AND EXISTS(SELECT 1 FROM admin_memberships m WHERE m.tenant_id=? AND m.role='tenant_admin' AND m.active=1${TENANCY_STOP_PERMISSIONS.map(()=>`
        AND EXISTS(SELECT 1 FROM admin_scope_grants g JOIN tenant_contracts c ON c.tenant_id=g.tenant_id JOIN installations i ON i.tenant_id=g.tenant_id AND i.installation_id=g.installation_id AND i.environment=g.environment
          WHERE g.tenant_id=m.tenant_id AND g.issuer=m.issuer AND g.subject=m.subject AND g.permission=? AND g.scope_kind='installation' AND g.environment=? AND g.policy_epoch=c.policy_epoch AND g.realm_epoch=?
          AND g.revoked_at IS NULL AND g.not_before<=(unixepoch()*1000) AND g.expires_at>(unixepoch()*1000))`).join('')})`,
      [tenant_id,...TENANCY_STOP_PERMISSIONS.flatMap(p=>[p,env.ENVIRONMENT,env.REALM_EPOCH])]);
  }
  throw new HttpError(400,'UNKNOWN_ROUTE');
}

const replay=async(repo,s,body,hash,by,kind)=>{
  const old=await repo.one(s.tenant,'SELECT request_hash,kind,actor_ref,response FROM tenancy_admin_requests WHERE tenant_id=? AND request_id=?',[body.request_id]);
  if(!old)return null;
  if(old.request_hash!==hash||old.kind!==kind||old.actor_ref!==by)conflict();
  return{status:200,data:JSON.parse(old.response)};
};

export async function tenancyAdminMutation(path,body,env,s,repo,admin,id,now) {
  const kind=path.startsWith('/admin/v1/tenancy/')?path.slice('/admin/v1/tenancy/'.length):'';
  if(!KINDS.includes(kind))throw new HttpError(400,'UNKNOWN_ROUTE');
  if(!body||typeof body!=='object'||Array.isArray(body)||!uuid(body.request_id))bad();
  // CSRFは呼出し側が本文から外している。画面を開き直した再送でも同じ要求として扱う。
  const hash=await digest(JSON.stringify(body));
  const by=await actorRef(admin),prior=await replay(repo,s,body,hash,by,kind);
  if(prior)return prior;
  const op=await build(kind,body,env,repo,now);
  const writes=[...op.writes,
    // 顧客の監査画面にも、運営側が変更したことを残す。画面は接続先のpathで始まる行だけを出す。操作者は自社の監査で追う。
    [`INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at)
      SELECT tenant_id,lower(hex(randomblob(16))),'system','operator',?,'/tenants/'||tenant_id||'/'||installation_id||'/tenancy/'||?,NULL,?,$TIME FROM installations WHERE tenant_id=? AND $COMMIT`,
      [op.audit.action,op.audit.resource.replace(`${body.tenant_id}/`,''),op.code,body.tenant_id]],
    [`INSERT INTO tenancy_admin_requests(tenant_id,request_id,kind,request_hash,actor_ref,response,commit_id,created_at)
    SELECT ?,?,?,?,?,?,?,$TIME WHERE $COMMIT`,[s.tenant,body.request_id,kind,hash,by,JSON.stringify(op.data),id]]];
  try {
    await repo.commit(s.tenant,id,now,op.code,op.guard,op.guardArgs,writes,{admin,audit:{action:op.audit.action,resource:op.audit.resource}});
  } catch(e) {
    const old=await replay(repo,s,body,hash,by,kind);
    if(old)return old;
    throw e;
  }
  return{status:op.status,data:op.data};
}
