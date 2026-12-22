import { HttpError, digest } from '../src/security.js';
import { uuid } from './crypto.js';
import { TENANT_PERMISSIONS } from './tenancy.js';
import { actorRef } from './support/contracts.js';

// 運営側テナント管理: self scope の operator_owner のみが呼べる内部admin API。
// console.js の既存 identity.guard(operator_owner)と commit の admin 認可で権限を担保し、
// 対象tenantはbodyで明示指定する(クライアント申告のscopeを信用しない)。
// 全書込みは repo.commit の単一batchで、request_commits挿入・guard・auditと不可分。

const id=v=>typeof v==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(v);
const envName=v=>typeof v==='string'&&/^[a-z0-9_-]{1,32}$/.test(v);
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
const KINDS=['tenants','installations','members','grants','grants/revoke','contracts/lifecycle'];

function pick(b,required,optional=[]) {
  if(!b||typeof b!=='object'||Array.isArray(b))bad();
  const allowed=new Set([...required,...optional]);
  if(required.some(k=>!Object.hasOwn(b,k))||Object.keys(b).some(k=>!allowed.has(k)))bad();
}
const grantInsert=(t,gid,issuer,subject,installation,environment,scope,device,permission,realm,ttl)=>
  [`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at)
    SELECT ?,?,?,?,?,?,?,?,?, (SELECT policy_epoch FROM tenant_contracts WHERE tenant_id=?),?, $TIME, $TIME+?*86400000, NULL, $TIME WHERE $COMMIT`,
    [t,gid,issuer,subject,installation,environment,scope,device,permission,t,realm,ttl]];

async function build(kind,b,env,repo,now) {
  const db=repo.db,one=async(sql,args=[])=>db.prepare(sql).bind(...args).first();
  // 'self' は運営者自身のtenantで、顧客tenant管理の対象外。grant/membershipをselfへ発行すると
  // adminScopeGuardの第2経路(self以外のtenant_admin+grant判定)を通じてself scopeの読取権を拡げ得るため拒否する。
  if(b&&b.tenant_id==='self')throw new HttpError(403,'SCOPE_DENIED');
  if(kind==='tenants') {
    pick(b,['request_id','tenant_id','installation_id','environment','display_name','admin_issuer','admin_subject','permissions','ttl_days']);
    const{tenant_id,installation_id,environment,display_name,admin_issuer,admin_subject,permissions,ttl_days}=b;
    if(!id(tenant_id)||!id(installation_id)||!envName(environment)||!text(display_name,200)||!text(admin_issuer,512)||!text(admin_subject,256))bad();
    if(!Array.isArray(permissions)||permissions.length<1||permissions.length>TENANT_PERMISSIONS.length||new Set(permissions).size!==permissions.length||permissions.some(p=>!TENANT_PERMISSIONS.includes(p)))bad();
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
        ...permissions.map((p,i)=>grantInsert(tenant_id,grantIds[i],admin_issuer,admin_subject,installation_id,environment,'installation',null,p,env.REALM_EPOCH,ttl_days)),
      ]};
  }
  if(kind==='installations') {
    pick(b,['request_id','tenant_id','installation_id','environment','display_name']);
    const{tenant_id,installation_id,environment,display_name}=b;
    if(!id(tenant_id)||!id(installation_id)||!envName(environment)||!text(display_name,200))bad();
    return {status:201,code:'installation_added',guard:`EXISTS(SELECT 1 FROM tenants WHERE tenant_id=?) AND NOT EXISTS(SELECT 1 FROM installations WHERE tenant_id=? AND installation_id=?)`,guardArgs:[tenant_id,tenant_id,installation_id],
      audit:{action:'TENANCY_INSTALLATION_ADDED',resource:`${tenant_id}/${installation_id}`},
      data:{code:'installation_added',tenant_id,installation_id,environment},
      writes:[[`INSERT INTO installations(tenant_id,installation_id,environment,display_name) SELECT ?,?,?,? WHERE $COMMIT`,[tenant_id,installation_id,environment,display_name]]]};
  }
  if(kind==='members') {
    pick(b,['request_id','tenant_id','issuer','subject','action'],['role']);
    const{tenant_id,issuer,subject,action}=b;
    if(!id(tenant_id)||!text(issuer,512)||!text(subject,256)||!['grant','revoke'].includes(action))bad();
    const resource=`${tenant_id}/${subject}`;
    if(action==='grant') {
      if(!MEMBER_ROLES.includes(b.role))bad();
      return {status:200,code:'member_granted',guard:`EXISTS(SELECT 1 FROM tenants WHERE tenant_id=?)`,guardArgs:[tenant_id],
        audit:{action:'TENANCY_MEMBER_GRANTED',resource},
        data:{code:'member_granted',tenant_id,issuer,subject,role:b.role},
        writes:[[`INSERT INTO admin_memberships(tenant_id,issuer,subject,role,active) SELECT ?,?,?,?,1 WHERE $COMMIT
          ON CONFLICT(tenant_id,issuer,subject) DO UPDATE SET role=excluded.role,active=1`,[tenant_id,issuer,subject,b.role]]]};
    }
    if(b.role!==undefined)bad();
    return {status:200,code:'member_revoked',guard:`EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=?)`,guardArgs:[tenant_id,issuer,subject],
      audit:{action:'TENANCY_MEMBER_REVOKED',resource},
      data:{code:'member_revoked',tenant_id,issuer,subject},
      writes:[[`UPDATE admin_memberships SET active=0 WHERE tenant_id=? AND issuer=? AND subject=? AND $COMMIT`,[tenant_id,issuer,subject]]]};
  }
  if(kind==='grants') {
    pick(b,['request_id','tenant_id','issuer','subject','installation_id','environment','permission','scope_kind','ttl_days'],['device_id']);
    const{tenant_id,issuer,subject,installation_id,environment,permission,scope_kind,ttl_days}=b;
    if(!id(tenant_id)||!text(issuer,512)||!text(subject,256)||!id(installation_id)||!envName(environment))bad();
    if(!TENANT_PERMISSIONS.includes(permission)||!['installation','device'].includes(scope_kind)||!int(ttl_days)||ttl_days<1||ttl_days>365)bad();
    const device=scope_kind==='device'?b.device_id??null:null;
    if(scope_kind==='device'?!uuid(device):b.device_id!==undefined&&b.device_id!==null)bad();
    if(!epoch(env.REALM_EPOCH))throw new HttpError(403,'SCOPE_DENIED');
    const grantId=crypto.randomUUID();
    const guard=`EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=?)
      AND EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1)
      AND EXISTS(SELECT 1 FROM installations WHERE tenant_id=? AND installation_id=? AND environment=?)
      ${scope_kind==='device'?'AND EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=?)':''}`;
    const guardArgs=[tenant_id,tenant_id,issuer,subject,tenant_id,installation_id,environment,...(scope_kind==='device'?[tenant_id,device,installation_id,environment]:[])];
    return {status:200,code:'grant_issued',guard,guardArgs,
      audit:{action:'TENANCY_GRANT_ISSUED',resource:grantId},
      data:{code:'grant_issued',tenant_id,grant_id:grantId,permission,scope_kind},
      writes:[grantInsert(tenant_id,grantId,issuer,subject,installation_id,environment,scope_kind,device,permission,env.REALM_EPOCH,ttl_days)]};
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
    pick(b,['request_id','tenant_id','target'],[...CONSENT_FIELDS,'currency']);
    const{tenant_id,target}=b;
    if(!id(tenant_id)||!['active','stopping','revoked'].includes(target))bad();
    const contract=await one('SELECT state,consent_expires_at,consented_at FROM tenant_contracts WHERE tenant_id=?',[tenant_id]);
    if(!contract)throw new HttpError(404,'NOT_FOUND');
    const state=contract.state,consentKeys=CONSENT_FIELDS.filter(k=>Object.hasOwn(b,k));
    const activate=target==='active'&&state==='draft',resume=target==='active'&&state==='stopping';
    const stop=target==='stopping'&&state==='active',revoke=target==='revoked'&&['draft','active','stopping'].includes(state);
    if(!activate&&!resume&&!stop&&!revoke)conflict();
    if(!activate&&(consentKeys.length||Object.hasOwn(b,'currency')))bad();
    let code='contract_'+(activate?'activated':resume?'resumed':stop?'stopping':'revoked'),write,guard,guardArgs;
    if(activate) {
      for(const k of CONSENT_TEXT)if(!text(b[k],1024))bad();
      if(!int(b.consented_at)||!int(b.consent_expires_at)||b.consent_expires_at<=b.consented_at||b.consented_at>now||b.consent_expires_at<=now)bad();
      if(!int(b.monthly_cost_limit_minor)||b.monthly_cost_limit_minor<0)bad();
      if(b.currency!==undefined&&!LIFECYCLE_CURRENCIES.includes(b.currency))bad();
      const args=[b.consent_revision,b.consent_scope,b.consented_at,b.consent_expires_at,b.administrator_ref,b.maintenance_ref,b.notification_ref,b.incident_ref,b.stop_ref,b.return_delete_ref,b.backup_ref,b.monthly_cost_limit_minor,b.currency??'JPY',tenant_id];
      write=[`UPDATE tenant_contracts SET state='active',consent_revision=?,consent_scope=?,consented_at=?,consent_expires_at=?,administrator_ref=?,maintenance_ref=?,notification_ref=?,incident_ref=?,stop_ref=?,return_delete_ref=?,backup_ref=?,monthly_cost_limit_minor=?,currency=?,updated_at=$TIME
        WHERE tenant_id=? AND state='draft' AND $COMMIT`,args];
      guard=`EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state='draft')`;guardArgs=[tenant_id];
    } else if(resume) {
      write=[`UPDATE tenant_contracts SET state='active',updated_at=$TIME WHERE tenant_id=? AND state='stopping' AND consent_expires_at>(unixepoch()*1000) AND consented_at<=(unixepoch()*1000) AND $COMMIT`,[tenant_id]];
      guard=`EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state='stopping' AND consent_expires_at>(unixepoch()*1000) AND consented_at<=(unixepoch()*1000))`;guardArgs=[tenant_id];
    } else if(stop) {
      write=[`UPDATE tenant_contracts SET state='stopping',updated_at=$TIME WHERE tenant_id=? AND state='active' AND $COMMIT`,[tenant_id]];
      guard=`EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state='active')`;guardArgs=[tenant_id];
    } else {
      write=[`UPDATE tenant_contracts SET state='revoked',revoked_at=$TIME,updated_at=$TIME WHERE tenant_id=? AND state IN ('draft','active','stopping') AND $COMMIT`,[tenant_id]];
      guard=`EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state IN ('draft','active','stopping'))`;guardArgs=[tenant_id];
    }
    return {status:200,code,guard,guardArgs,audit:{action:'TENANCY_CONTRACT_LIFECYCLE',resource:tenant_id},
      data:{code,tenant_id,target_state:target,from_state:state},writes:[write]};
  }
  throw new HttpError(400,'UNKNOWN_ROUTE');
}

const replay=async(repo,s,body,hash,by,kind)=>{
  const old=await repo.one(s.tenant,'SELECT request_hash,kind,actor_ref,response FROM tenancy_admin_requests WHERE tenant_id=? AND request_id=?',[body.request_id]);
  if(!old)return null;
  if(old.request_hash!==hash||old.kind!==kind||old.actor_ref!==by)conflict();
  return{status:200,data:JSON.parse(old.response)};
};

export async function tenancyAdminMutation(path,body,env,s,repo,admin,id,now,{requestHash}={}) {
  const kind=path.startsWith('/admin/v1/tenancy/')?path.slice('/admin/v1/tenancy/'.length):'';
  if(!KINDS.includes(kind))throw new HttpError(400,'UNKNOWN_ROUTE');
  if(!body||typeof body!=='object'||Array.isArray(body)||!uuid(body.request_id))bad();
  const hash=requestHash??await digest(JSON.stringify(body));
  if(typeof hash!=='string'||!/^[0-9a-f]{64}$/.test(hash))bad();
  const by=await actorRef(admin),prior=await replay(repo,s,body,hash,by,kind);
  if(prior)return prior;
  const op=await build(kind,body,env,repo,now),commitId=crypto.randomUUID();
  const writes=[...op.writes,[`INSERT INTO tenancy_admin_requests(tenant_id,request_id,kind,request_hash,actor_ref,response,commit_id,created_at)
    SELECT ?,?,?,?,?,?,?,$TIME WHERE $COMMIT`,[s.tenant,body.request_id,kind,hash,by,JSON.stringify(op.data),commitId]]];
  try {
    await repo.commit(s.tenant,id,now,op.code,op.guard,op.guardArgs,writes,{admin,audit:{action:op.audit.action,resource:op.audit.resource}});
  } catch(e) {
    const old=await replay(repo,s,body,hash,by,kind);
    if(old)return old;
    throw e;
  }
  return{status:op.status,data:op.data};
}
