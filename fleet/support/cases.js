import { HttpError, exactFields, digest, strictJSON } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { adminScopeGuard, tenantRealmGuard } from '../tenancy.js';
import { actorRef, canonical, SUPPORT_CONSENT, DIAGNOSTIC_IDS, PURPOSE_CODES } from './contracts.js';

const NOW='(unixepoch()*1000)',PERIOD=1800000,RETENTION=7*86400000;
const check=(ok,status=400,code='INVALID_CASE')=>{if(!ok)throw new HttpError(status,code);};
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const epoch=v=>Number.isSafeInteger(v)&&v>=1;
const one=(repo,sql,args=[])=>repo.db.prepare(sql).bind(...args).first();
const rows=async(repo,sql,args=[]) => (await repo.db.prepare(sql).bind(...args).all()).results;
const all=(...guards)=>({sql:guards.map(g=>`(${g.sql})`).join(' AND '),args:guards.flatMap(g=>g.args)});
function scope(env,s) {
  check(env.SUPPORT_ENABLED==='true'&&typeof env.REALM_EPOCH==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(env.REALM_EPOCH),403,'SCOPE_DENIED');
  return tenantRealmGuard(env,s);
}
function identity(actor) {
  check(actor&&typeof actor.issuer==='string'&&actor.issuer.length<=512&&typeof actor.subject==='string'&&actor.subject.length>0&&actor.subject.length<=256,403,'SCOPE_DENIED');
}
// Stored actor authority deliberately has no manufactured or retained JWT expiry.
function actorAuthority(s,actor,permission,{approver=false,assignee=false}={}) {
  if(!assignee)identity(actor);
  const roles=approver?['tenant_admin']:permission==='support.read'?['tenant_admin','support_operator','auditor']:['tenant_admin','support_operator'];
  return {sql:`EXISTS(SELECT 1 FROM admin_memberships m WHERE m.tenant_id=? AND m.issuer=${assignee?'ca.issuer':'?'} AND m.subject=${assignee?'ca.subject':'?'} AND m.active=1 AND
    (m.tenant_id='self' AND m.role='operator_owner' OR m.tenant_id!='self' AND m.role IN (${roles.map(()=>'?').join(',')}) AND
      EXISTS(SELECT 1 FROM admin_scope_grants g JOIN tenant_contracts tc ON tc.tenant_id=g.tenant_id WHERE g.tenant_id=m.tenant_id
      AND g.issuer=m.issuer AND g.subject=m.subject AND g.permission=? AND g.installation_id=? AND g.environment=?
      AND g.policy_epoch=tc.policy_epoch AND g.realm_epoch=? AND g.revoked_at IS NULL AND g.not_before<=${NOW} AND g.expires_at>${NOW}
      AND (g.scope_kind='installation' OR g.scope_kind='device' AND g.device_id=?))))`,
  args:[s.tenant,...(assignee?[]:[actor.issuer,actor.subject]),...roles,permission,s.installation,s.environment,s.realm_epoch,s.device_id]};
}
// Fixed ca alias keeps a bounded operator set on the same current authority predicate.
export function caseAssigneeGuard(env,s,{caseId,deviceId,caseEpoch}) {
  check(uuid(caseId)&&uuid(deviceId)&&epoch(caseEpoch),403,'SCOPE_DENIED');scope(env,s);
  const authority=actorAuthority({...s,device_id:deviceId,realm_epoch:env.REALM_EPOCH},null,'support.operate',{assignee:true});
  return {sql:`ca.tenant_id=? AND ca.case_id=? AND ca.permission='case.operate' AND ca.case_epoch=?
    AND ca.revoked_at IS NULL AND ca.not_before<=${NOW} AND ca.expires_at>${NOW} AND (${authority.sql})`,
  args:[s.tenant,caseId,caseEpoch,...authority.args]};
}
function adminGuard(env,s,admin,{device=null,alias=null,approver=false,write=false}={}) {
  scope(env,s);identity(admin);
  check(!write||Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');
  const grant=adminScopeGuard(env,s,admin,{permission:alias?.permission??'support.operate',device,resourceAlias:alias?.name??null});
  let roles={sql:'1=1',args:[]};
  if(s.tenant==='self'||approver)roles={sql:"EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role=?)",args:[s.tenant,admin.issuer,admin.subject,s.tenant==='self'?'operator_owner':'tenant_admin']};
  return all(grant,roles);
}
function caseBase(env,s,caseId,deviceId) {
  check(uuid(caseId)&&uuid(deviceId),403,'SCOPE_DENIED');
  const realm=scope(env,s);
  return {sql:`c.tenant_id=? AND c.case_id=? AND c.device_id=? AND c.installation_id=? AND c.environment=? AND c.realm_epoch=? AND (${realm.sql})
    AND EXISTS(SELECT 1 FROM devices d WHERE d.tenant_id=c.tenant_id AND d.device_id=c.device_id AND d.installation_id=c.installation_id AND d.environment=c.environment
    AND d.state='active' AND d.policy_epoch=c.device_epoch)
    AND (c.tenant_id='self' AND c.policy_epoch=1 OR EXISTS(SELECT 1 FROM tenant_contracts tc WHERE tc.tenant_id=c.tenant_id AND tc.policy_epoch=c.policy_epoch AND tc.state='active'))`,
  args:[s.tenant,caseId,deviceId,s.installation,s.environment,env.REALM_EPOCH,...realm.args]};
}

/** SQL predicate for a primary SELECT or admission CAS; never authorize from its snapshot alone. */
export function caseGuard(env,s,{caseId,deviceId,actor,permission='case.operate',diagnosticId=null,caseEpoch=null,consentEpoch=null}) {
  check(['case.read','case.operate','case.approve'].includes(permission)&&(!diagnosticId||DIAGNOSTIC_IDS.includes(diagnosticId)),403,'SCOPE_DENIED');
  check(caseEpoch===null||epoch(caseEpoch),403,'SCOPE_DENIED');check(consentEpoch===null||epoch(consentEpoch),403,'SCOPE_DENIED');
  const base=caseBase(env,s,caseId,deviceId),a={...s,device_id:deviceId,realm_epoch:env.REALM_EPOCH};
  const authority=actorAuthority(a,actor,permission==='case.read'?'support.read':'support.operate',{approver:permission==='case.approve'});
  let sql=`EXISTS(SELECT 1 FROM support_cases c WHERE (${base.sql}) AND (${authority.sql}) AND c.content_expires_at>${NOW}`;
  const args=[...base.args,...authority.args];
  if(permission!=='case.approve') {
    sql+=` AND EXISTS(SELECT 1 FROM support_case_assignees ca WHERE ca.tenant_id=c.tenant_id AND ca.case_id=c.case_id AND ca.issuer=? AND ca.subject=?
      AND ca.permission=? AND ca.revoked_at IS NULL AND ca.not_before<=${NOW} AND ca.expires_at>${NOW}${permission==='case.operate'?' AND ca.case_epoch=c.case_epoch':''})`;
    args.push(actor.issuer,actor.subject,permission);
  }
  if(caseEpoch!==null){sql+=' AND c.case_epoch=?';args.push(caseEpoch);}
  if(permission!=='case.read') {
    sql+=` AND c.state='open' AND c.expires_at>${NOW} AND EXISTS(SELECT 1 FROM support_case_consents cc
      WHERE cc.tenant_id=c.tenant_id AND cc.case_id=c.case_id AND cc.device_id=c.device_id AND cc.installation_id=c.installation_id AND cc.environment=c.environment
      AND cc.case_epoch=c.case_epoch AND cc.realm_epoch=c.realm_epoch AND cc.policy_epoch=c.policy_epoch AND cc.consent_revision=?
      AND cc.revoked_at IS NULL AND cc.not_before<=${NOW} AND cc.expires_at>${NOW}
      AND EXISTS(SELECT 1 FROM admin_memberships am WHERE am.tenant_id=c.tenant_id AND am.issuer=cc.approver_issuer AND am.subject=cc.approver_subject AND am.active=1
        AND (am.tenant_id='self' AND am.role='operator_owner' OR am.tenant_id!='self' AND am.role='tenant_admin' AND EXISTS(
          SELECT 1 FROM admin_scope_grants ag WHERE ag.tenant_id=c.tenant_id AND ag.issuer=am.issuer AND ag.subject=am.subject
          AND ag.permission='support.operate' AND ag.installation_id=c.installation_id AND ag.environment=c.environment AND ag.realm_epoch=c.realm_epoch
          AND ag.policy_epoch=c.policy_epoch AND ag.revoked_at IS NULL AND ag.not_before<=${NOW} AND ag.expires_at>${NOW}
          AND (ag.scope_kind='installation' OR ag.scope_kind='device' AND ag.device_id=c.device_id))))`;
    args.push(SUPPORT_CONSENT);
    if(consentEpoch!==null){sql+=' AND cc.local_consent_epoch=?';args.push(consentEpoch);}
    if(diagnosticId!==null){sql+=" AND CASE WHEN json_valid(cc.diagnostic_ids) THEN EXISTS(SELECT 1 FROM json_each(cc.diagnostic_ids) WHERE type='text' AND value=?) ELSE 0 END";args.push(diagnosticId);}
    sql+=')';
  }
  return {sql:sql+')',args};
}

async function management(body,env,s,repo,admin,{approver=false,read=false}={}) {
  repo.tenant(s.tenant);check(uuid(body.case_id),403,'SCOPE_DENIED');
  const selection=adminGuard(env,s,admin,{alias:{name:'d',permission:read?'support.read':'support.operate'},approver,write:!read});
  const row=await one(repo,`SELECT c.* FROM support_cases c JOIN devices d ON d.tenant_id=c.tenant_id AND d.device_id=c.device_id
    WHERE c.tenant_id=? AND c.case_id=? AND c.installation_id=? AND c.environment=? AND (${selection.sql})`,[s.tenant,body.case_id,s.installation,s.environment,...selection.args]);
  check(row,403,'SCOPE_DENIED');
  const authorization=adminGuard(env,s,admin,{device:row.device_id,alias:{permission:read?'support.read':'support.operate'},approver,write:!read});
  const base=caseBase(env,s,row.case_id,row.device_id);
  return {row,authorization,guard:{sql:`EXISTS(SELECT 1 FROM support_cases c WHERE ${base.sql})`,args:base.args}};
}
async function requestHash(body,options) {
  if(options?.requestHash!==undefined){check(hex(options.requestHash));return options.requestHash;}
  return digest(canonical(body));
}
async function replay(repo,s,id,hash,actor,guard) {
  const prior=await one(repo,`SELECT response,payload_hash,actor_ref FROM support_case_requests WHERE tenant_id=? AND request_id=? AND (${guard.sql})`,[s.tenant,id,...guard.args]);
  if(!prior)return null;
  check(prior.actor_ref===actor,403,'SCOPE_DENIED');check(prior.payload_hash===hash,409,'CASE_CONFLICT');
  return strictJSON(prior.response);
}
const record=(s,kind,id,caseId,hash,actor,responseSQL,responseArgs)=>[
  `INSERT INTO support_case_requests(tenant_id,request_id,case_id,kind,payload_hash,actor_ref,response,created_at) SELECT ?,?,?,?,?,?,${responseSQL},$TIME WHERE $COMMIT`,
  [s.tenant,id,caseId,kind,hash,actor,...responseArgs],
];
async function commit(repo,s,admin,authorization,guard,id,hash,actor,kind,caseId,writes) {
  const audited=[...writes,["INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at) SELECT ?,?,'admin',?,?,?,(SELECT case_epoch FROM support_cases WHERE tenant_id=? AND case_id=?),?,$TIME WHERE $COMMIT",
    [s.tenant,crypto.randomUUID(),actor,'SUPPORT_CASE_'+kind.toUpperCase(),caseId,s.tenant,caseId,'case_'+kind]]];
  try {await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'case_'+kind,`${guard.sql} AND NOT EXISTS(SELECT 1 FROM support_case_requests WHERE tenant_id=? AND request_id=?)`,[...guard.args,s.tenant,id],audited,
    {admin:{...admin,guard:authorization}});}
  catch(error) {
    const saved=await replay(repo,s,id,hash,actor,authorization);if(saved)return saved;
    throw error;
  }
  const saved=await replay(repo,s,id,hash,actor,authorization);check(saved,409,'CASE_CONFLICT');return saved;
}

export async function openCase(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['case_id','device_id','product','purpose_code']);
  check(uuid(body.case_id)&&uuid(body.device_id)&&body.product==='hermes-mcs'&&PURPOSE_CODES.includes(body.purpose_code));repo.tenant(s.tenant);
  const authorization=adminGuard(env,s,admin,{device:body.device_id,write:true}),actor=await actorRef(admin),hash=await requestHash(body,options);
  const prior=await replay(repo,s,body.case_id,hash,actor,authorization);if(prior)return prior;
  const device=await one(repo,`SELECT d.policy_epoch AS device_epoch,COALESCE(tc.policy_epoch,1) AS policy_epoch FROM devices d LEFT JOIN tenant_contracts tc ON tc.tenant_id=d.tenant_id
    WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active' AND (${authorization.sql})`,[s.tenant,body.device_id,s.installation,s.environment,...authorization.args]);
  check(device,403,'SCOPE_DENIED');
  const guard={sql:`EXISTS(SELECT 1 FROM devices d LEFT JOIN tenant_contracts tc ON tc.tenant_id=d.tenant_id WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=?
    AND d.state='active' AND d.policy_epoch=? AND COALESCE(tc.policy_epoch,1)=?) AND NOT EXISTS(SELECT 1 FROM support_cases WHERE tenant_id=? AND case_id=?)`,args:[s.tenant,body.device_id,s.installation,s.environment,device.device_epoch,device.policy_epoch,s.tenant,body.case_id]};
  return commit(repo,s,admin,authorization,guard,body.case_id,hash,actor,'open',body.case_id,[
    [`INSERT INTO support_cases(tenant_id,case_id,installation_id,environment,device_id,product,purpose_code,state,case_epoch,policy_epoch,device_epoch,realm_epoch,created_by,creator_issuer,creator_subject,created_at,expires_at,content_expires_at)
      SELECT ?,?,?,?,?,?,?,'open',1,?,?,?,?,?,?,$TIME,$TIME+${PERIOD},$TIME+${RETENTION} WHERE $COMMIT`,[s.tenant,body.case_id,s.installation,s.environment,body.device_id,body.product,body.purpose_code,device.policy_epoch,device.device_epoch,env.REALM_EPOCH,actor,admin.issuer,admin.subject]],
    ...['case.read','case.operate'].map(permission=>[`INSERT INTO support_case_assignees(tenant_id,case_id,actor_ref,permission,assignment_id,case_epoch,issuer,subject,not_before,expires_at)
      SELECT ?,?,?,?,?,1,?,?,$TIME,$TIME+${permission==='case.read'?RETENTION:PERIOD} WHERE $COMMIT`,[s.tenant,body.case_id,actor,permission,body.case_id,admin.issuer,admin.subject]]),
    record(s,'open',body.case_id,body.case_id,hash,actor,"json_object('status',201,'data',json_object('code','case_opened','case_id',?,'case_epoch',1,'expires_at',$TIME+1800000,'content_expires_at',$TIME+604800000))",[body.case_id]),
  ]);
}

export async function consentCase(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['consent_id','case_id','case_epoch','consent_revision','diagnostic_ids','local_consent_epoch']);
  check(uuid(body.consent_id)&&uuid(body.case_id)&&epoch(body.case_epoch)&&epoch(body.local_consent_epoch)&&body.consent_revision===SUPPORT_CONSENT);
  check(Array.isArray(body.diagnostic_ids)&&body.diagnostic_ids.length>=1&&body.diagnostic_ids.length<=DIAGNOSTIC_IDS.length&&new Set(body.diagnostic_ids).size===body.diagnostic_ids.length&&body.diagnostic_ids.every(x=>DIAGNOSTIC_IDS.includes(x)));
  const x=await management(body,env,s,repo,admin,{approver:true}),actor=await actorRef(admin),hash=await requestHash(body,options);
  const prior=await replay(repo,s,body.consent_id,hash,actor,x.authorization);if(prior)return prior;
  const previous=await one(repo,'SELECT COUNT(*) AS n,COALESCE(MAX(local_consent_epoch),0) AS local_epoch FROM support_case_consents WHERE tenant_id=? AND case_id=?',[s.tenant,body.case_id]);
  const renewed=previous.n>0,next=body.case_epoch+Number(renewed);
  check(Number.isSafeInteger(next),409,'CASE_CONFLICT');
  const guard=all(x.guard,{sql:`EXISTS(SELECT 1 FROM support_cases WHERE tenant_id=? AND case_id=? AND state='open' AND case_epoch=? AND content_expires_at>$NOW
    ${renewed?'':'AND expires_at>$NOW'}) AND (SELECT COUNT(*) FROM support_case_consents WHERE tenant_id=? AND case_id=?)=?
    AND NOT EXISTS(SELECT 1 FROM support_case_consents WHERE tenant_id=? AND case_id=? AND local_consent_epoch>=?)`,args:[s.tenant,body.case_id,body.case_epoch,s.tenant,body.case_id,previous.n,s.tenant,body.case_id,body.local_consent_epoch]});
  const expires=renewed?`MIN($TIME+${PERIOD},(SELECT content_expires_at FROM support_cases WHERE tenant_id=? AND case_id=?))`:'(SELECT expires_at FROM support_cases WHERE tenant_id=? AND case_id=?)';
  return commit(repo,s,admin,x.authorization,guard,body.consent_id,hash,actor,'consent',body.case_id,[
    ['UPDATE support_case_consents SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND case_id=? AND $COMMIT',[s.tenant,body.case_id]],
    [`UPDATE support_cases SET case_epoch=?,expires_at=${expires} WHERE tenant_id=? AND case_id=? AND $COMMIT`,[next,s.tenant,body.case_id,s.tenant,body.case_id]],
    [`INSERT INTO support_case_consents(tenant_id,consent_id,case_id,installation_id,environment,device_id,case_epoch,policy_epoch,realm_epoch,consent_revision,diagnostic_ids,local_consent_epoch,approved_by,approver_issuer,approver_subject,issued_at,not_before,expires_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,$TIME,$TIME,c.expires_at FROM support_cases c WHERE c.tenant_id=? AND c.case_id=? AND $COMMIT`,[s.tenant,body.consent_id,body.case_id,s.installation,s.environment,x.row.device_id,next,x.row.policy_epoch,env.REALM_EPOCH,SUPPORT_CONSENT,canonical(body.diagnostic_ids),body.local_consent_epoch,actor,admin.issuer,admin.subject,s.tenant,body.case_id]],
    record(s,'consent',body.consent_id,body.case_id,hash,actor,"json_object('status',200,'data',json_object('code','case_consented','case_id',?,'case_epoch',?,'local_consent_epoch',?,'expires_at',(SELECT expires_at FROM support_cases WHERE tenant_id=? AND case_id=?)))",[body.case_id,next,body.local_consent_epoch,s.tenant,body.case_id]),
  ]);
}

export async function assignCase(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['assignment_id','case_id','case_epoch','assignee_ref','permissions','enabled']);
  check(uuid(body.assignment_id)&&uuid(body.case_id)&&epoch(body.case_epoch)&&hex(body.assignee_ref)&&typeof body.enabled==='boolean');
  check(Array.isArray(body.permissions)&&body.permissions.length>=1&&body.permissions.length<=2&&new Set(body.permissions).size===body.permissions.length&&body.permissions.every(x=>['case.read','case.operate'].includes(x)));
  const x=await management(body,env,s,repo,admin,{approver:true}),actor=await actorRef(admin),hash=await requestHash(body,options);
  const prior=await replay(repo,s,body.assignment_id,hash,actor,x.authorization);if(prior)return prior;
  const members=await rows(repo,'SELECT issuer,subject FROM admin_memberships WHERE tenant_id=? AND active=1 ORDER BY issuer,subject LIMIT 101',[s.tenant]);
  check(members.length<=100,403,'SCOPE_DENIED');let target=null;
  for(const member of members)if(await actorRef(member)===body.assignee_ref)target=member;
  check(target,403,'SCOPE_DENIED');
  const targetScope={...s,device_id:x.row.device_id,realm_epoch:env.REALM_EPOCH};
  const targetGuards=body.enabled?body.permissions.map(p=>actorAuthority(targetScope,target,p==='case.read'?'support.read':'support.operate')):[];
  const active=body.permissions.includes('case.operate')&&body.enabled;
  const guard=all(x.guard,...targetGuards,{sql:`EXISTS(SELECT 1 FROM support_cases WHERE tenant_id=? AND case_id=? AND case_epoch=? AND content_expires_at>$NOW${active?" AND state='open' AND expires_at>$NOW":''})`,args:[s.tenant,body.case_id,body.case_epoch]});
  return commit(repo,s,admin,x.authorization,guard,body.assignment_id,hash,actor,'assign',body.case_id,[
    ...body.permissions.map(permission=>[`INSERT INTO support_case_assignees(tenant_id,case_id,actor_ref,permission,assignment_id,case_epoch,issuer,subject,not_before,expires_at,revoked_at)
      SELECT ?,?,?,?,?,?,?,?,MIN($TIME,c.${permission==='case.read'?'content_expires_at':'expires_at'}-1),c.${permission==='case.read'?'content_expires_at':'expires_at'},CASE WHEN ?=1 THEN NULL ELSE $TIME END FROM support_cases c WHERE c.tenant_id=? AND c.case_id=? AND $COMMIT
      ON CONFLICT(tenant_id,case_id,actor_ref,permission) DO UPDATE SET assignment_id=excluded.assignment_id,case_epoch=excluded.case_epoch,
      issuer=excluded.issuer,subject=excluded.subject,not_before=excluded.not_before,expires_at=excluded.expires_at,revoked_at=excluded.revoked_at`,[s.tenant,body.case_id,body.assignee_ref,permission,body.assignment_id,body.case_epoch,target.issuer,target.subject,Number(body.enabled),s.tenant,body.case_id]]),
    record(s,'assign',body.assignment_id,body.case_id,hash,actor,"json_object('status',200,'data',json_object('code','case_assigned','case_id',?,'case_epoch',?,'assignee_ref',?,'enabled',json(?)))",[body.case_id,body.case_epoch,body.assignee_ref,JSON.stringify(body.enabled)]),
  ]);
}

export async function closeCase(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['close_id','case_id','case_epoch','state','customer_confirmed']);
  check(uuid(body.close_id)&&uuid(body.case_id)&&epoch(body.case_epoch)&&['closed','canceled'].includes(body.state)&&typeof body.customer_confirmed==='boolean');
  const x=await management(body,env,s,repo,admin,{approver:body.customer_confirmed}),actor=await actorRef(admin),hash=await requestHash(body,options);
  const prior=await replay(repo,s,body.close_id,hash,actor,x.authorization);if(prior)return prior;
  check(Number.isSafeInteger(body.case_epoch+1),409,'CASE_CONFLICT');
  const closer={sql:`EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role=?)
    OR EXISTS(SELECT 1 FROM support_case_assignees WHERE tenant_id=? AND case_id=? AND issuer=? AND subject=? AND permission='case.operate'
      AND case_epoch=? AND revoked_at IS NULL AND not_before<=$NOW AND expires_at>$NOW)`,args:[s.tenant,admin.issuer,admin.subject,s.tenant==='self'?'operator_owner':'tenant_admin',s.tenant,body.case_id,admin.issuer,admin.subject,body.case_epoch]};
  const guard=all(x.guard,closer,{sql:"EXISTS(SELECT 1 FROM support_cases WHERE tenant_id=? AND case_id=? AND state='open' AND case_epoch=?)",args:[s.tenant,body.case_id,body.case_epoch]});
  return commit(repo,s,admin,x.authorization,guard,body.close_id,hash,actor,'close',body.case_id,[
    ["UPDATE support_cases SET state=?,case_epoch=case_epoch+1,expires_at=MIN(expires_at,$TIME),closed_at=$TIME,customer_confirmed=? WHERE tenant_id=? AND case_id=? AND $COMMIT",[body.state,Number(body.customer_confirmed),s.tenant,body.case_id]],
    ['UPDATE support_case_consents SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND case_id=? AND $COMMIT',[s.tenant,body.case_id]],
    ["UPDATE support_case_assignees SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND case_id=? AND permission='case.operate' AND $COMMIT",[s.tenant,body.case_id]],
    record(s,'close',body.close_id,body.case_id,hash,actor,"json_object('status',200,'data',json_object('code','case_closed','case_id',?,'case_epoch',?,'state',?,'customer_confirmed',json(?)))",[body.case_id,body.case_epoch+1,body.state,JSON.stringify(body.customer_confirmed)]),
  ]);
}

export async function readCase(body,env,s,repo,admin) {
  exactFields(body,['case_id','device_id']);check(uuid(body.case_id)&&uuid(body.device_id),403,'SCOPE_DENIED');repo.tenant(s.tenant);
  const authorization=adminGuard(env,s,admin,{device:body.device_id,alias:{permission:'support.read'}});
  const guard=all(authorization,caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.read'}));
  const c=await one(repo,`SELECT c.* FROM support_cases c WHERE c.tenant_id=? AND c.case_id=? AND c.device_id=? AND (${guard.sql})`,[s.tenant,body.case_id,body.device_id,...guard.args]);
  check(c,403,'SCOPE_DENIED');
  const consent=await one(repo,`SELECT consent_id,case_epoch,consent_revision,diagnostic_ids,local_consent_epoch,approved_by,not_before,expires_at,revoked_at,
    CASE WHEN revoked_at IS NULL AND expires_at>${NOW} AND case_epoch=? AND ?='open' THEN 1 ELSE 0 END AS active
    FROM support_case_consents WHERE tenant_id=? AND case_id=? AND (${guard.sql}) ORDER BY case_epoch DESC LIMIT 1`,[c.case_epoch,c.state,s.tenant,c.case_id,...guard.args]);
  const assignees=await rows(repo,`SELECT actor_ref,permission,case_epoch,not_before,expires_at,revoked_at FROM support_case_assignees
    WHERE tenant_id=? AND case_id=? AND (${guard.sql}) ORDER BY actor_ref,permission LIMIT 200`,[s.tenant,c.case_id,...guard.args]);
  check(await one(repo,`SELECT 1 AS permitted WHERE ${guard.sql}`,guard.args),403,'SCOPE_DENIED');
  return {status:200,data:{code:'case_detail',case:{case_id:c.case_id,tenant:s.tenant,installation:s.installation,environment:s.environment,device_id:c.device_id,product:c.product,
    purpose_code:c.purpose_code,state:c.state==='open'&&c.expires_at<=repo.now()?'expired':c.state,case_epoch:c.case_epoch,created_by:c.created_by,created_at:c.created_at,
    expires_at:c.expires_at,content_expires_at:c.content_expires_at,closed_at:c.closed_at,customer_confirmed:Boolean(c.customer_confirmed)},
  consent:consent?{consent_id:consent.consent_id,case_epoch:consent.case_epoch,consent_revision:consent.consent_revision,diagnostic_ids:strictJSON(consent.diagnostic_ids),local_consent_epoch:consent.local_consent_epoch,
    approved_by:consent.approved_by,not_before:consent.not_before,expires_at:consent.expires_at,revoked_at:consent.revoked_at,active:Boolean(consent.active)}:null,assignees}};
}
