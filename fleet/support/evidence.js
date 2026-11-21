import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { adminScopeGuard } from '../tenancy.js';
import { caseGuard } from './cases.js';
import { signatureCodec } from './signature-codec.js';
import { canonical } from './contracts.js';

const NOW='(unixepoch()*1000)';
const check=(ok,status=400,code='INVALID_EVIDENCE')=>{if(!ok)throw new HttpError(status,code);};
const one=(repo,sql,args=[])=>repo.db.prepare(sql).bind(...args).first();
const rows=async(repo,sql,args=[])=>(await repo.db.prepare(sql).bind(...args).all()).results;
const all=(...guards)=>({sql:guards.map(g=>`(${g.sql})`).join(' AND '),args:guards.flatMap(g=>g.args)});
const roles=(s,admin)=>({sql:`EXISTS(SELECT 1 FROM admin_memberships m WHERE m.tenant_id=? AND m.issuer=? AND m.subject=? AND m.active=1 AND
  (m.tenant_id='self' AND m.role='operator_owner' OR m.tenant_id!='self' AND m.role IN ('tenant_admin','support_operator','auditor')))`,args:[s.tenant,admin.issuer,admin.subject]});

// 署名付きエビデンスパック: consent/approval/receipt/監査の現行スナップショットを
// manifestへ束ねてPS256で署名し、顧客・監査が独立検証できる形でexportする。
const codec=signatureCodec({purposes:['evidence-pack'],
  typed:async(purpose,payload)=>{
    exactFields(payload,['schema_version','pack_id','tenant','case_id','manifest_hash','issued_at','expires_at']);
    check(payload.schema_version==='sdc.evidence-pack.v1'&&uuid(payload.pack_id)
      &&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(payload.tenant)&&uuid(payload.case_id)
      &&/^[0-9a-f]{64}$/.test(payload.manifest_hash)&&Number.isSafeInteger(payload.issued_at)
      &&Number.isSafeInteger(payload.expires_at)&&payload.expires_at>payload.issued_at,401,'SUPPORT_SIGNATURE_INVALID');
    return payload;
  },
  expectedFields(expected,payload){
    for(const [key,value] of Object.entries(expected))check(payload[key]===value,'SUPPORT_SIGNATURE_SCOPE_DENIED');
  },expectedRejectCode:'SUPPORT_SIGNATURE_INVALID'});

export const verifyEvidencePack=(envelope,options)=>codec.verify(envelope,options);

export async function exportEvidencePack(body,env,s,repo,admin,id,now,{signing}={}) {
  exactFields(body,['case_id','device_id']);check(uuid(body.case_id)&&uuid(body.device_id),403,'SCOPE_DENIED');
  check(env.SUPPORT_ENABLED==='true'&&typeof env.REALM_EPOCH==='string',403,'SCOPE_DENIED');
  check(signing&&typeof signing.kid==='string',503,'SUPPORT_SIGNING_UNAVAILABLE');
  repo.tenant(s.tenant);
  const guard=all(adminScopeGuard(env,s,admin,{permission:'support.read',device:body.device_id}),roles(s,admin),
    caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.read'}));
  const c=await one(repo,`SELECT c.* FROM support_cases c WHERE c.tenant_id=? AND c.case_id=? AND c.device_id=? AND (${guard.sql})`,[s.tenant,body.case_id,body.device_id,...guard.args]);
  check(c,403,'SCOPE_DENIED');
  const [consents,assignees,requests,operations]=await Promise.all([
    rows(repo,`SELECT consent_id,case_epoch,consent_revision,diagnostic_ids,local_consent_epoch,approved_by,approver_issuer,not_before,expires_at,revoked_at,issued_at
      FROM support_case_consents WHERE tenant_id=? AND case_id=? AND (${guard.sql}) ORDER BY case_epoch`,[s.tenant,c.case_id,...guard.args]),
    rows(repo,`SELECT actor_ref,permission,case_epoch,issuer,not_before,expires_at,revoked_at FROM support_case_assignees
      WHERE tenant_id=? AND case_id=? AND (${guard.sql}) ORDER BY actor_ref,permission`,[s.tenant,c.case_id,...guard.args]),
    rows(repo,`SELECT request_id,kind,payload_hash,actor_ref,response,created_at FROM support_case_requests
      WHERE tenant_id=? AND case_id=? AND (${guard.sql}) ORDER BY created_at`,[s.tenant,c.case_id,...guard.args]),
    rows(repo,`SELECT operation_id,state,intent_hash,approval_hash,payload_hash,receipt_id,created_at FROM support_operations
      WHERE tenant_id=? AND case_id=? AND (${guard.sql}) ORDER BY created_at`,[s.tenant,c.case_id,...guard.args]),
  ]);
  const hasChain=await one(repo,"SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='audit_chain_state'");
  const audit=await rows(repo,`SELECT audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at,entry_hash
    FROM audit_events WHERE tenant_id=? AND (resource_id=? OR resource_id IN(SELECT operation_id FROM support_operations WHERE tenant_id=? AND case_id=?))
    ORDER BY created_at,audit_id LIMIT 500`,[s.tenant,c.case_id,s.tenant,c.case_id]);
  const chain=hasChain?await one(repo,'SELECT last_seq,head_hash FROM audit_chain_state WHERE tenant_id=?',[s.tenant]):null;
  const manifest={schema_version:'sdc.evidence-pack-manifest.v1',tenant:s.tenant,installation:s.installation,environment:s.environment,
    case:{case_id:c.case_id,device_id:c.device_id,purpose_code:c.purpose_code,state:c.state,case_epoch:c.case_epoch,
      created_by:c.created_by,created_at:c.created_at,expires_at:c.expires_at,closed_at:c.closed_at,customer_confirmed:Boolean(c.customer_confirmed)},
    consents,assignees,requests,operations,audit,audit_chain_head:chain??null,generated_at:now};
  const packId=crypto.randomUUID();
  const payload={schema_version:'sdc.evidence-pack.v1',pack_id:packId,tenant:s.tenant,case_id:c.case_id,
    manifest_hash:await digest(canonical(manifest)),issued_at:now,expires_at:now+366*86400000};
  const envelope=await codec.sign(payload,{purpose:'evidence-pack',kid:signing.kid,privateKey:signing.privateKey,keys:signing.keys,now});
  // 出口でも現行権限を再確認(読み取りから署名までの間の失効を拾う)した上で監査に残す。
  await repo.commit(s.tenant,id,now,'evidence_pack_exported',guard.sql,guard.args,[],{admin:{...admin,guard:all(adminScopeGuard(env,s,admin,{permission:'support.read',device:body.device_id}),{sql:'1=1',args:[]})},audit:{action:'SUPPORT_EVIDENCE_EXPORTED',resource:c.case_id}});
  return {status:200,data:{code:'evidence_pack',manifest,envelope}};
}
