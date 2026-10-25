import { HttpError, exactFields, strictJSON } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { caseGuard, caseAssigneeGuard } from './cases.js';
import { canonical, actorRef, hashConsentBinding, validateConsentPreview, SUPPORT_CONSENT, CAPABILITY_REVISION } from './contracts.js';
import { signSupportPayload, verifySupportEnvelope } from './signatures.js';

const check=(ok,status=403,code='SCOPE_DENIED')=>{if(!ok)throw new HttpError(status,code);};

export async function consentPreviewContext(body,env,s,repo,auth,now) {
  const c=await repo.one(s.tenant,`SELECT c.*,cc.consent_id,cc.diagnostic_ids,cc.local_consent_epoch,cc.approved_by,
    cc.approver_issuer,cc.approver_subject,cc.not_before AS consent_not_before,cc.expires_at AS consent_expires_at,
    CASE WHEN c.tenant_id='self' THEN c.expires_at ELSE tc.consent_expires_at END AS monitoring_expires_at
    FROM support_cases c JOIN support_case_consents cc ON cc.tenant_id=c.tenant_id AND cc.case_id=c.case_id AND cc.case_epoch=c.case_epoch
    LEFT JOIN tenant_contracts tc ON tc.tenant_id=c.tenant_id
    WHERE c.tenant_id=? AND c.case_id=? AND c.device_id=? AND c.installation_id=? AND c.environment=?`,
  [body.case_id,auth.device,s.installation,s.environment]);
  check(c);
  const approved=caseGuard(env,s,{caseId:body.case_id,deviceId:auth.device,actor:{issuer:c.approver_issuer,subject:c.approver_subject},permission:'case.approve',caseEpoch:c.case_epoch,consentEpoch:c.local_consent_epoch});
  check(await repo.db.prepare('SELECT 1 AS permitted WHERE '+approved.sql).bind(...approved.args).first());
  check(c.approved_by===await actorRef({issuer:c.approver_issuer,subject:c.approver_subject}));
  const operators=caseAssigneeGuard(env,s,{caseId:body.case_id,deviceId:auth.device,caseEpoch:c.case_epoch});
  const members=await repo.rows(s.tenant,`SELECT ca.actor_ref,ca.issuer,ca.subject FROM support_case_assignees ca
    WHERE ca.tenant_id=? AND (${operators.sql}) ORDER BY ca.actor_ref LIMIT 17`,operators.args);
  check(members.length>0&&members.length<=16);
  for(const member of members)check(member.actor_ref===await actorRef(member));
  const enrolled=await repo.rows(s.tenant,`SELECT claim_id FROM enrollments WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND realm_epoch=? AND state='active' LIMIT 2`,
    [auth.device,s.installation,s.environment,env.REALM_EPOCH]);
  check(enrolled.length===1&&uuid(enrolled[0].claim_id));
  const consentExpires=Math.min(c.expires_at,c.consent_expires_at,c.monitoring_expires_at);
  const payload={schema_version:'sdc.support.consent-preview.v1',preview_id:body.preview_id,product:'hermes-mcs',audience:env.AUDIENCE,
    tenant:s.tenant,installation:s.installation,device_id:auth.device,environment:s.environment,case_id:body.case_id,
    claim_id:enrolled[0].claim_id,key_id:auth.key,purpose_code:c.purpose_code,capability_revision:CAPABILITY_REVISION,
    diagnostic_ids:strictJSON(c.diagnostic_ids).sort(),operator_refs:members.map(m=>m.actor_ref),approved_by:c.approved_by,
    consent_revision:SUPPORT_CONSENT,realm_epoch:env.REALM_EPOCH,policy_epoch:c.policy_epoch,device_epoch:c.device_epoch,
    case_epoch:c.case_epoch,local_consent_epoch:c.local_consent_epoch,issued_at:now,not_before:now,
    expires_at:Math.min(now+300000,consentExpires),consent_expires_at:consentExpires};
  check(payload.expires_at>now);
  payload.consent_binding_hash=await hashConsentBinding(payload);validateConsentPreview(payload,{now});
  // Recheck the entire selected set in one predicate, rather than one SQL parameter set per actor.
  const guard={sql:`(${approved.sql}) AND EXISTS(SELECT 1 FROM support_case_consents cc JOIN support_cases c
      ON c.tenant_id=cc.tenant_id AND c.case_id=cc.case_id WHERE cc.tenant_id=? AND cc.consent_id=? AND cc.diagnostic_ids=?
      AND cc.approved_by=? AND cc.approver_issuer=? AND cc.approver_subject=? AND cc.not_before=? AND cc.expires_at=? AND c.expires_at=?
      AND c.policy_epoch=? AND c.device_epoch=? AND c.realm_epoch=? AND c.purpose_code=?)
    AND (SELECT json_group_array(json_array(actor_ref,issuer,subject)) FROM
      (SELECT ca.actor_ref,ca.issuer,ca.subject FROM support_case_assignees ca WHERE ${operators.sql} ORDER BY ca.actor_ref))=?
    AND (SELECT COUNT(*) FROM enrollments WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND realm_epoch=? AND state='active')=1
    AND EXISTS(SELECT 1 FROM enrollments WHERE tenant_id=? AND device_id=? AND claim_id=? AND installation_id=? AND environment=? AND realm_epoch=? AND state='active')
    AND ?>$NOW AND ?>$NOW${s.tenant==='self'?'':' AND EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND consent_expires_at=?)'}`,
  args:[...approved.args,s.tenant,c.consent_id,c.diagnostic_ids,c.approved_by,c.approver_issuer,c.approver_subject,c.consent_not_before,c.consent_expires_at,c.expires_at,
    c.policy_epoch,c.device_epoch,c.realm_epoch,c.purpose_code,
    ...operators.args,canonical(members.map(m=>[m.actor_ref,m.issuer,m.subject])),s.tenant,auth.device,s.installation,s.environment,env.REALM_EPOCH,
    s.tenant,auth.device,payload.claim_id,s.installation,s.environment,env.REALM_EPOCH,payload.expires_at,consentExpires,...(s.tenant==='self'?[]:[s.tenant,c.monitoring_expires_at])]};
  return {payload,guard};
}

export async function previewConsent(body,env,s,repo,auth,id,now,signing) {
  exactFields(body,['schema_version','preview_id','case_id']);
  check(body.schema_version==='sdc.support.v1'&&uuid(body.preview_id)&&uuid(body.case_id),400,'INVALID_SUPPORT_REQUEST');
  auth.allowed="d.state='active' AND c.status='active'";
  const saved=()=>repo.one(s.tenant,'SELECT * FROM support_consent_previews WHERE tenant_id=? AND device_id=? AND preview_id=?',[auth.device,body.preview_id]);
  const prior=await saved();
  const compatible=row=>check(row.body_hash===auth.bodyHash&&row.case_id===body.case_id,409,'SUPPORT_ID_CONFLICT');
  if(prior)compatible(prior);
  const {payload,guard}=await consentPreviewContext(body,env,s,repo,auth,now);
  const authorize=async(row,commitId)=>{
    compatible(row);check(row.key_id===auth.key&&row.claim_id===payload.claim_id&&row.binding_hash===payload.consent_binding_hash);
    const data=strictJSON(row.response),verified=await verifySupportEnvelope(data.preview,{purpose:'consent-preview',keys:signing.keys,now:repo.now(),
      expected:{preview_id:body.preview_id,tenant:s.tenant,installation:s.installation,environment:s.environment,device_id:auth.device,key_id:auth.key,claim_id:payload.claim_id,case_id:body.case_id,consent_binding_hash:payload.consent_binding_hash}});
    check(canonical(verified)===row.payload);
    await repo.commit(s.tenant,commitId,repo.now(),'consent_previewed',`(${guard.sql}) AND ?>$NOW`,[...guard.args,row.expires_at],[],{auth,audit:{action:'SUPPORT_CONSENT_PREVIEWED',resource:auth.device}});
    return data;
  };
  if(prior)return authorize(prior,id);
  const envelope=await signSupportPayload(payload,{...signing,purpose:'consent-preview',now});
  const data={schema_version:'sdc.support.v1',preview_id:body.preview_id,preview:envelope};
  try {
    await repo.commit(s.tenant,id,repo.now(),'consent_previewed',`(${guard.sql})
      AND NOT EXISTS(SELECT 1 FROM support_consent_previews WHERE tenant_id=? AND device_id=? AND preview_id=?)
      AND (SELECT COUNT(*) FROM support_consent_previews WHERE tenant_id=? AND device_id=? AND case_id=?)<60`,
    [...guard.args,s.tenant,auth.device,body.preview_id,s.tenant,auth.device,body.case_id],[
      [`INSERT INTO support_consent_previews(tenant_id,device_id,preview_id,case_id,key_id,claim_id,body_hash,binding_hash,payload,response,created_at,expires_at)
        SELECT ?,?,?,?,?,?,?,?,?,?,$TIME,? WHERE $COMMIT`,[s.tenant,auth.device,body.preview_id,body.case_id,auth.key,payload.claim_id,auth.bodyHash,payload.consent_binding_hash,canonical(payload),canonical(data),payload.expires_at]],
    ],{auth,audit:{action:'SUPPORT_CONSENT_PREVIEWED',resource:auth.device}});
    return data;
  } catch(error) {
    const row=await saved();if(!row)throw error;
    return authorize(row,crypto.randomUUID());
  }
}
