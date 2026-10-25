import { HttpError, exactFields, strictJSON } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical } from './contracts.js';
import { consentPreviewContext } from './preview.js';
import { verifySupportEnvelope } from './signatures.js';

const check=(ok,status=403,code='SCOPE_DENIED')=>{if(!ok)throw new HttpError(status,code);};
const hash=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);

/** An authenticated device declaration of a persisted local receipt, never independent proof of a human click. */
export async function acceptConsent(body,env,s,repo,auth,id,now,signing) {
  exactFields(body,['schema_version','accept_id','preview_id','consent_binding_hash','local_consent_epoch','local_receipt_id']);
  check(body.schema_version==='sdc.support.v1'&&uuid(body.accept_id)&&uuid(body.preview_id)&&uuid(body.local_receipt_id)&&hash(body.consent_binding_hash)&&Number.isSafeInteger(body.local_consent_epoch)&&body.local_consent_epoch>0,400,'INVALID_SUPPORT_REQUEST');
  auth.allowed="d.state='active' AND c.status='active'";
  const saved=()=>repo.one(s.tenant,'SELECT * FROM support_local_consents WHERE tenant_id=? AND device_id=? AND accept_id=?',[auth.device,body.accept_id]);
  const compatible=row=>check(row.body_hash===auth.bodyHash&&row.preview_id===body.preview_id&&row.local_receipt_id===body.local_receipt_id,409,'SUPPORT_ID_CONFLICT');
  const prior=await saved();if(prior)compatible(prior);
  const preview=await repo.one(s.tenant,'SELECT * FROM support_consent_previews WHERE tenant_id=? AND device_id=? AND preview_id=?',[auth.device,body.preview_id]);
  check(preview&&preview.key_id===auth.key&&preview.binding_hash===body.consent_binding_hash);
  const {payload,guard}=await consentPreviewContext({case_id:preview.case_id,preview_id:body.preview_id},env,s,repo,auth,now);
  check(payload.consent_binding_hash===body.consent_binding_hash&&payload.local_consent_epoch===body.local_consent_epoch&&preview.claim_id===payload.claim_id);
  const verified=await verifySupportEnvelope(strictJSON(preview.response).preview,{purpose:'consent-preview',keys:signing.keys,now,allowExpired:Boolean(prior),
    expected:{preview_id:body.preview_id,tenant:s.tenant,installation:s.installation,environment:s.environment,device_id:auth.device,key_id:auth.key,claim_id:payload.claim_id,case_id:preview.case_id,consent_binding_hash:body.consent_binding_hash}});
  check(canonical(verified)===preview.payload);
  const data={schema_version:'sdc.support.v1',accept_id:body.accept_id,preview_id:body.preview_id,case_id:preview.case_id,
    local_receipt_id:body.local_receipt_id,local_consent_epoch:body.local_consent_epoch,consent_binding_hash:body.consent_binding_hash,state:'accepted',expires_at:payload.consent_expires_at};
  const replay=async(row,requestId)=>{
    compatible(row);check(row.key_id===auth.key&&row.claim_id===payload.claim_id&&row.binding_hash===payload.consent_binding_hash&&row.expires_at===payload.consent_expires_at);
    await repo.commit(s.tenant,requestId,repo.now(),'local_consent_accepted',`(${guard.sql}) AND ?>$NOW`,[...guard.args,row.expires_at],[],{auth,audit:{action:'SUPPORT_LOCAL_CONSENT_ACCEPTED',resource:auth.device}});
    return strictJSON(row.response);
  };
  if(prior)return replay(prior,id);
  try {
    await repo.commit(s.tenant,id,repo.now(),'local_consent_accepted',`(${guard.sql}) AND ?>$NOW
      AND NOT EXISTS(SELECT 1 FROM support_local_consents WHERE tenant_id=? AND device_id=? AND (accept_id=? OR local_receipt_id=? OR case_id=? AND local_consent_epoch=?))`,
    [...guard.args,preview.expires_at,s.tenant,auth.device,body.accept_id,body.local_receipt_id,preview.case_id,body.local_consent_epoch],[
      [`INSERT INTO support_local_consents(tenant_id,device_id,accept_id,preview_id,case_id,case_epoch,local_consent_epoch,device_epoch,key_id,claim_id,local_receipt_id,body_hash,binding_hash,operator_refs,response,created_at,expires_at)
        SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,$TIME,? WHERE $COMMIT`,[s.tenant,auth.device,body.accept_id,body.preview_id,preview.case_id,payload.case_epoch,body.local_consent_epoch,payload.device_epoch,auth.key,payload.claim_id,body.local_receipt_id,auth.bodyHash,body.consent_binding_hash,canonical(payload.operator_refs),canonical(data),payload.consent_expires_at]],
    ],{auth,audit:{action:'SUPPORT_LOCAL_CONSENT_ACCEPTED',resource:auth.device}});
    return data;
  } catch(error) {
    const row=await saved();if(!row)throw error;
    return replay(row,crypto.randomUUID());
  }
}

// The case guard independently checks current consent, assignees, approver and tenant authority.
export function localConsentGuard(s,auth,{caseId,caseEpoch,consentEpoch,requestedBy=null}) {
  // A single typed binding keeps the combined grant CAS below D1's parameter ceiling.
  const binding={tenant:s.tenant,device_id:auth.device,case_id:caseId,case_epoch:caseEpoch,local_consent_epoch:consentEpoch,key_id:auth.key,device_epoch:auth.epoch,requested_by:requestedBy};
  return {sql:`EXISTS(SELECT 1 FROM json_each(?) b JOIN support_local_consents lc
    ON lc.tenant_id=json_extract(b.value,'$.tenant') AND lc.device_id=json_extract(b.value,'$.device_id')
    AND lc.case_id=json_extract(b.value,'$.case_id') AND lc.case_epoch=json_extract(b.value,'$.case_epoch')
    AND lc.local_consent_epoch=json_extract(b.value,'$.local_consent_epoch') AND lc.key_id=json_extract(b.value,'$.key_id')
    AND lc.device_epoch=json_extract(b.value,'$.device_epoch') WHERE lc.expires_at>(unixepoch()*1000)
    AND (json_extract(b.value,'$.requested_by') IS NULL OR EXISTS(SELECT 1 FROM json_each(lc.operator_refs)
      WHERE type='text' AND value=json_extract(b.value,'$.requested_by'))))`,args:[canonical([binding])]};
}
