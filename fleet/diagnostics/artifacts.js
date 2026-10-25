import { HttpError, exactFields, strictJSON } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { actorRef, canonical } from '../support/contracts.js';
import { caseGuard } from '../support/cases.js';
import { consentPreviewContext } from '../support/preview.js';
import { localConsentGuard } from '../support/consent.js';
import { LIMITS, VERSIONS, artifactSize, validateArtifactSubmit } from './contracts.js';
import { CLOCK, check, conflict, where, all, enabled, permitted, selectRows, deviceAuth, commit, adminGuard, requestHash, stillPermitted } from './shared.js';
import { contentState } from './events.js';

const APPROVAL=['approval_id','artifact_id','case_id','device_id','case_epoch','local_consent_epoch','artifact_sha256','artifact_size'];
const epoch=v=>Number.isSafeInteger(v)&&v>=1;
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const approvalView=r=>({approval_id:r.approval_id,artifact_id:r.artifact_id,case_id:r.case_id,device_id:r.device_id,case_epoch:r.case_epoch,
  local_consent_epoch:r.local_consent_epoch,artifact_kind:r.artifact_kind,artifact_sha256:r.artifact_sha256,artifact_size:r.artifact_size,
  approved_by:r.approved_by,created_at:r.created_at,expires_at:r.expires_at,consumed_at:r.consumed_at,revoked_at:r.revoked_at});
const approverGuard=(env,s,r)=>caseGuard(env,s,{caseId:r.case_id,deviceId:r.device_id,actor:{issuer:r.approver_issuer,subject:r.approver_subject},
  permission:'case.approve',caseEpoch:r.case_epoch,consentEpoch:r.local_consent_epoch});

/**
 * ERR-06 individual consent: the case approver binds one artifact ID, fixed kind, digest, byte size, case/consent epochs and a
 * 30-minute window. The case's general consent alone never permits an artifact, and a correct sender digest is not consent.
 */
export async function approveCaseArtifact(body,env,s,repo,admin,id,now,options={}) {
  enabled(env);
  try{exactFields(body,APPROVAL);}catch{throw new HttpError(400,'INVALID_DIAGNOSTIC');}
  check(uuid(body.approval_id)&&uuid(body.artifact_id)&&uuid(body.case_id)&&uuid(body.device_id)&&epoch(body.case_epoch)&&epoch(body.local_consent_epoch)
    &&hex(body.artifact_sha256)&&Number.isSafeInteger(body.artifact_size)&&body.artifact_size>=2&&body.artifact_size<=LIMITS.max_body_bytes,400,'INVALID_DIAGNOSTIC');
  repo.tenant(s.tenant);
  const authorization=all(adminGuard(env,s,admin,{device:body.device_id,write:true}),caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,
    permission:'case.approve',caseEpoch:body.case_epoch,consentEpoch:body.local_consent_epoch}));
  const actor=await actorRef(admin),hash=await requestHash(body,options);
  const saved=()=>repo.one(s.tenant,'SELECT * FROM diagnostic_artifact_approvals WHERE tenant_id=? AND approval_id=?',[body.approval_id]);
  const done=r=>({code:'diagnostic_artifact_approved',approval:approvalView(r)});
  const prior=await saved();
  if(prior) {
    await stillPermitted(repo,authorization);
    check(prior.installation_id===s.installation&&prior.environment===s.environment&&prior.device_id===body.device_id&&prior.case_id===body.case_id);
    conflict(prior.request_hash===hash&&prior.approved_by===actor);return done(prior);
  }
  const guard=all(authorization,where(`NOT EXISTS(SELECT 1 FROM diagnostic_artifact_approvals WHERE tenant_id=? AND (approval_id=? OR artifact_id=?))
    AND (SELECT COUNT(*) FROM diagnostic_artifact_approvals WHERE tenant_id=? AND case_id=?)<?`,s.tenant,body.approval_id,body.artifact_id,s.tenant,body.case_id,LIMITS.case_artifacts));
  try {
    await commit(repo,s,'artifact_approved',guard,[
      [`INSERT INTO diagnostic_artifact_approvals(tenant_id,approval_id,artifact_id,case_id,device_id,installation_id,environment,case_epoch,local_consent_epoch,artifact_kind,
        artifact_sha256,artifact_size,approved_by,approver_issuer,approver_subject,request_hash,created_at,expires_at)
        SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,$TIME,MIN($TIME+${LIMITS.artifact_approval_ms},c.expires_at) FROM support_cases c WHERE c.tenant_id=? AND c.case_id=? AND $COMMIT`,
      [s.tenant,body.approval_id,body.artifact_id,body.case_id,body.device_id,s.installation,s.environment,body.case_epoch,body.local_consent_epoch,VERSIONS.artifact,
        body.artifact_sha256,body.artifact_size,actor,admin.issuer,admin.subject,hash,s.tenant,body.case_id]],
    ],{admin:{...admin,authorization},resource:body.artifact_id});
  } catch(error) {
    const r=await saved();if(r&&r.request_hash===hash&&r.approved_by===actor){await stillPermitted(repo,authorization,error);return done(r);}
    throw error;
  }
  return done(await saved());
}

function receipt(row,now) {
  return {schema_version:VERSIONS.artifactReceipt,artifact_id:row.artifact_id,approval_id:row.approval_id,case_id:row.case_id,artifact_sha256:row.artifact_sha256,
    state:'accepted',content_state:contentState(row,now),accepted_at:row.accepted_at,content_expires_at:row.content_expires_at};
}

export async function submitCaseArtifact(body,env,s,repo,auth,id,now) {
  enabled(env);body=await validateArtifactSubmit(body,{now:null});deviceAuth(env,s,auth);
  const saved=()=>repo.one(s.tenant,'SELECT * FROM diagnostic_case_artifacts WHERE tenant_id=? AND device_id=? AND artifact_id=?',[auth.device,body.artifact_id]);
  const replay=async row=>{
    conflict(row.body_hash===auth.bodyHash);
    await commit(repo,s,'artifact_replayed',where('EXISTS(SELECT 1 FROM diagnostic_case_artifacts WHERE tenant_id=? AND device_id=? AND artifact_id=? AND body_hash=?)',
      s.tenant,auth.device,row.artifact_id,row.body_hash),[],{auth,resource:row.artifact_id});
    return receipt(row,repo.now());
  };
  // Stored IDs are matched before freshness; a new artifact must still carry fresh buckets.
  const prior=await saved();if(prior)return replay(prior);
  await validateArtifactSubmit(body,{now});
  const a=await repo.one(s.tenant,'SELECT * FROM diagnostic_artifact_approvals WHERE tenant_id=? AND approval_id=? AND installation_id=? AND environment=?',[body.approval_id,s.installation,s.environment]);
  check(a&&a.artifact_id===body.artifact_id&&a.case_id===body.case_id&&a.device_id===auth.device&&a.case_epoch===body.case_epoch&&a.local_consent_epoch===body.local_consent_epoch
    &&a.artifact_sha256===body.artifact_sha256&&a.artifact_size===artifactSize(body.artifact)&&a.consumed_at===null&&a.revoked_at===null&&a.expires_at>now,403,'DIAGNOSTIC_APPROVAL_REQUIRED');
  const {payload:c,guard:current}=await consentPreviewContext({case_id:body.case_id,preview_id:id},env,s,repo,auth,now);
  check(c.case_epoch===body.case_epoch&&c.local_consent_epoch===body.local_consent_epoch&&c.key_id===auth.key);
  const approval=where(`EXISTS(SELECT 1 FROM diagnostic_artifact_approvals WHERE tenant_id=? AND approval_id=? AND artifact_id=? AND case_id=? AND device_id=?
    AND case_epoch=? AND local_consent_epoch=? AND artifact_sha256=? AND artifact_size=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>$NOW)`,
  s.tenant,a.approval_id,a.artifact_id,a.case_id,auth.device,a.case_epoch,a.local_consent_epoch,a.artifact_sha256,a.artifact_size);
  const guard=all(current,approverGuard(env,s,a),localConsentGuard(s,auth,{caseId:body.case_id,caseEpoch:body.case_epoch,consentEpoch:body.local_consent_epoch}),approval,
    where('NOT EXISTS(SELECT 1 FROM diagnostic_case_artifacts WHERE tenant_id=? AND device_id=? AND artifact_id=?)',s.tenant,auth.device,body.artifact_id));
  try {
    await commit(repo,s,'artifact_accepted',guard,[
      ['UPDATE diagnostic_artifact_approvals SET consumed_at=$TIME WHERE tenant_id=? AND approval_id=? AND consumed_at IS NULL AND $COMMIT',[s.tenant,a.approval_id]],
      [`INSERT INTO diagnostic_case_artifacts(tenant_id,device_id,artifact_id,approval_id,case_id,case_epoch,local_consent_epoch,key_id,artifact_sha256,body_hash,artifact,content_state,
        accepted_at,content_expires_at,expires_at) SELECT ?,?,?,?,?,?,?,?,?,?,?,'stored',$TIME,MIN($TIME+${LIMITS.retention_ms},c.content_expires_at),$TIME+${LIMITS.receipt_retention_ms}
        FROM support_cases c WHERE c.tenant_id=? AND c.case_id=? AND $COMMIT`,
      [s.tenant,auth.device,body.artifact_id,a.approval_id,body.case_id,body.case_epoch,body.local_consent_epoch,auth.key,body.artifact_sha256,auth.bodyHash,canonical(body.artifact),s.tenant,body.case_id]],
    ],{auth,resource:body.artifact_id});
  } catch(error) {
    const row=await saved();if(row)return replay(row);
    throw error;
  }
  return receipt(await saved(),repo.now());
}

export async function readCaseArtifacts(body,env,s,repo,admin) {
  enabled(env);
  try{exactFields(body,['case_id','device_id']);}catch{throw new HttpError(400,'INVALID_DIAGNOSTIC');}
  check(uuid(body.case_id)&&uuid(body.device_id));repo.tenant(s.tenant);
  const authorization=all(adminGuard(env,s,admin,{device:body.device_id,permission:'support.read'}),caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.read'}));
  check(await permitted(repo,authorization));
  const rows=await selectRows(repo,`SELECT * FROM diagnostic_case_artifacts WHERE tenant_id=? AND case_id=? AND device_id=? AND expires_at>${CLOCK} AND $GUARD
    ORDER BY accepted_at DESC,artifact_id LIMIT ${LIMITS.case_artifacts}`,authorization,[s.tenant,body.case_id,body.device_id]);
  await commit(repo,s,'artifacts_viewed',authorization,[],{admin:{...admin,authorization},resource:body.case_id,read:true});
  const at=repo.now();
  return {code:'diagnostic_case_artifacts',case_id:body.case_id,device_id:body.device_id,artifacts:rows.map(r=>{
    const state=contentState(r,at);return {...receipt(r,at),artifact:state==='stored'?strictJSON(r.artifact):null};
  })};
}
