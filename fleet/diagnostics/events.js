import { HttpError, exactFields } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { tenantRealmGuard } from '../tenancy.js';
import { canonical, actorRef } from '../support/contracts.js';
import { DIAGNOSTIC_EVENT_CONSENT, CONSENT_SCOPE, LIMITS, VERSIONS, validateBatch, validateStatusRequest } from './contracts.js';
import { CLOCK, check, conflict, where, all, enabled, permitted, selectRows, deviceAuth, commit, usage, below, adminGuard, requestHash, stillPermitted } from './shared.js';

const SYSTEM_REF='0'.repeat(64);
const fields=(body,names)=>{try{exactFields(body,names);}catch{throw new HttpError(400,'INVALID_DIAGNOSTIC');}};
const invalid=ok=>check(ok,400,'INVALID_DIAGNOSTIC');
export const contentState=(row,now)=>row.content_state==='stored'&&row.content_expires_at<=now?'expired':row.content_state;

/** The grant's own current authority, rechecked at every use: device/contract epochs, realm and the granter's live role and grant. */
export function consentGuard(env,s,device,epoch) {
  return where(`EXISTS(SELECT 1 FROM diagnostic_event_consents dc JOIN devices d ON d.tenant_id=dc.tenant_id AND d.device_id=dc.device_id
    LEFT JOIN tenant_contracts tc ON tc.tenant_id=dc.tenant_id
    WHERE dc.tenant_id=? AND dc.device_id=? AND dc.installation_id=? AND dc.environment=? AND dc.consent_epoch=? AND dc.realm_epoch=?
    AND dc.revoked_at IS NULL AND dc.not_before<=$NOW AND dc.expires_at>$NOW
    AND d.state='active' AND d.policy_epoch=dc.device_epoch AND COALESCE(tc.policy_epoch,1)=dc.policy_epoch
    AND (dc.tenant_id='self' OR tc.state='active' AND tc.consent_expires_at>$NOW)
    AND EXISTS(SELECT 1 FROM admin_memberships am WHERE am.tenant_id=dc.tenant_id AND am.issuer=dc.granter_issuer AND am.subject=dc.granter_subject AND am.active=1
      AND (am.tenant_id='self' AND am.role='operator_owner' OR am.tenant_id!='self' AND am.role='tenant_admin' AND EXISTS(SELECT 1 FROM admin_scope_grants ag
        WHERE ag.tenant_id=dc.tenant_id AND ag.issuer=am.issuer AND ag.subject=am.subject AND ag.permission='support.operate'
        AND ag.installation_id=dc.installation_id AND ag.environment=dc.environment AND ag.realm_epoch=dc.realm_epoch AND ag.policy_epoch=dc.policy_epoch
        AND ag.revoked_at IS NULL AND ag.not_before<=$NOW AND ag.expires_at>$NOW
        AND (ag.scope_kind='installation' OR ag.scope_kind='device' AND ag.device_id=dc.device_id)))))`,
  s.tenant,device,s.installation,s.environment,epoch,env.REALM_EPOCH);
}

function receipt(row,now) {
  return {schema_version:VERSIONS.receipt,batch_id:row.batch_id,state:'accepted',content_state:contentState(row,now),consent_epoch:row.consent_epoch,
    event_count:row.event_count,dropped_events:row.dropped_events,partial:row.partial===1,accepted_at:row.accepted_at,content_expires_at:row.content_expires_at};
}
async function replayBatch(repo,s,auth,realm,row) {
  // Identical bytes return the stored receipt with no new rows or quota; changed bytes under the same ID never overwrite it.
  conflict(row.body_hash===auth.bodyHash);
  await commit(repo,s,'events_replayed',all(realm,where('EXISTS(SELECT 1 FROM diagnostic_batches WHERE tenant_id=? AND device_id=? AND batch_id=? AND body_hash=?)',
    s.tenant,auth.device,row.batch_id,row.body_hash)),[],{auth,resource:row.batch_id});
  return receipt(row,repo.now());
}

export async function reportDiagnosticEvents(body,env,s,repo,auth,id,now) {
  enabled(env);body=validateBatch(body,{now:null});deviceAuth(env,s,auth);
  const realm=tenantRealmGuard(env,s);
  const saved=()=>repo.one(s.tenant,'SELECT * FROM diagnostic_batches WHERE tenant_id=? AND device_id=? AND batch_id=?',[auth.device,body.batch_id]);
  // A stored ID is matched before freshness, so a late identical retry still reaches its 180-day tombstone; only new IDs need fresh buckets.
  const prior=await saved();if(prior)return replayBatch(repo,s,auth,realm,prior);
  validateBatch(body,{now});
  const consent=consentGuard(env,s,auth.device,body.consent_epoch);
  check(await permitted(repo,all(realm,consent)),403,'DIAGNOSTIC_CONSENT_REQUIRED');
  const resource='diag-events:'+auth.device,limits=all(below(s,resource,LIMITS.device_batches_day),below(s,'diag-events',LIMITS.tenant_batches_day));
  check(await permitted(repo,limits),429,'REQUEST_LIMIT');
  const fresh=where('NOT EXISTS(SELECT 1 FROM diagnostic_batches WHERE tenant_id=? AND device_id=? AND batch_id=?)',s.tenant,auth.device,body.batch_id);
  try {
    await commit(repo,s,'events_accepted',all(realm,consent,limits,fresh),[
      [`INSERT INTO diagnostic_batches(tenant_id,device_id,batch_id,installation_id,environment,key_id,consent_epoch,body_hash,event_count,dropped_events,partial,content_state,accepted_at,content_expires_at,expires_at)
        SELECT ?,?,?,?,?,?,?,?,?,?,?,'stored',$TIME,$TIME+${LIMITS.retention_ms},$TIME+${LIMITS.receipt_retention_ms} WHERE $COMMIT`,
      [s.tenant,auth.device,body.batch_id,s.installation,s.environment,auth.key,body.consent_epoch,auth.bodyHash,body.events.length,body.dropped_events,Number(body.partial)]],
      [`INSERT INTO diagnostic_events(tenant_id,device_id,batch_id,ordinal,component,stage,code,severity,bucket_start,count,expires_at)
        SELECT ?,?,?,CAST(e.key AS INTEGER),json_extract(e.value,'$.component'),json_extract(e.value,'$.stage'),json_extract(e.value,'$.code'),
        json_extract(e.value,'$.severity'),json_extract(e.value,'$.bucket_start'),json_extract(e.value,'$.count'),$TIME+${LIMITS.retention_ms}
        FROM json_each(?) e WHERE $COMMIT`,[s.tenant,auth.device,body.batch_id,canonical(body.events)]],
      usage(s,resource),usage(s,'diag-events'),
    ],{auth,resource:body.batch_id});
  } catch(error) {
    const row=await saved();if(row)return replayBatch(repo,s,auth,realm,row);
    if(error instanceof HttpError&&error.status===409&&!await permitted(repo,all(realm,consent)))throw new HttpError(403,'DIAGNOSTIC_CONSENT_REQUIRED');
    if(error instanceof HttpError&&error.status===409&&!await permitted(repo,limits))throw new HttpError(429,'REQUEST_LIMIT');
    throw error;
  }
  return receipt(await saved(),repo.now());
}

/** accepted means only that matching receipt metadata is stored; unknown proves neither absence of sending nor loss. */
export async function statusDiagnosticEvents(body,env,s,repo,auth,id,now) {
  enabled(env);validateStatusRequest(body);deviceAuth(env,s,auth);
  const realm=tenantRealmGuard(env,s),resource='diag-status:'+auth.device,limit=below(s,resource,LIMITS.device_status_day);
  check(await permitted(repo,limit),429,'REQUEST_LIMIT');
  try {await commit(repo,s,'events_status',all(realm,limit),[usage(s,resource)],{auth,resource:auth.device});}
  catch(error) {if(error instanceof HttpError&&error.status===409&&!await permitted(repo,limit))throw new HttpError(429,'REQUEST_LIMIT');throw error;}
  const rows=await repo.rows(s.tenant,`SELECT batch_id,content_state,content_expires_at FROM diagnostic_batches WHERE tenant_id=? AND device_id=?
    AND batch_id IN (SELECT value FROM json_each(?)) AND expires_at>${CLOCK}`,[auth.device,canonical(body.batch_ids)]);
  const open=await repo.one(s.tenant,'SELECT consent_epoch,expires_at FROM diagnostic_event_consents WHERE tenant_id=? AND device_id=? AND revoked_at IS NULL',[auth.device]);
  const active=Boolean(open)&&await permitted(repo,all(realm,consentGuard(env,s,auth.device,open.consent_epoch)));
  const found=new Map(rows.map(r=>[r.batch_id,r])),at=repo.now();
  return {schema_version:VERSIONS.status,
    consent:active?{state:'active',consent_epoch:open.consent_epoch,expires_at:open.expires_at}:{state:'inactive',consent_epoch:null,expires_at:null},
    batches:body.batch_ids.map(batch_id=>found.has(batch_id)?{batch_id,state:'accepted',content_state:contentState(found.get(batch_id),at)}:{batch_id,state:'unknown',content_state:null})};
}

async function consentView(repo,env,s,row) {
  const active=row.revoked_at===null&&await permitted(repo,all(tenantRealmGuard(env,s),consentGuard(env,s,row.device_id,row.consent_epoch)));
  return {consent_id:row.consent_id,device_id:row.device_id,consent_epoch:row.consent_epoch,consent_revision:row.consent_revision,granted_by:row.granted_by,
    not_before:row.not_before,expires_at:row.expires_at,revoked_at:row.revoked_at,active};
}

export async function grantDiagnosticConsent(body,env,s,repo,admin,id,now,options={}) {
  enabled(env);fields(body,['consent_id','device_id','expires_at']);
  invalid(uuid(body.consent_id)&&uuid(body.device_id)&&Number.isSafeInteger(body.expires_at));repo.tenant(s.tenant);
  const authorization=adminGuard(env,s,admin,{device:body.device_id,write:true}),actor=await actorRef(admin),hash=await requestHash(body,options);
  const saved=()=>repo.one(s.tenant,'SELECT * FROM diagnostic_event_consents WHERE tenant_id=? AND consent_id=?',[body.consent_id]);
  const done=async row=>({code:'diagnostic_consent_granted',scope:CONSENT_SCOPE,consent:await consentView(repo,env,s,row)});
  const prior=await saved();
  if(prior) {
    // Current authority and scope first, so another scope never learns that the ID exists; then the bytes.
    await stillPermitted(repo,authorization);
    check(prior.installation_id===s.installation&&prior.environment===s.environment&&prior.device_id===body.device_id);
    conflict(prior.request_hash===hash&&prior.granted_by===actor);return done(prior);
  }
  const realm=tenantRealmGuard(env,s);
  const rows=await selectRows(repo,`SELECT d.policy_epoch AS device_epoch,COALESCE(tc.policy_epoch,1) AS policy_epoch,tc.consent_expires_at,
    (SELECT COALESCE(MAX(consent_epoch),0) FROM diagnostic_event_consents WHERE tenant_id=d.tenant_id AND device_id=d.device_id) AS last_epoch
    FROM devices d LEFT JOIN tenant_contracts tc ON tc.tenant_id=d.tenant_id
    WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active' AND $GUARD`,all(realm,authorization),
  [s.tenant,body.device_id,s.installation,s.environment]);
  check(rows.length===1);const d=rows[0];
  invalid(body.expires_at>=now+LIMITS.consent_min_ms&&body.expires_at<=now+LIMITS.consent_max_ms&&(s.tenant==='self'||body.expires_at<=d.consent_expires_at));
  check(d.last_epoch<Number.MAX_SAFE_INTEGER,409,'DIAGNOSTIC_CONFLICT');
  const guard=all(realm,authorization,where(`EXISTS(SELECT 1 FROM devices d LEFT JOIN tenant_contracts tc ON tc.tenant_id=d.tenant_id
      WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active' AND d.policy_epoch=?
      AND COALESCE(tc.policy_epoch,1)=? AND (d.tenant_id='self' OR tc.state='active' AND tc.consent_expires_at>=?))
    AND (SELECT COALESCE(MAX(consent_epoch),0) FROM diagnostic_event_consents WHERE tenant_id=? AND device_id=?)=?
    AND NOT EXISTS(SELECT 1 FROM diagnostic_event_consents WHERE tenant_id=? AND consent_id=?) AND ?>=$NOW+? AND ?<=$NOW+?`,
  s.tenant,body.device_id,s.installation,s.environment,d.device_epoch,d.policy_epoch,body.expires_at,s.tenant,body.device_id,d.last_epoch,
  s.tenant,body.consent_id,body.expires_at,LIMITS.consent_min_ms,body.expires_at,LIMITS.consent_max_ms));
  try {
    await commit(repo,s,'consent_granted',guard,[
      ['UPDATE diagnostic_event_consents SET revoked_at=$TIME,revoked_by=? WHERE tenant_id=? AND device_id=? AND revoked_at IS NULL AND $COMMIT',[actor,s.tenant,body.device_id]],
      [`INSERT INTO diagnostic_event_consents(tenant_id,consent_id,device_id,installation_id,environment,consent_epoch,consent_revision,device_epoch,policy_epoch,realm_epoch,
        granted_by,granter_issuer,granter_subject,request_hash,created_at,not_before,expires_at) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,$TIME,$TIME,? WHERE $COMMIT`,
      [s.tenant,body.consent_id,body.device_id,s.installation,s.environment,d.last_epoch+1,DIAGNOSTIC_EVENT_CONSENT,d.device_epoch,d.policy_epoch,env.REALM_EPOCH,
        actor,admin.issuer,admin.subject,hash,body.expires_at]],
    ],{admin:{...admin,authorization},resource:body.consent_id});
  } catch(error) {
    const row=await saved();
    if(row&&row.request_hash===hash&&row.granted_by===actor){await stillPermitted(repo,authorization,error);return done(row);}
    throw error;
  }
  return done(await saved());
}

export async function revokeDiagnosticConsent(body,env,s,repo,admin,id,now,options={}) {
  enabled(env);fields(body,['revocation_id','consent_id']);invalid(uuid(body.revocation_id)&&uuid(body.consent_id));repo.tenant(s.tenant);
  const saved=()=>repo.one(s.tenant,'SELECT * FROM diagnostic_event_consents WHERE tenant_id=? AND consent_id=? AND installation_id=? AND environment=?',[body.consent_id,s.installation,s.environment]);
  const row=await saved();check(row);
  const authorization=adminGuard(env,s,admin,{device:row.device_id,write:true}),actor=await actorRef(admin),hash=await requestHash(body,options);
  const done=async r=>({code:'diagnostic_consent_revoked',consent:await consentView(repo,env,s,r)});
  await stillPermitted(repo,authorization);
  if(row.revocation_id!==null){conflict(row.revocation_id===body.revocation_id&&row.revocation_hash===hash);return done(row);}
  conflict(row.revoked_at===null);
  try {
    await commit(repo,s,'consent_revoked',all(authorization,where(`EXISTS(SELECT 1 FROM diagnostic_event_consents WHERE tenant_id=? AND consent_id=? AND revoked_at IS NULL)
      AND NOT EXISTS(SELECT 1 FROM diagnostic_event_consents WHERE tenant_id=? AND revocation_id=?)`,s.tenant,body.consent_id,s.tenant,body.revocation_id)),[
      ['UPDATE diagnostic_event_consents SET revoked_at=$TIME,revocation_id=?,revocation_hash=?,revoked_by=? WHERE tenant_id=? AND consent_id=? AND revoked_at IS NULL AND $COMMIT',
        [body.revocation_id,hash,actor,s.tenant,body.consent_id]],
    ],{admin:{...admin,authorization},resource:body.consent_id});
  } catch(error) {
    const r=await saved();if(r?.revocation_id===body.revocation_id&&r.revocation_hash===hash){await stillPermitted(repo,authorization,error);return done(r);}
    throw error;
  }
  return done(await saved());
}

export async function readDiagnosticConsents(body,env,s,repo,admin) {
  enabled(env);fields(body,['device_id']);check(uuid(body.device_id));repo.tenant(s.tenant);
  const authorization=adminGuard(env,s,admin,{device:body.device_id,permission:'support.read'});check(await permitted(repo,authorization));
  const rows=await selectRows(repo,`SELECT * FROM diagnostic_event_consents WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND $GUARD
    ORDER BY consent_epoch DESC LIMIT 20`,authorization,[s.tenant,body.device_id,s.installation,s.environment]);
  const consents=[];for(const row of rows)consents.push(await consentView(repo,env,s,row));
  await commit(repo,s,'consents_viewed',authorization,[],{admin:{...admin,authorization},resource:body.device_id,read:true});
  return {code:'diagnostic_consents',device_id:body.device_id,scope:CONSENT_SCOPE,consents};
}

export async function readDiagnosticEvents(body,env,s,repo,admin) {
  enabled(env);fields(body,['device_id']);check(uuid(body.device_id));repo.tenant(s.tenant);
  const authorization=adminGuard(env,s,admin,{device:body.device_id,permission:'support.read'});check(await permitted(repo,authorization));
  const scope=[s.tenant,body.device_id,s.installation,s.environment];
  const rows=await selectRows(repo,`SELECT e.batch_id,e.component,e.stage,e.code,e.severity,e.bucket_start,e.count,e.expires_at FROM diagnostic_events e
    JOIN diagnostic_batches b ON b.tenant_id=e.tenant_id AND b.device_id=e.device_id AND b.batch_id=e.batch_id
    WHERE e.tenant_id=? AND e.device_id=? AND b.installation_id=? AND b.environment=? AND b.content_state='stored' AND e.expires_at>${CLOCK} AND $GUARD
    ORDER BY e.bucket_start DESC,e.batch_id,e.ordinal LIMIT ${LIMITS.read_rows}`,authorization,scope);
  const batches=await selectRows(repo,`SELECT batch_id,consent_epoch,event_count,dropped_events,partial,content_state,accepted_at,content_expires_at FROM diagnostic_batches
    WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND expires_at>${CLOCK} AND $GUARD ORDER BY accepted_at DESC,batch_id LIMIT 100`,authorization,scope);
  // Filter by the audited commit's DB time so content whose 7 days end between SELECT and commit is never returned.
  const at=await commit(repo,s,'events_viewed',authorization,[],{admin:{...admin,authorization},resource:body.device_id,read:true});
  const events=rows.filter(e=>e.expires_at>at).map(({expires_at,...e})=>e);
  return {code:'diagnostic_events',device_id:body.device_id,events,
    batches:batches.map(b=>({...b,partial:b.partial===1,content_state:contentState(b,at)}))};
}

const deletionView=r=>({deletion_id:r.deletion_id,device_id:r.device_id,deleted_by:r.deleted_by,deleted_at:r.deleted_at,expires_at:r.expires_at});

/** One immutable receipt per deletion_id: identical bytes replay it and never delete events received later; other bytes are 409. */
export async function deleteDiagnosticEvents(body,env,s,repo,admin,id,now,options={}) {
  enabled(env);fields(body,['deletion_id','device_id']);invalid(uuid(body.deletion_id)&&uuid(body.device_id));repo.tenant(s.tenant);
  const authorization=adminGuard(env,s,admin,{device:body.device_id,write:true}),actor=await actorRef(admin),hash=await requestHash(body,options);
  const saved=()=>repo.one(s.tenant,'SELECT * FROM diagnostic_deletions WHERE tenant_id=? AND deletion_id=?',[body.deletion_id]);
  const done=r=>({code:'diagnostic_events_deleted',deletion:deletionView(r)});
  await stillPermitted(repo,authorization);
  const prior=await saved();
  if(prior){check(prior.installation_id===s.installation&&prior.environment===s.environment&&prior.device_id===body.device_id);conflict(prior.request_hash===hash);return done(prior);}
  // Content only; the 180-day receipt tombstones keep reused batch IDs a 409, never a fresh acceptance.
  try {
    await commit(repo,s,'events_deleted',all(authorization,where('NOT EXISTS(SELECT 1 FROM diagnostic_deletions WHERE tenant_id=? AND deletion_id=?)',s.tenant,body.deletion_id)),[
      // UPDATE batches と対象scope(installation/environment)を揃え、他scopeのstoredバッチのイベント行だけ消える不整合を防ぐ。
      [`DELETE FROM diagnostic_events WHERE tenant_id=? AND device_id=? AND EXISTS(SELECT 1 FROM diagnostic_batches b
        WHERE b.tenant_id=diagnostic_events.tenant_id AND b.device_id=diagnostic_events.device_id AND b.batch_id=diagnostic_events.batch_id
        AND b.installation_id=? AND b.environment=?) AND $COMMIT`,[s.tenant,body.device_id,s.installation,s.environment]],
      ["UPDATE diagnostic_batches SET content_state='deleted' WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND content_state!='deleted' AND $COMMIT",
        [s.tenant,body.device_id,s.installation,s.environment]],
      [`INSERT INTO diagnostic_deletions(tenant_id,deletion_id,device_id,installation_id,environment,request_hash,deleted_by,deleted_at,expires_at)
        SELECT ?,?,?,?,?,?,?,$TIME,$TIME+${LIMITS.receipt_retention_ms} WHERE $COMMIT`,[s.tenant,body.deletion_id,body.device_id,s.installation,s.environment,hash,actor]],
    ],{admin:{...admin,authorization},resource:body.deletion_id});
  } catch(error) {
    const r=await saved();if(r&&r.request_hash===hash&&r.device_id===body.device_id){await stillPermitted(repo,authorization,error);return done(r);}
    throw error;
  }
  return done(await saved());
}

/** Metadata-only check after a lost deletion ACK; an unknown or other-scope ID is the same 403. */
export async function readDiagnosticDeletion(body,env,s,repo,admin) {
  enabled(env);fields(body,['deletion_id']);check(uuid(body.deletion_id));repo.tenant(s.tenant);
  const row=await repo.one(s.tenant,'SELECT * FROM diagnostic_deletions WHERE tenant_id=? AND deletion_id=? AND installation_id=? AND environment=? AND expires_at>'+CLOCK,[body.deletion_id,s.installation,s.environment]);
  check(row);const authorization=adminGuard(env,s,admin,{device:row.device_id,permission:'support.read'});await stillPermitted(repo,authorization);
  await commit(repo,s,'deletion_viewed',authorization,[],{admin:{...admin,authorization},resource:body.deletion_id,read:true});
  return {code:'diagnostic_deletion',deletion:deletionView(row)};
}

/** Writes for the caller's retention commit: expire = scheduled, stop = tenant stop/quarantine, destroy = tenant data destruction. */
export function diagnosticsRetentionWrites(s,{mode='expire'}={}) {
  check(['expire','stop','destroy'].includes(mode),503,'DIAGNOSTIC_RETENTION_UNAVAILABLE');
  const t=[s.tenant],due=mode==='destroy'?'':' AND content_expires_at<=$TIME',state=mode==='destroy'?'deleted':'expired';
  const revoke=[
    ['UPDATE diagnostic_event_consents SET revoked_at=$TIME,revoked_by=? WHERE tenant_id=? AND revoked_at IS NULL AND $COMMIT',[SYSTEM_REF,s.tenant]],
    ['UPDATE diagnostic_artifact_approvals SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND $COMMIT',t],
  ];
  if(mode==='stop')return revoke;
  return [
    ...(mode==='destroy'?revoke:[]),
    [`DELETE FROM diagnostic_events WHERE tenant_id=?${mode==='destroy'?'':' AND expires_at<=$TIME'} AND $COMMIT`,t],
    [`UPDATE diagnostic_batches SET content_state='${state}' WHERE tenant_id=? AND content_state='stored'${due} AND $COMMIT`,t],
    [`UPDATE diagnostic_case_artifacts SET artifact=NULL,content_state='${state}' WHERE tenant_id=? AND content_state='stored'${due} AND $COMMIT`,t],
    ...(mode==='expire'?[
      ['DELETE FROM diagnostic_batches WHERE tenant_id=? AND expires_at<=$TIME AND $COMMIT',t],
      ['DELETE FROM diagnostic_case_artifacts WHERE tenant_id=? AND expires_at<=$TIME AND $COMMIT',t],
      ['DELETE FROM diagnostic_deletions WHERE tenant_id=? AND expires_at<=$TIME AND $COMMIT',t],
      [`DELETE FROM diagnostic_artifact_approvals WHERE tenant_id=? AND created_at<=$TIME-${LIMITS.receipt_retention_ms}
        AND NOT EXISTS(SELECT 1 FROM diagnostic_case_artifacts a WHERE a.tenant_id=diagnostic_artifact_approvals.tenant_id AND a.approval_id=diagnostic_artifact_approvals.approval_id) AND $COMMIT`,t],
    ]:[]),
  ];
}
