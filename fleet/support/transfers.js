import { reportPlatformFailure } from '../diagnostics/platform-logs.js';
import { HttpError, readJSON, strictJSON, digest } from '../../src/security.js';
import { FleetRepository } from '../repository.js';
import { boundary, scope, response, verifyDevice, decryptKey, bytes, canonical as hmacText, uuid } from '../crypto.js';
import { resolveDeviceScope } from '../tenancy.js';
import { provisionDeviceGuard } from '../provision.js';
import { canonical, actorRef } from './contracts.js';
import { caseGuard } from './cases.js';
import { localConsentGuard } from './consent.js';
import { validateTransferAdmin, validateTransferControl, contentTransferId, declaredContent, hashTransferRequest, validateTransferTypedPayload, TRANSFER_EXPECTED_FIELDS } from './transfer-wire.js';
import { validateTransferPayload } from './transfer-payloads.js';
import { signTransferPayload } from './transfer-signatures.js';
import { createTransferObjectKey, putOnce, readVerified, verifyObject } from './transfer-store.js';
import { reconcileTransfers } from './transfer-maintenance.js';
import { check, conflict, one, rows, NOW, all, where, packed, permitted, usage, below, realmGuard, transferEnabled, transferSigning, transferPolicy, policyGuard, transferAdminGuard, transferAuth, transferCurrentGuard, transferCommit, transferView, transferDescriptor } from './transfer-state.js';

export { configureTransferAuthority } from './transfer-state.js';
const encoder=new TextEncoder();
const ROOT='/v2/support/transfers/',ADMIN='/admin/v1/support/transfers/';
const controls=['poll','prepare','status','fetch','receipt'];
const resource=(device,kind)=>`support-transfer:${kind}:${device}`;
const version=kind=>`sdc.support.transfer-${kind}.v1`;
const binding=row=>strictJSON(row.binding);
const deviceActor=auth=>digest(canonical({device_id:auth.device,key_id:auth.key}));
const viewSQL=`json_object('transfer_id',transfer_id,'artifact_id',artifact_id,'case_id',case_id,'device_id',device_id,
  'direction',json_extract(binding,'$.direction'),'data_type',json_extract(binding,'$.data_type'),'payload_schema',json_extract(binding,'$.payload_schema'),
  'requested_by',json_extract(binding,'$.requested_by'),'approved_by',approved_by,'intent_hash',intent_hash,'request_hash',request_hash,'approval_id',approval_id,'state',state,'deny_reason',deny_reason,'attempts_used',attempts_used,'max_attempts',4,
  'sha256',sha256,'size',size,'expires_at',expires_at,'content_expires_at',content_expires_at,'available_at',available_at)`;
const adminResult=(code,id)=>({sql:`(SELECT json_object('status',200,'data',json_object('code',?,'transfers',json_array(json(${viewSQL})) )) FROM support_transfers WHERE tenant_id=? AND transfer_id=?)`,args:[code,id.tenant,id.transfer]});
function actionWrite(s,kind,id,row,actor,hash,result,{key=null}={}) {
  const value=typeof result.sql==='string'?result:{sql:'json(?)',args:[canonical(result)]};
  return [`INSERT INTO support_transfer_actions(tenant_id,kind,action_id,transfer_id,case_id,device_id,key_id,actor_ref,body_hash,result,created_at)
    SELECT ?,?,?,?,?,?,?,?,?,${value.sql},$TIME WHERE $COMMIT`,[s.tenant,kind,id,row.transfer_id??null,row.case_id,row.device_id,key,actor,hash,...value.args]];
}
async function priorAction(repo,s,kind,id,hash,actor,guard) {
  check(await permitted(repo,guard));
  const row=await one(repo,'SELECT * FROM support_transfer_actions WHERE tenant_id=? AND kind=? AND action_id=?',[s.tenant,kind,id]);
  if(!row)return null;check(row.actor_ref===actor);conflict(row.body_hash===hash);return strictJSON(row.result);
}
async function savedCommit(repo,s,kind,id,row,hash,actor,guard,writes,options,result) {
  try {await transferCommit(repo,s,kind,guard,[...writes,actionWrite(s,kind,id,row,actor,hash,result,{key:options.auth?.key??null})],{...options,resource:row.transfer_id??row.case_id});}
  catch(error){const saved=await priorAction(repo,s,kind,id,hash,actor,options.authorization??guard);if(saved)return saved;throw error;}
  return priorAction(repo,s,kind,id,hash,actor,options.authorization??guard);
}
async function load(repo,s,id) {
  check(uuid(id),400,'SUPPORT_INVALID_TRANSFER_CONTRACT');repo.tenant(s.tenant);
  const row=await one(repo,'SELECT * FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND installation_id=? AND environment=?',[s.tenant,id,s.installation,s.environment]);
  check(row);return row;
}
const revision=row=>where('EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND revision=?)',row.tenant_id,row.transfer_id,row.revision);
function registration(p,b) {
  const r=p.registrations.find(r=>['direction','data_type','payload_schema'].every(k=>r[k]===b[k]));check(r);return r;
}
function deviceRow(s,auth,row) {
  const b=binding(row);
  check(row.tenant_id===s.tenant&&row.installation_id===s.installation&&row.environment===s.environment&&row.device_id===auth.device&&b.key_id===auth.key&&b.device_epoch===auth.epoch);
  return b;
}
async function baseDeviceGuard(env,s,repo,auth) {
  transferAuth(env,s,auth);
  const provision=await provisionDeviceGuard(env,s,repo,auth,'support');
  return all(realmGuard(env),provision,where(`EXISTS(SELECT 1 FROM devices d JOIN device_credentials k ON k.tenant_id=d.tenant_id AND k.device_id=d.device_id
    WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active' AND d.policy_epoch=? AND k.key_id=? AND k.ciphertext=?
    AND k.status='active' AND k.realm_epoch=? AND (k.expires_at IS NULL OR k.expires_at>${NOW}))`,s.tenant,auth.device,s.installation,s.environment,auth.epoch,auth.key,auth.credential.ciphertext,env.REALM_EPOCH));
}
function readGuard(env,s,row,admin) {
  return all(realmGuard(env),transferAdminGuard(env,s,admin,{device:row.device_id,read:true}),caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:admin,permission:'case.read'}),
    where(`EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND state='available' AND deny_reason='none' AND content_expires_at>${NOW})`,s.tenant,row.transfer_id));
}
function quota(s,device,kind='control') {
  return below(s,resource(device,kind),kind==='prepare'?100:2880);
}
const quotaWrites=(s,device,kind='control')=>[usage(s,resource(device,kind))];
const countGuard=(s,row)=>where(`(SELECT count(*) FROM support_transfers WHERE tenant_id=? AND case_id=? AND prepared_at IS NOT NULL)<10
  AND COALESCE((SELECT sum(size) FROM support_transfers WHERE tenant_id=? AND case_id=? AND prepared_at IS NOT NULL),0)+?<=10485760`,s.tenant,row.case_id,s.tenant,row.case_id,row.size);
async function manifest(row,key,sha,size) {
  return digest(canonical({transfer_id:row.transfer_id,artifact_id:row.artifact_id,binding:binding(row),object_key:key,sha256:sha,size,created_at:row.created_at,expires_at:row.content_expires_at}));
}

async function propose(body,env,s,repo,admin,hash,now) {
  const p=await transferPolicy(env),authorization=transferAdminGuard(env,s,admin,{device:body.device_id}),actor=await actorRef(admin);
  const current=all(authorization,policyGuard(env,p),caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,caseEpoch:body.case_epoch,consentEpoch:body.local_consent_epoch}));
  const saved=await priorAction(repo,s,'propose',body.transfer_id,hash,actor,current);if(saved)return saved;
  const r=registration(p,body),select=packed(current);
  const source=await one(repo,`SELECT c.*,d.policy_epoch AS device_epoch,e.claim_id,k.key_id FROM support_cases c JOIN devices d ON d.tenant_id=c.tenant_id AND d.device_id=c.device_id
    JOIN device_credentials k ON k.tenant_id=d.tenant_id AND k.device_id=d.device_id AND k.status='active' JOIN enrollments e ON e.tenant_id=k.tenant_id AND e.device_id=k.device_id AND e.key_id=k.key_id AND e.state='active'
    WHERE c.tenant_id=? AND c.case_id=? AND k.realm_epoch=? AND e.realm_epoch=? AND (${select.sql})`,[s.tenant,body.case_id,env.REALM_EPOCH,env.REALM_EPOCH,...select.args]);check(source);
  const auth={device:body.device_id,key:source.key_id,epoch:source.device_epoch};
  const local=localConsentGuard(s,auth,{caseId:body.case_id,caseEpoch:body.case_epoch,consentEpoch:body.local_consent_epoch,requestedBy:actor});check(await permitted(repo,local));
  if(body.content!==null)validateTransferPayload(encoder.encode(body.content),{dataType:r.data_type,payloadSchema:r.payload_schema,caseId:body.case_id,now});
  const b={product:'hermes-mcs',audience:env.AUDIENCE,tenant:s.tenant,installation:s.installation,environment:s.environment,device_id:body.device_id,case_id:body.case_id,claim_id:source.claim_id,key_id:source.key_id,
    realm_epoch:env.REALM_EPOCH,policy_epoch:source.policy_epoch,device_epoch:source.device_epoch,case_epoch:body.case_epoch,local_consent_epoch:body.local_consent_epoch,
    direction:r.direction,data_type:r.data_type,payload_schema:r.payload_schema,generator_id:r.generator_id,recipient_id:r.recipient_id,requested_by:actor,requester_issuer:admin.issuer,requester_subject:admin.subject,policy_revision:p.policy_revision,policy_hash:p.hash};
  const intent=await digest(canonical({transfer_id:body.transfer_id,artifact_id:body.artifact_id,binding:b,max_bytes:r.max_bytes,content:body.content})),expires=Math.min(now+1800000,source.expires_at),contentExpires=now+604800000;
  const g=all(current,local,quota(s,body.device_id,'prepare'),below(s,'support-transfer:prepare',1000),where(`EXISTS(SELECT 1 FROM device_credentials k JOIN enrollments e
    ON e.tenant_id=k.tenant_id AND e.device_id=k.device_id AND e.key_id=k.key_id WHERE k.tenant_id=? AND k.device_id=? AND k.key_id=? AND k.status='active' AND k.realm_epoch=?
    AND (k.expires_at IS NULL OR k.expires_at>${NOW}) AND e.claim_id=? AND e.state='active' AND e.realm_epoch=?)`,s.tenant,body.device_id,source.key_id,env.REALM_EPOCH,source.claim_id,env.REALM_EPOCH),
    where('NOT EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND (transfer_id=? OR artifact_id=?))',s.tenant,body.transfer_id,body.artifact_id));
  const row={transfer_id:body.transfer_id,case_id:body.case_id,device_id:body.device_id};
  return savedCommit(repo,s,'propose',body.transfer_id,row,hash,actor,g,[
    [`INSERT INTO support_transfers(tenant_id,transfer_id,artifact_id,device_id,case_id,installation_id,environment,binding,intent_hash,propose_hash,max_bytes,content_source,issued_at,expires_at,content_expires_at,created_at,updated_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,$TIME,$TIME WHERE $COMMIT`,[s.tenant,body.transfer_id,body.artifact_id,body.device_id,body.case_id,s.installation,s.environment,canonical(b),intent,hash,r.max_bytes,body.content,now,expires,contentExpires]],
    ...quotaWrites(s,body.device_id,'prepare'),usage(s,'support-transfer:prepare'),
  ],{admin,authorization},adminResult('transfer_proposed',{tenant:s.tenant,transfer:body.transfer_id}));
}
async function approve(body,env,s,repo,admin,hash,now) {
  const row=await load(repo,s,body.transfer_id),p=await transferPolicy(env),b=binding(row),authorization=transferAdminGuard(env,s,admin,{device:row.device_id,approver:true}),actor=await actorRef(admin);
  const approver=caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:admin,permission:'case.approve',caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch});
  const saved=await priorAction(repo,s,'approve',body.approval_id,hash,actor,all(authorization,approver));if(saved)return saved;
  conflict(body.intent_hash===row.intent_hash&&row.approval_id===null&&row.deny_reason==='none');registration(p,b);
  const purpose=b.direction==='device_to_central'?'transfer-request':'transfer-delivery';
  const payload={schema_version:`sdc.support.${purpose}.v1`,transfer_id:row.transfer_id,artifact_id:row.artifact_id,product:'hermes-mcs',...Object.fromEntries(TRANSFER_EXPECTED_FIELDS.map(k=>[k,b[k]])),
    direction:b.direction,data_type:b.data_type,payload_schema:b.payload_schema,generator_id:b.generator_id,recipient_id:b.recipient_id,requested_by:b.requested_by,approved_by:actor,approval_id:body.approval_id,
    issued_at:now,not_before:now,expires_at:Math.min(now+300000,row.expires_at),request_hash:'0'.repeat(64)};
  let raw=null,key=null,manifestHash=null;
  if(purpose==='transfer-request')payload.max_bytes=row.max_bytes;
  else {
    raw=encoder.encode(row.content_source??'');validateTransferPayload(raw,{dataType:b.data_type,payloadSchema:b.payload_schema,caseId:row.case_id,now});
    payload.sha256=await digest(raw);payload.size=raw.length;key=await createTransferObjectKey(b.realm_epoch);manifestHash=await manifest(row,key,payload.sha256,payload.size);
  }
  payload.request_hash=await hashTransferRequest(payload);await validateTransferTypedPayload(purpose,payload,{now});
  const g=all(authorization,approver,transferCurrentGuard(env,s,row,p,{approval:false}),revision(row),where('EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND approval_id IS NULL)',s.tenant,row.transfer_id),
    ...(raw?[countGuard(s,{...row,size:raw.length})]:[]));
  const writes=[['UPDATE support_transfers SET approval_id=?,approval_hash=?,approver_issuer=?,approver_subject=?,approved_by=?,request_hash=?,signed_request=?,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT',
    [body.approval_id,hash,admin.issuer,admin.subject,actor,payload.request_hash,canonical(payload),s.tenant,row.transfer_id]]];
  if(raw)writes.push(['UPDATE support_transfers SET sha256=?,size=?,object_key=?,manifest_hash=?,prepared_at=$TIME,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT',[payload.sha256,raw.length,key,manifestHash,s.tenant,row.transfer_id]]);
  const result=await savedCommit(repo,s,'approve',body.approval_id,row,hash,actor,g,writes,{admin,authorization},adminResult('transfer_approved',{tenant:s.tenant,transfer:row.transfer_id}));
  // Only a successful attempt CAS may initiate a PUT; replay returns the saved approval fact and cron can claim an unsent reservation.
  if(raw) {
    const fresh=await load(repo,s,row.transfer_id);
    if(fresh.state==='prepared'&&fresh.put_attempt_id===null&&fresh.active_attempt_id===null&&fresh.content_source!==null&&!await one(repo,'SELECT device_id FROM support_transfer_slots WHERE tenant_id=? AND device_id=?',[s.tenant,row.device_id])) {
      try {
        const attempt=await beginAttempt(env,s,repo,fresh,p,{admin,authorization});
        await storeContent(env,s,repo,fresh,p,attempt,raw,{admin,authorization});
      }catch(error) {
        if(!(error instanceof HttpError&&([403,409].includes(error.status)||error.status===503&&error.code==='SUPPORT_TRANSFER_RECONCILING')))throw error;
        // This acknowledges the saved approval only. Current authority still gates its receipt; storage remains separate.
        check(await permitted(repo,authorization));
      }
    }
  }
  return result;
}
async function revoke(body,env,s,repo,admin,hash) {
  const row=await load(repo,s,body.transfer_id),authorization=transferAdminGuard(env,s,admin,{device:row.device_id,approver:true}),actor=await actorRef(admin);
  // ミューテーションには承認者権限を要求(configurationsのrevoke/restartのservice revokeと揃える)。
  const approve=caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:admin,permission:'case.approve'});
  const g=all(authorization,approve);
  const saved=await priorAction(repo,s,'revoke',body.revoke_id,hash,actor,g);if(saved)return saved;
  return savedCommit(repo,s,'revoke',body.revoke_id,row,hash,actor,g,[
    ["UPDATE support_transfers SET deny_reason=CASE WHEN deny_reason='none' THEN 'revoked' ELSE deny_reason END,content_source=NULL,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT",[s.tenant,row.transfer_id]],
  ],{admin,authorization},adminResult('transfer_revoked',{tenant:s.tenant,transfer:row.transfer_id}));
}
async function readAdmin(body,env,s,repo,admin) {
  const authorization=transferAdminGuard(env,s,admin,{device:body.device_id,read:true}),g=all(authorization,caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.read'}),quota(s,body.device_id));
  const pg=packed(g),data=await rows(repo,`SELECT * FROM support_transfers WHERE tenant_id=? AND case_id=? AND device_id=? AND installation_id=? AND environment=? AND (${pg.sql}) ORDER BY created_at,transfer_id LIMIT 101`,[s.tenant,body.case_id,body.device_id,s.installation,s.environment,...pg.args]);
  check(data.length<=100,503,'SUPPORT_TRANSFER_UNAVAILABLE');
  await transferCommit(repo,s,'read',g,quotaWrites(s,body.device_id),{admin,authorization,resource:body.case_id});
  return {status:200,data:{code:'transfers_read',transfers:data.map(transferView)}};
}
function rawResponse(raw,row) {
  return new Response(raw,{headers:{'content-type':'application/json','content-length':String(row.size),'x-sdc-content-sha256':row.sha256,'cache-control':'no-store','x-content-type-options':'nosniff','content-security-policy':"default-src 'none'; frame-ancestors 'none'"}});
}
async function readArtifact(body,env,s,repo,admin,request) {
  check(!request||!['range','if-match','if-none-match','if-modified-since','if-unmodified-since'].some(k=>request.headers.has(k)),400,'SUPPORT_INVALID_TRANSFER_CONTRACT');
  const row=await load(repo,s,body.transfer_id),p=await transferPolicy(env),b=binding(row),g=all(readGuard(env,s,row,admin),policyGuard(env,p),where('?=? AND ?=?',b.policy_hash,p.hash,b.policy_revision,p.policy_revision),quota(s,row.device_id));check(await permitted(repo,g));
  const raw=await readVerified(env.SUPPORT_ARTIFACTS,row.object_key,transferDescriptor(row),row.object_version);
  validateTransferPayload(raw,{dataType:b.data_type,payloadSchema:b.payload_schema,caseId:row.case_id,now:repo.now()});
  await transferCommit(repo,s,'artifact_read',g,quotaWrites(s,row.device_id),{admin,authorization:transferAdminGuard(env,s,admin,{device:row.device_id,read:true}),resource:row.transfer_id});
  return rawResponse(raw,row);
}
export async function transferAdminMutation(path,body,env,s,repo,admin,id,now,options={}) {
  transferEnabled(env);const kind=path.slice(ADMIN.length);check(path.startsWith(ADMIN)&&['propose','approve','revoke','read','artifact'].includes(kind),400,'UNKNOWN_ROUTE');
  validateTransferAdmin(kind,body);const hash=options.requestHash??await digest(canonical(body));
  if(kind==='propose')return propose(body,env,s,repo,admin,hash,now);
  if(kind==='approve')return approve(body,env,s,repo,admin,hash,now);
  if(kind==='revoke')return revoke(body,env,s,repo,admin,hash);
  if(kind==='read')return readAdmin(body,env,s,repo,admin);
  return readArtifact(body,env,s,repo,admin,options.request);
}

async function poll(body,env,s,repo,auth,p,base) {
  const actor=await deviceActor(auth),hash=auth.bodyHash;
  const scopeGuard=all(base,policyGuard(env,p),where(`EXISTS(SELECT 1 FROM support_local_consents WHERE tenant_id=? AND device_id=? AND key_id=? AND case_id=? AND local_consent_epoch=? AND expires_at>${NOW})`,s.tenant,auth.device,auth.key,body.case_id,body.local_consent_epoch));
  const saved=await priorAction(repo,s,'poll',body.poll_id,hash,actor,scopeGuard);
  if(saved) {
    if(saved.request!==null) {
      const known=await one(repo,`SELECT t.* FROM support_transfers t JOIN support_transfer_actions a ON a.tenant_id=t.tenant_id AND a.transfer_id=t.transfer_id
        WHERE a.tenant_id=? AND a.kind='poll' AND a.action_id=?`,[s.tenant,body.poll_id]);
      check(known);deviceRow(s,auth,known);check(await permitted(repo,transferCurrentGuard(env,s,known,p)));
    }
    return saved;
  }
  const candidates=await rows(repo,"SELECT * FROM support_transfers WHERE tenant_id=? AND device_id=? AND case_id=? AND approval_id IS NOT NULL AND deny_reason='none' AND state!='deleted' ORDER BY created_at,transfer_id LIMIT 100",[s.tenant,auth.device,body.case_id]);
  let row=null;
  for(const c of candidates) {
    const b=binding(c);
    if(c.installation_id!==s.installation||c.environment!==s.environment||b.key_id!==auth.key||b.device_epoch!==auth.epoch)continue;
    if(b.direction==='device_to_central'&&c.prepared_at!==null)continue;
    if(b.direction==='central_to_device'&&(c.state!=='available'||await one(repo,"SELECT action_id FROM support_transfer_actions WHERE tenant_id=? AND transfer_id=? AND kind='receipt'",[s.tenant,c.transfer_id])))continue;
    if(b.local_consent_epoch===body.local_consent_epoch&&await permitted(repo,transferCurrentGuard(env,s,c,p))){row=c;break;}
  }
  const writes=quotaWrites(s,auth.device);
  if(row&&row.envelope===null) {
    const purpose=binding(row).direction==='device_to_central'?'transfer-request':'transfer-delivery';
    const envelope=await signTransferPayload(strictJSON(row.signed_request),{...transferSigning(env),purpose,now:repo.now()});
    // Console fixes the approved payload; only the Broker holds its signing secret.
    writes.unshift(['UPDATE support_transfers SET envelope=?,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND envelope IS NULL AND $COMMIT',[canonical(envelope),s.tenant,row.transfer_id]]);
  }
  const g=all(scopeGuard,quota(s,auth.device),...(row?[transferCurrentGuard(env,s,row,p),where('EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND signed_request=?)',s.tenant,row.transfer_id,row.signed_request)]:[]));
  // Concurrent signers return the immutable CAS winner, never their uncommitted PSS bytes.
  const data=row?{sql:"(SELECT json_object('schema_version',?,'request',json(envelope)) FROM support_transfers WHERE tenant_id=? AND transfer_id=?)",args:[version('poll-response'),s.tenant,row.transfer_id]}:{schema_version:version('poll-response'),request:null};
  return savedCommit(repo,s,'poll',body.poll_id,row??{transfer_id:null,case_id:body.case_id,device_id:auth.device},hash,actor,g,writes,{auth,authorization:scopeGuard},data);
}
async function prepare(body,env,s,repo,auth,p,base) {
  const row=await load(repo,s,body.transfer_id),b=deviceRow(s,auth,row),actor=await deviceActor(auth);
  const g=all(base,transferCurrentGuard(env,s,row,p));check(b.direction==='device_to_central'&&body.request_hash===row.request_hash);
  const saved=await priorAction(repo,s,'prepare',body.transfer_id,auth.bodyHash,actor,g);if(saved)return saved;
  conflict(row.prepared_at===null&&body.size<=row.max_bytes);
  const key=await createTransferObjectKey(b.realm_epoch),mh=await manifest(row,key,body.sha256,body.size);
  const result={sql:`(SELECT json_object('schema_version',?,'transfer_id',transfer_id,'state',state,'attempts_used',attempts_used,'max_attempts',4,'expires_at',expires_at) FROM support_transfers WHERE tenant_id=? AND transfer_id=?)`,args:[version('prepare-response'),s.tenant,row.transfer_id]};
  return savedCommit(repo,s,'prepare',body.transfer_id,row,auth.bodyHash,actor,all(g,revision(row),countGuard(s,{...row,size:body.size}),quota(s,auth.device,'prepare')),[
    ['UPDATE support_transfers SET sha256=?,size=?,object_key=?,manifest_hash=?,local_receipt_id=?,prepare_hash=?,prepared_at=$TIME,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT',[body.sha256,body.size,key,mh,body.local_receipt_id,auth.bodyHash,s.tenant,row.transfer_id]],
    ...quotaWrites(s,auth.device,'prepare'),
  ],{auth,authorization:g},result);
}
async function status(body,env,s,repo,auth,base) {
  const row=await load(repo,s,body.transfer_id);deviceRow(s,auth,row);
  // Known receipt reconciliation survives case expiry, but never current device/key/realm revocation.
  check(row.local_receipt_id!==null);
  await transferCommit(repo,s,'status',all(base,quota(s,auth.device)),quotaWrites(s,auth.device),{auth,resource:row.transfer_id});
  const latest=await load(repo,s,row.transfer_id);
  return {schema_version:version('status-response'),transfer_id:row.transfer_id,state:latest.state,deny_reason:latest.deny_reason,attempts_used:latest.attempts_used,max_attempts:4,sha256:latest.sha256,size:latest.size,expires_at:latest.expires_at};
}
async function fetchArtifact(body,request,env,s,repo,auth,p,base) {
  check(!['range','if-match','if-none-match','if-modified-since','if-unmodified-since'].some(k=>request.headers.has(k)),400,'SUPPORT_INVALID_TRANSFER_CONTRACT');
  let row=await load(repo,s,body.transfer_id);const b=deviceRow(s,auth,row),actor=await deviceActor(auth);
  check(b.direction==='central_to_device'&&body.request_hash===row.request_hash);
  const current=all(base,transferCurrentGuard(env,s,row,p),where(`EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND state='available' AND deny_reason='none' AND (local_receipt_id IS NULL OR local_receipt_id=?))`,s.tenant,row.transfer_id,body.local_receipt_id));
  check(await permitted(repo,current));
  const saved=await priorAction(repo,s,'fetch',row.transfer_id,auth.bodyHash,actor,current);
  if(!saved)await savedCommit(repo,s,'fetch',row.transfer_id,row,auth.bodyHash,actor,current,[
    ['UPDATE support_transfers SET local_receipt_id=?,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT',[body.local_receipt_id,s.tenant,row.transfer_id]],
  ],{auth,authorization:current},{transfer_id:row.transfer_id,local_receipt_id:body.local_receipt_id});
  row=await load(repo,s,row.transfer_id);
  const raw=await readVerified(env.SUPPORT_ARTIFACTS,row.object_key,transferDescriptor(row),row.object_version);
  validateTransferPayload(raw,{dataType:b.data_type,payloadSchema:b.payload_schema,caseId:row.case_id,now:repo.now()});
  // The Connector serializes the physical download; this CAS covers the complete server-side read before response creation.
  await transferCommit(repo,s,'fetch_read',all(current,quota(s,auth.device),where('NOT EXISTS(SELECT 1 FROM support_transfer_slots WHERE tenant_id=? AND device_id=?)',s.tenant,auth.device)),quotaWrites(s,auth.device),{auth,resource:row.transfer_id});
  return rawResponse(raw,row);
}
async function receipt(body,env,s,repo,auth,base) {
  const row=await load(repo,s,body.transfer_id),b=deviceRow(s,auth,row),actor=await deviceActor(auth);
  check(b.direction==='central_to_device'&&row.local_receipt_id===body.local_receipt_id&&row.request_hash===body.request_hash&&row.sha256===body.sha256);
  check(body.saved_at>=row.available_at&&body.saved_at<=repo.now()+300000,400,'SUPPORT_INVALID_TRANSFER_CONTRACT');
  const saved=await priorAction(repo,s,'receipt',body.local_receipt_id,auth.bodyHash,actor,base);if(saved)return saved;
  const result={sql:"json_object('schema_version',?,'transfer_id',?,'local_receipt_id',?,'sha256',?,'saved_at',?,'accepted_at',$TIME)",args:[version('receipt-response'),row.transfer_id,body.local_receipt_id,body.sha256,body.saved_at]};
  return savedCommit(repo,s,'receipt',body.local_receipt_id,row,auth.bodyHash,actor,all(base,quota(s,auth.device)),quotaWrites(s,auth.device),{auth,authorization:base},result);
}

async function headerAuth(request,declared,env,s,repo,now) {
  const device=request.headers.get('x-sdc-device'),key=request.headers.get('x-sdc-key-id'),time=request.headers.get('x-sdc-time'),nonce=request.headers.get('x-sdc-nonce'),sig=request.headers.get('x-sdc-signature');
  check(uuid(device)&&uuid(key)&&/^\d{10}$/.test(time??'')&&/^[0-9a-f]{32}$/.test(nonce??'')&&/^[0-9a-f]{64}$/.test(sig??'')&&Math.abs(now-Number(time)*1000)<=300000,401,'UNAUTHENTICATED');
  const row=await repo.credential(s.tenant,device,key);check(row,401,'UNAUTHENTICATED');const secret=await decryptKey(env,s,row);
  const text=hmacText(env.AUDIENCE,new URL(request.url).pathname,device,key,time,nonce,declared.sha256),k=await crypto.subtle.importKey('raw',secret,{name:'HMAC',hash:'SHA-256'},false,['verify']);
  check(await crypto.subtle.verify('HMAC',k,bytes(sig),encoder.encode(text))&&Math.abs(repo.now()-Number(time)*1000)<=300000,401,'UNAUTHENTICATED');
  return {device,key,nonce,signedAt:Number(time)*1000,bodyHash:declared.sha256,requestHash:await digest(text),epoch:row.policy_epoch,credential:row};
}
async function beginAttempt(env,s,repo,row,p,options) {
  // signed_requestの期限は初回delivery窓の縛りで、'available'済み転送への冪等再送
  // (検証目的の再PUT)には適用しない。適用すると承認後300秒経過で冪等ACKが永遠に409になる。
  const requestExpiry=row.state==='available'?row.expires_at:strictJSON(row.signed_request).expires_at;
  const id=crypto.randomUUID(),owner=crypto.randomUUID(),expires=Math.min(repo.now()+30000,row.expires_at,requestExpiry),ordinal=row.attempts_used+1;
  const g=all(transferCurrentGuard(env,s,row,p),revision(row),where(`EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND prepared_at IS NOT NULL AND active_attempt_id IS NULL AND attempts_used<4
    AND (put_attempt_id IS NULL OR state='available')) AND NOT EXISTS(SELECT 1 FROM support_transfer_slots WHERE tenant_id=? AND device_id=?) AND ?>${NOW}`,s.tenant,row.transfer_id,s.tenant,row.device_id,expires),...(options.base?[options.base]:[]));
  await transferCommit(repo,s,'receiving',g,[
    ["INSERT INTO support_transfer_attempts(tenant_id,attempt_id,transfer_id,ordinal,owner_token,receive_state,receive_expires_at,created_at,updated_at) SELECT ?,?,?,?,?,'active',?,$TIME,$TIME WHERE $COMMIT",[s.tenant,id,row.transfer_id,ordinal,owner,expires]],
    ['INSERT INTO support_transfer_slots SELECT ?,?,?,?,$TIME,$TIME WHERE $COMMIT',[s.tenant,row.device_id,row.transfer_id,id]],
    ["UPDATE support_transfers SET state=CASE WHEN state='available' THEN state ELSE 'receiving' END,active_attempt_id=?,attempts_used=attempts_used+1,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT",[id,s.tenant,row.transfer_id]],
  ],{...options,resource:row.transfer_id});return {id,owner,expires};
}
function ownerGuard(s,row,a) {
  return where(`EXISTS(SELECT 1 FROM support_transfer_attempts a JOIN support_transfer_slots z ON z.tenant_id=a.tenant_id AND z.transfer_id=a.transfer_id AND z.attempt_id=a.attempt_id
    JOIN support_transfers t ON t.tenant_id=a.tenant_id AND t.transfer_id=a.transfer_id WHERE a.tenant_id=? AND a.attempt_id=? AND a.owner_token=? AND a.transfer_id=? AND z.device_id=?
    AND a.receive_state IN ('active','validated') AND a.receive_expires_at>${NOW} AND t.active_attempt_id=a.attempt_id)`,s.tenant,a.id,a.owner,row.transfer_id,row.device_id);
}
async function endReceive(env,s,repo,row,a,failed=false) {
  // Only a pre-PUT attempt may be released by a local read/validation failure; no timer settles a PUT writer.
  const g=all(realmGuard(env),ownerGuard(s,row,a),where('NOT EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=? AND attempt_id=?)',s.tenant,a.id));
  try {await transferCommit(repo,s,'receive_ended',g,[
    ["UPDATE support_transfer_attempts SET receive_state=?,updated_at=$TIME WHERE tenant_id=? AND attempt_id=? AND owner_token=? AND $COMMIT",[failed?'failed':'validated',s.tenant,a.id,a.owner]],
    ['DELETE FROM support_transfer_slots WHERE tenant_id=? AND device_id=? AND transfer_id=? AND attempt_id=? AND $COMMIT',[s.tenant,row.device_id,row.transfer_id,a.id]],
    ["UPDATE support_transfers SET state=CASE WHEN state='available' THEN state ELSE 'prepared' END,active_attempt_id=NULL,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND active_attempt_id=? AND $COMMIT",[s.tenant,row.transfer_id,a.id]],
  ],{resource:row.transfer_id});}catch(error){if(!(error instanceof HttpError&&error.status===409))throw error;}
}
async function boundedBody(request,size,deadline,clock) {
  check(request.body&&typeof request.body.getReader==='function',400,'EMPTY_BODY');const reader=request.body.getReader(),raw=new Uint8Array(size);let offset=0,count=0,timer;
  const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>{reader.cancel().catch(()=>{});reject(new HttpError(408,'SUPPORT_TRANSFER_TIMEOUT'));},Math.max(1,Math.min(30000,deadline-clock())));});
  try {
    while(true) {
      check(clock()<deadline,408,'SUPPORT_TRANSFER_TIMEOUT');
      const part=await Promise.race([reader.read(),timeout]);if(part.done)break;
      check(part.value instanceof Uint8Array&&offset+part.value.length<=size,413,'BODY_TOO_LARGE');raw.set(part.value,offset);offset+=part.value.length;
      if(++count%256===0)await new Promise(resolve=>setTimeout(resolve,0));
    }
    conflict(offset===size);return raw;
  }finally{clearTimeout(timer);try{reader.cancel().catch(()=>{});}catch{ /* No body is logged. */ }}
}
export async function publishTransfer(env,s,repo,row,p,options={}) {
  const g=all(transferCurrentGuard(env,s,row,p),where(`EXISTS(SELECT 1 FROM support_transfers t WHERE t.tenant_id=? AND t.transfer_id=? AND t.state IN ('staged','validated','reconciling') AND t.object_version IS NOT NULL
    AND EXISTS(SELECT 1 FROM support_transfer_io i WHERE i.tenant_id=t.tenant_id AND i.transfer_id=t.transfer_id AND i.kind='put' AND i.state='stored' AND i.object_version=t.object_version)
    AND NOT EXISTS(SELECT 1 FROM support_transfer_io i WHERE i.tenant_id=t.tenant_id AND i.transfer_id=t.transfer_id AND i.kind='put' AND i.state IN ('intent','unknown')))` ,s.tenant,row.transfer_id));
  await transferCommit(repo,s,'available',g,[
    ["UPDATE support_transfers SET state='validated',updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT",[s.tenant,row.transfer_id]],
    ["UPDATE support_transfers SET state='available',available_at=$TIME,content_source=NULL,active_attempt_id=NULL,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT",[s.tenant,row.transfer_id]],
    ['DELETE FROM support_transfer_slots WHERE tenant_id=? AND device_id=? AND transfer_id=? AND attempt_id=? AND $COMMIT',[s.tenant,row.device_id,row.transfer_id,row.put_attempt_id]],
  ],{...options,resource:row.transfer_id});
}
async function storeContent(env,s,repo,row,p,a,raw,options) {
  const g=all(transferCurrentGuard(env,s,row,p),ownerGuard(s,row,a),where('NOT EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=? AND transfer_id=? AND kind=?)',s.tenant,row.transfer_id,'put'));
  await transferCommit(repo,s,'put_intent',g,[
    ["INSERT INTO support_transfer_io(tenant_id,io_id,transfer_id,attempt_id,kind,state,created_at) SELECT ?,?,?,?,'put','intent',$TIME WHERE $COMMIT",[s.tenant,a.id,row.transfer_id,a.id]],
    ["UPDATE support_transfer_attempts SET receive_state='validated',put_started_at=$TIME,updated_at=$TIME WHERE tenant_id=? AND attempt_id=? AND owner_token=? AND $COMMIT",[s.tenant,a.id,a.owner]],
    ['UPDATE support_transfers SET put_attempt_id=?,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT',[a.id,s.tenant,row.transfer_id]],
  ],{...options,resource:row.transfer_id});
  // A canceled/expired continuation never dispatches a new provider call. A committed intent remains unknown for recovery.
  if(!await permitted(repo,all(transferCurrentGuard(env,s,row,p),ownerGuard(s,row,a)))) {
    // This live continuation has not called the provider. Crashed or timed-out continuations cannot manufacture this proof.
    await transferCommit(repo,s,'put_not_sent',all(realmGuard(env),where(`EXISTS(SELECT 1 FROM support_transfer_io i JOIN support_transfer_attempts a ON a.tenant_id=i.tenant_id AND a.attempt_id=i.attempt_id
      WHERE i.tenant_id=? AND i.io_id=? AND i.state='intent' AND a.owner_token=?)`,s.tenant,a.id,a.owner)),[
      ["UPDATE support_transfer_io SET state='not_sent',code='PUT_NOT_SENT',ended_at=$TIME WHERE tenant_id=? AND io_id=? AND state='intent' AND $COMMIT",[s.tenant,a.id]],
      ["UPDATE support_transfers SET deny_reason=CASE WHEN deny_reason='none' THEN 'revoked' ELSE deny_reason END,state='reconciling',content_source=NULL,active_attempt_id=NULL,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT",[s.tenant,row.transfer_id]],
      ['DELETE FROM support_transfer_slots WHERE tenant_id=? AND device_id=? AND transfer_id=? AND attempt_id=? AND $COMMIT',[s.tenant,row.device_id,row.transfer_id,a.id]],
    ],{resource:row.transfer_id});
    throw new HttpError(403,'SCOPE_DENIED');
  }
  const descriptor=transferDescriptor({...row,put_attempt_id:a.id});let outcome=await putOnce(env.SUPPORT_ARTIFACTS,row.object_key,raw,descriptor);
  if(outcome.state==='exists') {
    const proof=await verifyObject(env.SUPPORT_ARTIFACTS,row.object_key,descriptor);outcome=proof.state==='match'?{state:'stored',version:proof.version}:outcome;
  }
  const terminal=outcome.state==='stored'||outcome.state==='exists';
  await transferCommit(repo,s,'put_'+outcome.state,all(realmGuard(env),where("EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=? AND io_id=? AND kind='put' AND state IN ('intent','unknown'))",s.tenant,a.id)),[
    ['UPDATE support_transfer_io SET state=?,object_version=?,code=?,ended_at=$TIME WHERE tenant_id=? AND io_id=? AND $COMMIT',[outcome.state==='unknown'?'unknown':outcome.state,outcome.version??null,outcome.state==='unknown'?'PUT_UNKNOWN':outcome.state==='exists'?'OBJECT_CONFLICT':'PUT_STORED',s.tenant,a.id]],
    ["UPDATE support_transfer_attempts SET receive_state='validated',updated_at=$TIME WHERE tenant_id=? AND attempt_id=? AND receive_state='active' AND $COMMIT",[s.tenant,a.id]],
    ["UPDATE support_transfers SET state=?,object_version=COALESCE(object_version,?),revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND state!='deleted' AND $COMMIT",[outcome.state==='stored'?'staged':'reconciling',outcome.version??null,s.tenant,row.transfer_id]],
    ...(terminal?[['DELETE FROM support_transfer_slots WHERE tenant_id=? AND device_id=? AND transfer_id=? AND attempt_id=? AND $COMMIT',[s.tenant,row.device_id,row.transfer_id,a.id]]]:[]),
  ],{resource:row.transfer_id});
  check(outcome.state==='stored',503,'SUPPORT_TRANSFER_RECONCILING');
  await publishTransfer(env,s,repo,await load(repo,s,row.transfer_id),p,options);
}
async function content(request,path,env,s,repo,auth,p,base,declared) {
  const row=await load(repo,s,contentTransferId(path)),b=deviceRow(s,auth,row);
  check(b.direction==='device_to_central'&&row.local_receipt_id!==null);conflict(declared.sha256===row.sha256&&declared.size===row.size);
  const a=await beginAttempt(env,s,repo,row,p,{auth,base});let raw;
  try {
    raw=await boundedBody(request,row.size,a.expires,repo.now);conflict(await digest(raw)===row.sha256);
    validateTransferPayload(raw,{dataType:b.data_type,payloadSchema:b.payload_schema,caseId:row.case_id,now:repo.now()});
  }catch(error){await endReceive(env,s,repo,row,a,true);throw error;}
  if(row.state==='available') {
    check(await permitted(repo,all(base,transferCurrentGuard(env,s,row,p))));await endReceive(env,s,repo,row,a);
  } else await storeContent(env,s,repo,row,p,a,raw,{auth});
  const latest=await load(repo,s,row.transfer_id);check(latest.state==='available'&&latest.deny_reason==='none',503,'SUPPORT_TRANSFER_RECONCILING');
  check(await permitted(repo,all(base,transferCurrentGuard(env,s,latest,p))));
  return {schema_version:version('content-response'),transfer_id:row.transfer_id,state:'available',sha256:row.sha256,size:row.size,available_at:latest.available_at};
}
export function createTransferBroker(clock=()=>Date.now(),{observer=null}={}) {
  return {async fetch(request,env) {
    const id=crypto.randomUUID();
    try {
      const path=boundary(request,env,'SUPPORT_HOST');transferEnabled(env);scope(env);
      check(request.method==='POST'&&path.startsWith(ROOT),400,'UNKNOWN_ROUTE');
      const isContent=path.startsWith(ROOT+'content/'),kind=path.slice(ROOT.length);check(isContent||controls.includes(kind),400,'UNKNOWN_ROUTE');
      const p=await transferPolicy(env),s=await resolveDeviceScope(env.FLEET_DB,{device_id:request.headers.get('x-sdc-device'),key_id:request.headers.get('x-sdc-key-id')},env);
      check(s.environment===env.ENVIRONMENT);const repo=new FleetRepository(env.FLEET_DB,clock,{tenant:s.tenant,globalLimits:true});
      let auth,body,declared;
      if(isContent){declared=declaredContent(request);auth=await headerAuth(request,declared,env,s,repo,clock());}
      else {const input=await readJSON(request);check(!(input.raw[0]===239&&input.raw[1]===187&&input.raw[2]===191),400,'INVALID_JSON');body=validateTransferControl(kind,input.body);auth=await verifyDevice(request,input.raw,env,s,repo,clock());}
      const base=await baseDeviceGuard(env,s,repo,auth);check(await permitted(repo,base));
      const data=isContent?await content(request,path,env,s,repo,auth,p,base,declared):kind==='poll'?await poll(body,env,s,repo,auth,p,base):kind==='prepare'?await prepare(body,env,s,repo,auth,p,base):kind==='status'?await status(body,env,s,repo,auth,base):kind==='fetch'?await fetchArtifact(body,request,env,s,repo,auth,p,base):await receipt(body,env,s,repo,auth,base);
      return data instanceof Response?data:response(200,data,id);
    }catch(error){await reportPlatformFailure(observer,'support',error,env,clock());return response(error instanceof HttpError?error.status:503,{code:error instanceof HttpError?error.code:'SUPPORT_TRANSFER_UNAVAILABLE'},id);}
  },async scheduled(env,s,repo) {
    await reconcileTransfers(env,s,repo);
    if(env.SUPPORT_TRANSFER_ENABLED!=='true'||env.SUPPORT_ENABLED!=='true')return;
    const p=await transferPolicy(env);
    const queued=await rows(repo,`SELECT * FROM support_transfers t WHERE tenant_id=? AND installation_id=? AND environment=? AND deny_reason='none' AND state='prepared'
      AND approval_id IS NOT NULL AND content_source IS NOT NULL AND put_attempt_id IS NULL AND active_attempt_id IS NULL AND attempts_used<4
      AND json_extract(binding,'$.direction')='central_to_device' AND NOT EXISTS(SELECT 1 FROM support_transfer_io i WHERE i.tenant_id=t.tenant_id AND i.transfer_id=t.transfer_id AND i.kind='put')
      ORDER BY COALESCE(last_checked_at,created_at),transfer_id LIMIT 20`,[s.tenant,s.installation,s.environment]);
    for(const row of queued)try {
      const b=binding(row),raw=encoder.encode(row.content_source);
      validateTransferPayload(raw,{dataType:b.data_type,payloadSchema:b.payload_schema,caseId:row.case_id,now:repo.now()});
      conflict(raw.length===row.size&&await digest(raw)===row.sha256);
      const attempt=await beginAttempt(env,s,repo,row,p,{});await storeContent(env,s,repo,row,p,attempt,raw,{});
    }catch(error){if(!(error instanceof HttpError&&[403,409].includes(error.status)))throw error;}
    const pending=await rows(repo,"SELECT * FROM support_transfers WHERE tenant_id=? AND state IN ('staged','reconciling') AND deny_reason='none' AND object_version IS NOT NULL ORDER BY COALESCE(last_checked_at,created_at),transfer_id LIMIT 20",[s.tenant]);
    for(const row of pending)try {await publishTransfer(env,s,repo,row,p);}catch(error){if(!(error instanceof HttpError&&[403,409].includes(error.status)))throw error;}
  }};
}
