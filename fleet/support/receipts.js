import { HttpError, exactFields } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { credentialRealmGuard } from '../tenancy.js';
import { canonical } from './contracts.js';

const hash=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
const deny=()=>{throw new HttpError(403,'SCOPE_DENIED');};
const clockSQL='(unixepoch()*1000)';

export async function readOperationStatus(body,env,s,repo,auth,id,now) {
  exactFields(body,['schema_version','status_id','operation_id','payload_hash','receipt_id','report_id']);
  if(body.schema_version!=='sdc.support.v1'||!uuid(body.status_id)||!uuid(body.operation_id)||!hash(body.payload_hash)||!uuid(body.receipt_id)||!uuid(body.report_id))throw new HttpError(400,'INVALID_SUPPORT_REQUEST');
  auth.allowed="d.state='active' AND c.status='active' AND d.installation_id=? AND d.environment=?";
  auth.allowedArgs=[s.installation,s.environment];
  auth.realmGuard=credentialRealmGuard(env,s);
  // Admission and its exact ACK are committed together; a planned receipt alone proves nothing.
  const admitted=canonical({schema_version:'sdc.support.v1',operation_id:body.operation_id,receipt_id:body.receipt_id,state:'locally_admitted'});
  const operationSQL=`o.tenant_id=? AND o.operation_id=? AND o.device_id=? AND o.installation_id=? AND o.environment=?
    AND o.payload_hash=? AND o.receipt_id=? AND (o.grant_id IS NOT NULL OR (
      o.grant_id IS NULL AND o.admission_id IS NOT NULL AND o.state IN ('locally_admitted','canceled','expired') AND o.state_revision=0
      AND EXISTS(SELECT 1 FROM support_device_requests a WHERE a.tenant_id=o.tenant_id AND a.device_id=o.device_id
        AND a.case_id=o.case_id AND a.operation_id=o.operation_id AND a.kind='admit' AND a.request_id=o.admission_id
        AND a.response=? AND length(a.body_hash)=64 AND a.body_hash NOT GLOB '*[^0-9a-f]*')
      AND NOT EXISTS(SELECT 1 FROM support_device_requests p WHERE p.tenant_id=o.tenant_id AND p.device_id=o.device_id
        AND p.case_id=o.case_id AND p.operation_id=o.operation_id AND p.kind='report')))`;
  const operationArgs=[s.tenant,body.operation_id,auth.device,s.installation,s.environment,body.payload_hash,body.receipt_id,admitted];
  const read=()=>repo.db.prepare(`SELECT o.state,o.state_revision,r.body_hash,r.response
    FROM support_operations o JOIN devices d ON d.tenant_id=o.tenant_id AND d.device_id=o.device_id
    JOIN device_credentials c ON c.tenant_id=d.tenant_id AND c.device_id=d.device_id
    LEFT JOIN support_device_requests r ON r.tenant_id=o.tenant_id AND r.device_id=o.device_id AND r.case_id=o.case_id
      AND r.operation_id=o.operation_id AND r.kind='report' AND r.request_id=?
    WHERE ${operationSQL} AND c.key_id=? AND d.policy_epoch=? AND c.ciphertext=? AND ${auth.allowed}
      AND (${auth.realmGuard.sql}) AND (c.expires_at IS NULL OR c.expires_at>${clockSQL})
      AND ABS(${clockSQL}-?)<=300000 AND NOT EXISTS(SELECT 1 FROM nonces n WHERE n.tenant_id=o.tenant_id
        AND n.device_id=o.device_id AND n.nonce=? AND n.expires_at>${clockSQL} AND n.request_hash!=?)`)
    .bind(body.report_id,...operationArgs,auth.key,auth.epoch,auth.credential.ciphertext,...auth.allowedArgs,...auth.realmGuard.args,auth.signedAt,auth.nonce,auth.requestHash).first();
  if(!await read())deny();
  await repo.commit(s.tenant,id,now,'receipt_read',`EXISTS(SELECT 1 FROM support_operations o WHERE ${operationSQL})`,operationArgs,[],
    {auth,audit:{action:'SUPPORT_RECEIPT_READ',resource:auth.device}});
  // A restore, rotation or revocation after the audit commit must not expose a stale snapshot.
  const row=await read();if(!row)deny();
  let report=null;
  if(row.response!==null) {
    try {
      const saved=JSON.parse(row.response);
      exactFields(saved,['schema_version','operation_id','receipt_id','state','state_revision']);
      if(saved.schema_version!=='sdc.support.v1'||saved.operation_id!==body.operation_id||saved.receipt_id!==body.receipt_id||
        !['running','succeeded','failed','unknown'].includes(saved.state)||!Number.isSafeInteger(saved.state_revision)||saved.state_revision<1||!hash(row.body_hash))throw new Error();
      report={body_hash:row.body_hash,state:saved.state,state_revision:saved.state_revision};
    } catch {throw new HttpError(503,'SUPPORT_RECEIPT_UNAVAILABLE');}
  }
  return {schema_version:'sdc.support.v1',operation_id:body.operation_id,receipt_id:body.receipt_id,report_id:body.report_id,
    report,operation:{state:row.state,state_revision:row.state_revision}};
}
