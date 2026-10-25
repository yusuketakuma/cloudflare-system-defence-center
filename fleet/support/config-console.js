import { strictJSON } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { adminScopeGuard } from '../tenancy.js';
import { caseGuard } from './cases.js';
import { CONFIG_LIMITS } from './config-wire.js';
import { check, rows, all, packed, permitted, NOW, configPolicy, configPolicyGuard, configRealmGuard, configAdminGuard, configRegistration } from './config-state.js';
import { transferPolicy, policyGuard as transferPolicyGuard, realmGuard as transferRealmGuard, transferAdminGuard, transferDescriptor } from './transfer-state.js';
import { readVerified } from './transfer-store.js';
import { validateTransferPayload } from './transfer-payloads.js';

const EXCERPTS_MAX=10;
// Guards throw 403 when the viewer holds no such grant; for an optional capability that means "not offered", not an error.
const denied=error=>{if(error?.status!==403)throw error;return false;};

// Display only: false here never blocks a write the handler would allow, and true never authorizes one (the handler re-checks the full scope).
async function registered(env,s,repo,device,now) {
  if(env.SUPPORT_ENABLED!=='true'||env.SUPPORT_CONFIG_ENABLED!=='true')return false;
  let p;
  try {p=await configPolicy(env);}catch {return false;}
  // Match the registration against the device's current key, claim and epochs, so a stale registration never shows a proposal form.
  const current=await rows(repo,`SELECT d.policy_epoch AS device_epoch,k.key_id,e.claim_id,CASE WHEN d.tenant_id='self' THEN 1 ELSE (SELECT tc.policy_epoch FROM tenant_contracts tc WHERE tc.tenant_id=d.tenant_id AND tc.state='active') END AS policy_epoch
    FROM devices d JOIN device_credentials k ON k.tenant_id=d.tenant_id AND k.device_id=d.device_id JOIN enrollments e ON e.tenant_id=k.tenant_id AND e.device_id=k.device_id AND e.key_id=k.key_id
    WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active' AND k.status='active' AND k.realm_epoch=? AND (k.expires_at IS NULL OR k.expires_at>${NOW}) AND e.state='active' AND e.realm_epoch=k.realm_epoch`,
  [s.tenant,device,s.installation,s.environment,env.REALM_EPOCH]);
  if(current.length!==1)return false;
  const b={product:'hermes-mcs',tenant:s.tenant,installation:s.installation,device_id:device,environment:s.environment,realm_epoch:env.REALM_EPOCH,config_profile_id:'support-poll',...current[0]};
  try {configRegistration(p,b,now);}catch(error){return denied(error);}
  return permitted(repo,all(configRealmGuard(env),configPolicyGuard(env,p)));
}

// Same checks as the transfer artifact read (current case.read, available, policy binding, whole bytes/version/size), without its audit/quota write: a GET never changes state.
async function excerpts(env,s,repo,identity,c,now,readObject) {
  if(env.SUPPORT_TRANSFER_ENABLED!=='true')return [];
  let p,read;
  try {p=await transferPolicy(env);read=all(transferRealmGuard(env),transferAdminGuard(env,s,identity,{device:c.device_id,read:true}),caseGuard(env,s,{caseId:c.case_id,deviceId:c.device_id,actor:identity,permission:'case.read'}),transferPolicyGuard(env,p));}catch {return [];}
  const g=packed(read);
  const open=`tenant_id=? AND case_id=? AND device_id=? AND installation_id=? AND environment=? AND state='available' AND deny_reason='none' AND content_expires_at>${NOW}
    AND json_extract(binding,'$.data_type')='config_excerpt' AND json_extract(binding,'$.direction')='device_to_central' AND json_extract(binding,'$.policy_revision')=? AND json_extract(binding,'$.policy_hash')=? AND (${g.sql})`;
  const args=[s.tenant,c.case_id,c.device_id,s.installation,s.environment,p.policy_revision,p.hash,...g.args];
  const found=await rows(repo,`SELECT * FROM support_transfers WHERE ${open} ORDER BY created_at DESC,transfer_id LIMIT ${EXCERPTS_MAX}`,args);
  const result=[];
  for(const row of found) {
    const b=strictJSON(row.binding);let v;
    try {
      const raw=await readObject(env.SUPPORT_ARTIFACTS,row.object_key,transferDescriptor(row),row.object_version);
      validateTransferPayload(raw,{dataType:b.data_type,payloadSchema:b.payload_schema,caseId:row.case_id,now});
      v=strictJSON(new TextDecoder('utf-8',{fatal:true}).decode(raw));
    } catch {continue;}// An unverifiable or changed object is simply not offered as a base; nothing is repaired or shown from it.
    // Unknown base or value can never serve as the base of a change (ADR-0014 §2).
    if(v.profile_id!=='support-poll'||!Number.isSafeInteger(v.base_revision)||v.base_revision<1||![30,60].includes(v.settings.poll_interval_seconds))continue;
    result.push({excerpt_transfer_id:row.transfer_id,config_profile_id:'support-poll',base_revision:v.base_revision,from:v.settings.poll_interval_seconds,expires_at:row.content_expires_at});
  }
  if(!result.length)return result;
  // A revoke, expiry or policy change can land while R2 is read; offer only excerpts that are still open under the same policy after the last read.
  const still=new Set((await rows(repo,`SELECT transfer_id FROM support_transfers WHERE ${open} AND transfer_id IN (SELECT value FROM json_each(?))`,[...args,JSON.stringify(result.map(e=>e.excerpt_transfer_id))])).map(r=>r.transfer_id));
  return result.filter(e=>still.has(e.excerpt_transfer_id));
}

/**
 * Console read model for one case: known operation metadata (always, under current case.read), whether the profile is registered,
 * and verified excerpts only when registered and the viewer may currently operate. A missing 0017 schema surfaces as a storage error (503), never an empty success.
 */
export async function readConfigConsole({case_id,device_id},env,s,repo,identity,now,{readObject=readVerified}={}) {
  check(uuid(case_id)&&uuid(device_id),400,'INVALID_FIELDS');
  const c={case_id,device_id};
  const read=all(configAdminGuard(env,s,identity,{device:device_id,read:true}),caseGuard(env,s,{caseId:case_id,deviceId:device_id,actor:identity,permission:'case.read'})),g=packed(read);
  const found=await rows(repo,`SELECT o.operation_id,o.config_profile_id,o.base_revision,o.changes,o.effect_expires_at,o.intent_hash,o.approval_hash,o.state,o.state_revision,o.slot_held,o.cleanup_requested,
    EXISTS(SELECT 1 FROM support_config_integrity_holds h WHERE h.tenant_id=o.tenant_id AND h.device_id=o.device_id) AS integrity_hold,
    r.report_id,r.outcome_hash,r.sequence,r.phase,r.state AS report_state
    FROM support_config_operations o LEFT JOIN support_config_reports r ON r.tenant_id=o.tenant_id AND r.device_id=o.device_id AND r.report_id=o.forward_report_id
    WHERE o.tenant_id=? AND o.case_id=? AND o.device_id=? AND o.installation_id=? AND o.environment=? AND (${g.sql}) ORDER BY o.created_at DESC,o.operation_id LIMIT ${CONFIG_LIMITS.case_operations}`,
  [s.tenant,case_id,device_id,s.installation,s.environment,...g.args]);
  const operations=found.map(o=>({operation_id:o.operation_id,config_profile_id:o.config_profile_id,base_revision:o.base_revision,changes:strictJSON(o.changes),effect_expires_at:o.effect_expires_at,intent_hash:o.intent_hash,approval_hash:o.approval_hash,
    operation:{state:o.state,state_revision:o.state_revision,slot_held:o.slot_held===1,integrity_hold:o.integrity_hold===1,cleanup_requested:o.cleanup_requested===1},
    report:o.report_id===null?null:{report_id:o.report_id,outcome_hash:o.outcome_hash,sequence:o.sequence,phase:o.phase,state:o.report_state}}));
  const isRegistered=await registered(env,s,repo,device_id,now);
  let operate=false;
  if(isRegistered)operate=await (async()=>permitted(repo,all(adminScopeGuard(env,s,identity,{device:device_id,permission:'support.operate'}),caseGuard(env,s,{caseId:case_id,deviceId:device_id,actor:identity,permission:'case.operate'}))))().catch(denied);
  const offered=isRegistered&&operate?await excerpts(env,s,repo,identity,c,now,readObject):[];
  // Authority can end during the R2 reads above; the response is built only if the same read grant still holds now.
  check(await permitted(repo,read));
  return {view:{case_id,device_id,operations},registered:isRegistered,excerpts:offered};
}
