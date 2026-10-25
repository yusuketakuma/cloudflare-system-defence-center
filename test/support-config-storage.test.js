import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fleetDatabase, NOW } from './support.js';
import { canonical } from '../fleet/support/contracts.js';

// Storage-only fixtures: synthetic identities and accepted public contract data.
// Envelopes below have deliberately fake signatures; no cryptographic, provider,
// actual device, Cloudflare D1 or product-owner acceptance is claimed here.
const migration=readFileSync(new URL('../fleet/migrations/0017_support_configurations.sql',import.meta.url),'utf8');
const vectors=JSON.parse(readFileSync(new URL('../contracts/support/config-wire-vectors.json',import.meta.url),'utf8'));
const value=name=>structuredClone(vectors.positive.find(row=>row.name===name).value);
const H='1'.repeat(64),ISSUER='https://synthetic.cloudflareaccess.com',SUBJECT='synthetic-config-admin';
const uuid=()=>crypto.randomUUID(),j=JSON.stringify,hash=v=>createHash('sha256').update(canonical(v)).digest('hex');
const without=(v,key)=>Object.fromEntries(Object.entries(v).filter(([k])=>k!==key));
const envelope=(purpose,payload)=>({alg:'PS256',kid:'synthetic-storage-only',purpose,payload:Buffer.from(canonical(payload)).toString('base64url'),signature:'A'.repeat(512)});
const get=(x,sql,...args)=>x.db.sqlite.prepare(sql).get(...args);
const run=(x,sql,...args)=>x.db.sqlite.prepare(sql).run(...args);
function insert(x,table,row) {
  const keys=Object.keys(row);return run(x,`INSERT INTO ${table}(${keys.join(',')}) VALUES(${keys.map(()=>'?').join(',')})`,...keys.map(k=>row[k]));
}
function update(x,table,row,where,args) {
  const keys=Object.keys(row);return run(x,`UPDATE ${table} SET ${keys.map(k=>k+'=?').join(',')} WHERE ${where}`,...keys.map(k=>row[k]),...args);
}
function context(t) {
  const db=fleetDatabase();t.after(()=>db.close());
  if(!db.sqlite.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='support_config_operations'").get())db.sqlite.exec(migration);
  const x={db,C:value('Authorization chain')},i=x.C.intent;
  assert.equal(get(x,'SELECT COUNT(*) n FROM support_config_authority').n,0);
  assert.equal(get(x,'SELECT COUNT(*) n FROM support_config_authority_receipts').n,0);
  run(x,'INSERT INTO tenants VALUES(?)',i.tenant);
  run(x,'INSERT INTO installations VALUES(?,?,?,?)',i.tenant,i.installation,i.environment,'Synthetic config installation');
  run(x,'INSERT INTO admin_memberships VALUES(?,?,?,?,1)',i.tenant,ISSUER,SUBJECT,'tenant_admin');
  run(x,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,policy_epoch,created_at) VALUES(?,?,?,?,?,'active',?,?)",i.tenant,i.device_id,i.installation,i.environment,'Synthetic config device',i.device_epoch,NOW);
  run(x,"INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active','synthetic-not-a-secret','synthetic-storage',?,?,?)",i.tenant,i.device_id,i.key_id,H,NOW,i.realm_epoch);
  run(x,"INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,consent_revision,realm_epoch) VALUES(?,?,?,?,?,?,?,?,'active',?,?,?,'sdc-consent-v1',?)",i.tenant,uuid(),i.installation,i.environment,'Synthetic config enrollment',H,NOW,NOW+86400000,i.claim_id,i.device_id,i.key_id,i.realm_epoch);
  insert(x,'support_cases',{tenant_id:i.tenant,case_id:i.case_id,installation_id:i.installation,environment:i.environment,device_id:i.device_id,product:i.product,purpose_code:'CONFIG_MISMATCH',state:'open',case_epoch:i.case_epoch,policy_epoch:i.policy_epoch,device_epoch:i.device_epoch,realm_epoch:i.realm_epoch,created_by:i.requested_by,creator_issuer:ISSUER,creator_subject:SUBJECT,created_at:NOW-1000,expires_at:i.effect_expires_at,content_expires_at:NOW+604800000});
  insert(x,'support_config_authority_receipts',{approval_id:uuid(),payload_hash:H,realm_epoch:i.realm_epoch,policy_revision:1,policy_hash:H,created_at:NOW});
  insert(x,'support_config_authority',{singleton:1,realm_epoch:i.realm_epoch,policy_revision:1,policy_hash:H,updated_at:NOW});
  x.registration=uuid();return x;
}
function derived(x) {
  const c=structuredClone(x.C),operation=uuid(),proposal=uuid(),approval=uuid(),preview=uuid(),receipt=uuid(),admission=uuid(),local=uuid();
  for(const r of Object.values(c))if('operation_id' in r)r.operation_id=operation;
  for(const r of [c.intent,c.approval,c.preview])r.proposal_id=proposal;
  c.approval.approval_id=approval;c.operation.approval_id=approval;
  for(const r of [c.preview,c.receipt,c.acceptance,c.operation])r.preview_id=preview;
  for(const r of [c.receipt,c.acceptance,c.operation])r.local_change_receipt_id=local;
  c.acceptance.accept_id=uuid();c.admission.admission_id=admission;c.grant.admission_id=admission;
  c.admission.receipt_id=receipt;c.grant.receipt_id=receipt;c.grant.grant_id=uuid();c.grant.grant_request_id=uuid();
  const ih=hash(c.intent);c.approval.intent_hash=ih;c.approval.approval_hash=hash(without(c.approval,'approval_hash'));
  for(const r of [c.preview,c.receipt,c.operation]){r.intent_hash=ih;r.approval_hash=c.approval.approval_hash;}
  const ph=hash(c.preview);for(const r of [c.receipt,c.acceptance,c.operation])r.preview_payload_hash=ph;
  for(const r of [c.acceptance,c.operation])r.local_change_receipt_hash=hash(c.receipt);
  c.operation.payload_hash=hash(without(c.operation,'payload_hash'));c.admission.payload_hash=c.operation.payload_hash;c.grant.payload_hash=c.operation.payload_hash;return c;
}
function proposed(x,c=derived(x)) {
  const i=c.intent;
  insert(x,'support_config_operations',{tenant_id:i.tenant,operation_id:i.operation_id,case_id:i.case_id,installation_id:i.installation,environment:i.environment,device_id:i.device_id,key_id:i.key_id,claim_id:i.claim_id,realm_epoch:i.realm_epoch,policy_epoch:i.policy_epoch,device_epoch:i.device_epoch,case_epoch:i.case_epoch,local_consent_epoch:i.local_consent_epoch,config_profile_id:i.config_profile_id,base_revision:i.base_revision,changes:j(i.changes),effect_expires_at:i.effect_expires_at,config_authority_revision:1,config_authority_hash:H,device_registration_id:x.registration,proposal_id:i.proposal_id,request_hash:H,requested_by:i.requested_by,requester_issuer:ISSUER,requester_subject:SUBJECT,excerpt_transfer_id:i.excerpt_transfer_id,excerpt_sha256:i.excerpt_sha256,intent:j(i),intent_hash:hash(i),created_at:i.issued_at,expires_at:i.effect_expires_at,updated_at:NOW});return c;
}
const op=(x,c)=>get(x,'SELECT * FROM support_config_operations WHERE tenant_id=? AND operation_id=?',c.intent.tenant,c.intent.operation_id);
const opUpdate=(x,c,row)=>update(x,'support_config_operations',row,'tenant_id=? AND operation_id=?',[c.intent.tenant,c.intent.operation_id]);
function approve(x,c) {
  opUpdate(x,c,{approval_id:c.approval.approval_id,approval_request_hash:H,approval_hash:c.approval.approval_hash,approval:j(c.approval),approver_issuer:ISSUER,approver_subject:SUBJECT,state:'approved'});
}
function queue(x,c) {
  const i=c.intent,p=c.preview,l=c.receipt,k=c.acceptance;
  insert(x,'support_config_previews',{tenant_id:i.tenant,device_id:i.device_id,preview_id:p.preview_id,operation_id:i.operation_id,case_id:i.case_id,key_id:i.key_id,claim_id:i.claim_id,body_hash:H,payload_hash:hash(p),payload:j(p),envelope:j(envelope('config-consent-preview',p)),response:j({schema_version:'sdc.support.config-preview-response.v1',intent:i,approval:c.approval,preview:envelope('config-consent-preview',p)}),created_at:p.issued_at,expires_at:p.expires_at});
  opUpdate(x,c,{preview_id:p.preview_id,preview_payload_hash:hash(p)});
  insert(x,'support_config_acceptances',{tenant_id:i.tenant,device_id:i.device_id,accept_id:k.accept_id,operation_id:i.operation_id,preview_id:p.preview_id,case_id:i.case_id,key_id:i.key_id,claim_id:i.claim_id,local_change_receipt_id:l.local_change_receipt_id,local_change_receipt_hash:hash(l),local_change_receipt:j(l),preview_payload_hash:hash(p),body_hash:H,acceptance:j(k),acceptance_hash:hash(k),response:j({schema_version:'sdc.support.config-accept-response.v1',acceptance:k}),created_at:k.accepted_at,expires_at:k.expires_at});
  opUpdate(x,c,{accept_id:k.accept_id,local_change_receipt_id:l.local_change_receipt_id,local_change_receipt_hash:hash(l),payload:j(c.operation),payload_hash:c.operation.payload_hash,envelope:j(envelope('config-operation',c.operation)),state:'queued'});
}
function admit(x,c) {
  const i=c.intent,n=c.admission;
  insert(x,'support_config_admissions',{tenant_id:i.tenant,device_id:i.device_id,admission_id:n.admission_id,operation_id:i.operation_id,case_id:i.case_id,key_id:i.key_id,claim_id:i.claim_id,receipt_id:n.receipt_id,owner_generation:n.owner_generation,current_revision:n.current_revision,payload_hash:n.payload_hash,body_hash:H,admission:j(n),admission_hash:hash(n),response:j({schema_version:'sdc.support.config-admit-response.v1',admission:n}),created_at:n.admitted_at,expires_at:n.expires_at});
  opUpdate(x,c,{receipt_id:n.receipt_id,admission_id:n.admission_id,owner_generation:n.owner_generation,current_revision:n.current_revision,state:'locally_admitted'});
}
function consume(x,c) {
  const g=c.grant;opUpdate(x,c,{grant_request_id:g.grant_request_id,grant_id:g.grant_id,grant_payload:j(g),grant_hash:hash(g),grant_envelope:j(envelope('config-execution-grant',g)),grant_expires_at:g.expires_at,state:'grant_consumed'});
}
function prepare(x,{grant=true,c=derived(x)}={}) {proposed(x,c);approve(x,c);queue(x,c);admit(x,c);if(grant)consume(x,c);return c;}
function report(x,c,name='Restored report',disposition='advanced') {
  const r=value(name),i=c.intent,n=c.admission,g=c.grant;
  Object.assign(r,{report_id:uuid(),operation_id:i.operation_id,payload_hash:c.operation.payload_hash,receipt_id:n.receipt_id,admission_id:n.admission_id,admission_hash:hash(n),grant_id:g.grant_id,grant_hash:hash(g),owner_generation:n.owner_generation});
  if(r.terminal_receipt!==null)for(const key of ['operation_id','payload_hash','receipt_id','admission_id','admission_hash','grant_id','grant_hash','owner_generation'])r.terminal_receipt[key]=r[key];
  const row={tenant_id:i.tenant,device_id:i.device_id,report_id:r.report_id,operation_id:i.operation_id,case_id:i.case_id,receipt_id:r.receipt_id,admission_id:r.admission_id,admission_hash:r.admission_hash,grant_id:r.grant_id,grant_hash:r.grant_hash,owner_generation:r.owner_generation,body_hash:hash(r),outcome_hash:hash(r),outcome:j(r),sequence:r.sequence,phase:r.phase,state:r.state,terminal_kind:r.terminal_receipt?.kind??null,disposition,observed_at:r.observed_at,created_at:NOW};
  insert(x,'support_config_reports',row);return {r,row};
}
function adopt(x,c,event,{release=false}={}) {
  const {r,row}=event;opUpdate(x,c,{state:r.state,state_revision:op(x,c).state_revision+1,forward_report_id:r.report_id,forward_report_hash:row.outcome_hash,observed_at:r.observed_at,...(release?{slot_held:0,terminal_report_id:r.report_id}:{})});
}
function hold(x,c,event,changes={}) {
  const i=c.intent,n=c.admission;
  const row={tenant_id:i.tenant,device_id:i.device_id,hold_id:uuid(),operation_id:i.operation_id,case_id:i.case_id,installation_id:i.installation,environment:i.environment,realm_epoch:i.realm_epoch,payload_hash:c.operation.payload_hash,receipt_id:n.receipt_id,admission_id:n.admission_id,grant_id:c.grant.grant_id,sequence:event.r.sequence,existing_hash:event.row.outcome_hash,incoming_hash:'2'.repeat(64),reason:'SEQUENCE_CONFLICT',created_at:NOW,...changes};insert(x,'support_config_integrity_holds',row);return row;
}
function legacy(x,family,{state='proposed'}={}) {
  const i=x.C.intent,id=uuid(),row={tenant_id:i.tenant,operation_id:id,case_id:i.case_id,installation_id:i.installation,environment:i.environment,device_id:i.device_id,request_hash:H,requested_by:i.requested_by,requester_issuer:ISSUER,requester_subject:SUBJECT,intent:'{}',intent_hash:H,created_at:NOW,expires_at:NOW+1800000,updated_at:NOW,state};
  if(family==='restart'){
    if(!get(x,'SELECT 1 FROM support_restart_registrations WHERE tenant_id=? AND device_id=?',i.tenant,i.device_id))insert(x,'support_restart_registrations',{tenant_id:i.tenant,device_id:i.device_id,service_revision:1,installation_id:i.installation,environment:i.environment,service_id:'mcs.standalone',effects_profile:'mcs.standalone.restart.v1',policy_epoch:1,device_epoch:2,realm_epoch:i.realm_epoch,causal_evidence_supported:1,state:'active',registration_id:uuid(),body_hash:H,registered_by:i.requested_by,created_at:NOW,not_before:NOW,expires_at:NOW+1800000});
    const inspection=uuid();insert(x,'support_restart_inspections',{tenant_id:i.tenant,device_id:i.device_id,inspection_id:inspection,case_id:i.case_id,installation_id:i.installation,environment:i.environment,key_id:i.key_id,claim_id:i.claim_id,service_revision:1,local_planning_consent_id:uuid(),body_hash:H,context:'{}',preflight:'{}',created_at:NOW,expires_at:NOW+1800000});row.inspection_id=inspection;
  }
  insert(x,family==='restart'?'support_restart_operations':'support_operations',row);return id;
}
function request(x,c) {
  const i=c.intent,commit=uuid();insert(x,'request_commits',{tenant_id:i.tenant,request_id:commit,result:'admitted',created_at:NOW});
  const row={tenant_id:i.tenant,device_id:i.device_id,request_id:uuid(),case_id:i.case_id,kind:'admit',body_hash:H,operation_id:i.operation_id,key_id:i.key_id,claim_id:i.claim_id,response:j({synthetic:'stored-result'}),commit_id:commit,created_at:NOW};insert(x,'support_config_requests',row);return row;
}

test('0017 initializes no authority, retains legacy rows and leaves no foreign-key damage',t=>{
  const x=context(t);legacy(x,'diagnostic',{state:'succeeded'});legacy(x,'restart',{state:'succeeded'});proposed(x);
  assert.equal(get(x,'SELECT COUNT(*) n FROM support_operations').n,1);assert.equal(get(x,'SELECT COUNT(*) n FROM support_restart_operations').n,1);
  assert.deepEqual(x.db.sqlite.prepare('PRAGMA foreign_key_check').all(),[]);
  assert.equal(get(x,'SELECT COUNT(*) n FROM support_config_integrity_holds').n,0);
});
test('config identity, original authority and immutable publication cannot be replaced',t=>{
  const x=context(t),c=prepare(x);
  for(const [key,v]of Object.entries({config_authority_revision:2,config_authority_hash:'2'.repeat(64),device_registration_id:uuid(),base_revision:8,intent:'{}',changes:'[]',effect_expires_at:NOW+60000,approval_hash:'2'.repeat(64),payload_hash:'2'.repeat(64),grant_hash:'2'.repeat(64),grant_payload:'{}',envelope:'{}',key_id:uuid()}))assert.throws(()=>opUpdate(x,c,{[key]:v}),undefined,key);
  const saved=op(x,c);assert.throws(()=>insert(x,'support_config_operations',{...saved,operation_id:uuid()}),/IDENTITY_REUSED|INITIAL|UNRESOLVED/);
  assert.throws(()=>run(x,'DELETE FROM support_config_operations WHERE operation_id=?',c.intent.operation_id),/RETAINED/);
  assert.equal(op(x,c).config_authority_hash,H);
});
for(const first of ['config','diagnostic','restart'])for(const second of ['config','diagnostic','restart'])test(`shared slot: ${first} blocks ${second}`,t=>{
  const x=context(t);if(first==='config')proposed(x);else legacy(x,first);
  assert.throws(()=>second==='config'?proposed(x):legacy(x,second),/UNRESOLVED|UNIQUE/);
});
for(const family of ['diagnostic','restart'])test(`an older ${family} UPDATE cannot reopen its terminal slot across config`,t=>{
  const x=context(t),id=legacy(x,family,{state:'succeeded'}),c=proposed(x);
  assert.throws(()=>run(x,`UPDATE ${family==='restart'?'support_restart_operations':'support_operations'} SET state='proposed' WHERE operation_id=?`,id),/UNRESOLVED|STATE/);
  assert.equal(op(x,c).slot_held,1);
});
test('all three case counters include terminal history and reject item 21',t=>{
  const x=context(t),i=x.C.intent;
  for(let n=0;n<20;n++)if(n%3===0){const c=proposed(x);opUpdate(x,c,{state:'canceled',slot_held:0});}else legacy(x,n%3===1?'diagnostic':'restart',{state:'succeeded'});
  for(const f of ['config','diagnostic','restart'])assert.throws(()=>f==='config'?proposed(x):legacy(x,f),/SUPPORT_CASE_OPERATION_LIMIT/);
  assert.equal(get(x,`SELECT (SELECT COUNT(*) FROM support_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=? AND case_id=?) n`,i.tenant,i.case_id,i.tenant,i.case_id,i.tenant,i.case_id).n,20);
});
for(const state of ['proposed','approved','queued','locally_admitted'])test(`case close cancels only unconsumed ${state}`,t=>{
  const x=context(t),c=proposed(x);if(state!=='proposed')approve(x,c);if(['queued','locally_admitted'].includes(state))queue(x,c);if(state==='locally_admitted')admit(x,c);
  run(x,"UPDATE support_cases SET state='closed',case_epoch=case_epoch+1 WHERE tenant_id=? AND case_id=?",c.intent.tenant,c.intent.case_id);
  assert.equal(op(x,c).state,'canceled');assert.equal(op(x,c).slot_held,0);assert.equal(op(x,c).state_revision,0);assert.equal(op(x,c).grant_id,null);
  if(state==='locally_admitted')assert.equal(get(x,'SELECT COUNT(*) n FROM support_config_admissions').n,1);
});
for(const state of ['grant_consumed','applying','applied','verified','unknown','restore_pending','restore_unknown'])test(`close and policy replacement retain ${state} effect`,t=>{
  const x=context(t),c=prepare(x);opUpdate(x,c,{state});
  run(x,"UPDATE support_cases SET state='expired',case_epoch=case_epoch+1 WHERE tenant_id=? AND case_id=?",c.intent.tenant,c.intent.case_id);
  assert.equal(op(x,c).state,state);assert.equal(op(x,c).slot_held,1);assert.equal(op(x,c).cleanup_requested,1);
  const before=op(x,c);
  assert.throws(()=>opUpdate(x,c,{state:'expired',slot_held:0}),/CHECK|SUPPORT_CONFIG_(STATE|TERMINAL)/);
  assert.deepEqual(op(x,c),before);
  run(x,'UPDATE support_config_authority SET policy_revision=2,policy_hash=?,updated_at=? WHERE singleton=1','2'.repeat(64),NOW);
  assert.equal(op(x,c).state,state);assert.equal(op(x,c).slot_held,1);
  assert.throws(()=>opUpdate(x,c,{cleanup_requested:0}),/STATE/);
  if(state==='unknown')assert.throws(()=>opUpdate(x,c,{state:'applying'}),/STATE/);
  if(state==='restore_unknown')assert.throws(()=>opUpdate(x,c,{state:'restore_pending'}),/STATE/);
});
test('authority replacement cancels pregrant, preserves the original binding and prevents rollback',t=>{
  const x=context(t),c=prepare(x,{grant:false});
  run(x,'UPDATE support_config_authority SET policy_revision=2,policy_hash=?,updated_at=? WHERE singleton=1','2'.repeat(64),NOW);
  assert.equal(op(x,c).state,'canceled');assert.equal(op(x,c).slot_held,0);assert.equal(op(x,c).config_authority_revision,1);
  assert.throws(()=>run(x,'UPDATE support_config_authority SET policy_revision=1 WHERE singleton=1'),/AUTHORITY/);
  assert.throws(()=>run(x,'DELETE FROM support_config_authority'),/RETAINED/);
});
for(const name of ['Definite prewrite failure','Restored report','Conflict with terminal writer'])test(`${name}: only the exact saved terminal releases this admission`,t=>{
  const x=context(t),c=prepare(x);
  assert.throws(()=>opUpdate(x,c,{state:'restored',slot_held:0,terminal_report_id:uuid()}),/TERMINAL|CHECK/);
  const event=report(x,c,name);adopt(x,c,event,{release:true});
  assert.equal(op(x,c).slot_held,0);assert.equal(op(x,c).state,event.r.state);
  assert.throws(()=>opUpdate(x,c,{slot_held:1}),/STATE|UNIQUE/);
  const next=proposed(x);assert.equal(op(x,next).slot_held,1);
  assert.throws(()=>opUpdate(x,next,{state:'restored',slot_held:0,terminal_report_id:event.r.report_id}),/CHECK|TERMINAL/);
  assert.equal(op(x,next).slot_held,1);
});
test('restore-first stores its apply fact; late apply is history and cannot regress current state',t=>{
  const x=context(t),c=prepare(x),restored=report(x,c);adopt(x,c,restored,{release:true});
  const late=report(x,c,'Applied report','history');assert.ok(late.r.sequence<restored.r.sequence);
  // SQLite may run any applicable BEFORE trigger first; all three protect the same immutable terminal proof.
  assert.throws(()=>adopt(x,c,late),/SUPPORT_CONFIG_(STATE|FORWARD|TERMINAL)/);
  assert.equal(op(x,c).state,'restored');assert.equal(op(x,c).forward_report_id,restored.r.report_id);
  assert.equal(get(x,'SELECT COUNT(*) n FROM support_config_reports').n,2);
});
test('nonterminal reports and a forged terminal reference never release a consumed slot',t=>{
  const x=context(t),c=prepare(x),verified=report(x,c,'Verified report');adopt(x,c,verified);
  assert.equal(op(x,c).slot_held,1);
  assert.throws(()=>opUpdate(x,c,{state:'restored',slot_held:0,terminal_report_id:verified.r.report_id}),/TERMINAL|FORWARD/);
  assert.throws(()=>opUpdate(x,c,{state:'unknown'}),/STATE|FORWARD/);
});
test('causal integrity hold requires a saved same-scope receipt and cannot be removed',t=>{
  const x=context(t),c=prepare(x),event=report(x,c,'Unknown report');adopt(x,c,event);
  assert.throws(()=>hold(x,c,event,{device_id:uuid()}),/HOLD_BINDING|FOREIGN KEY/);
  assert.throws(()=>hold(x,c,event,{case_id:uuid()}),/HOLD_BINDING|FOREIGN KEY/);
  assert.throws(()=>hold(x,c,event,{existing_hash:'3'.repeat(64)}),/HOLD_BINDING/);
  hold(x,c,event);assert.equal(get(x,'SELECT COUNT(*) n FROM support_config_integrity_holds').n,1);
  assert.throws(()=>run(x,'DELETE FROM support_config_integrity_holds'),/RETAINED/);
  assert.throws(()=>run(x,'UPDATE support_config_integrity_holds SET reason=?','FACT_CONFLICT'),/IMMUTABLE/);
  for(const f of ['config','diagnostic','restart'])assert.throws(()=>f==='config'?proposed(x):legacy(x,f),/INTEGRITY_HOLD|UNRESOLVED/);
});
for(const family of ['config','diagnostic','restart'])test(`late old conflict blocks ${family} grant without reopening old slot`,t=>{
  const x=context(t),old=prepare(x),terminal=report(x,old);adopt(x,old,terminal,{release:true});
  const pending=family==='config'?prepare(x,{grant:false}):legacy(x,family);hold(x,old,terminal);
  if(family==='config')assert.throws(()=>consume(x,pending),/INTEGRITY_HOLD/);
  else assert.throws(()=>run(x,`UPDATE ${family==='restart'?'support_restart_operations':'support_operations'} SET grant_id=?,state='grant_consumed' WHERE operation_id=?`,uuid(),pending),/INTEGRITY_HOLD/);
  assert.equal(op(x,old).slot_held,0);assert.equal(op(x,old).state,'restored');
  if(family==='config')assert.equal(op(x,pending).slot_held,1);
});
test('immutable receipt records resist UPDATE DELETE and REPLACE while commit cleanup remains independent',t=>{
  const x=context(t),c=prepare(x),event=report(x,c,'Unknown report'),r=request(x,c),i=c.intent;
  const admin={tenant_id:i.tenant,request_id:uuid(),case_id:i.case_id,operation_id:i.operation_id,kind:'propose',body_hash:H,actor_ref:i.requested_by,response:j({synthetic:'admin-result'}),commit_id:r.commit_id,created_at:NOW};insert(x,'support_config_admin_requests',admin);
  const tables=['support_config_authority_receipts','support_config_previews','support_config_acceptances','support_config_admissions','support_config_requests','support_config_admin_requests','support_config_reports'];
  for(const table of tables){assert.throws(()=>run(x,`UPDATE ${table} SET created_at=created_at+1`),/IMMUTABLE/);assert.throws(()=>run(x,`DELETE FROM ${table}`),/RETAINED/);const row=get(x,`SELECT * FROM ${table} LIMIT 1`),keys=Object.keys(row);assert.throws(()=>run(x,`INSERT OR REPLACE INTO ${table}(${keys.join(',')}) VALUES(${keys.map(()=>'?').join(',')})`,...keys.map(k=>row[k])),/IDENTITY_REUSED/);}
  run(x,'DELETE FROM request_commits WHERE request_id=?',r.commit_id);assert.equal(get(x,'SELECT commit_id FROM support_config_requests').commit_id,r.commit_id);
  assert.equal(get(x,'SELECT outcome_hash FROM support_config_reports WHERE report_id=?',event.r.report_id).outcome_hash,event.row.outcome_hash);
});
test('a failed competing write rolls back its entire synthetic batch',t=>{
  const x=context(t);x.db.sqlite.exec('BEGIN IMMEDIATE');
  try{proposed(x);assert.throws(()=>legacy(x,'diagnostic'),/UNRESOLVED/);}finally{x.db.sqlite.exec('ROLLBACK');}
  assert.equal(get(x,'SELECT COUNT(*) n FROM support_config_operations').n,0);assert.equal(get(x,'SELECT COUNT(*) n FROM support_operations').n,0);
});
