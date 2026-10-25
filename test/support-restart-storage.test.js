import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW } from './support.js';

const V=JSON.parse(readFileSync(new URL('../contracts/support/restart-wire-vectors.json',import.meta.url),'utf8'));
const H='a'.repeat(64),OTHER='00000000-0000-4000-8000-000000000099',ISSUER='https://synthetic.cloudflareaccess.com';
const TABLES=['registrations','inspections','operations','previews','acceptances','requests','results'].map(name=>'support_restart_'+name);
const PREGRANT=['proposed','approved','queued','locally_admitted'],CONSUMED=['grant_consumed','running','unknown','succeeded','failed'];
const blocked=fn=>assert.throws(fn,/SUPPORT_|constraint|FOREIGN KEY/i);
const changed=value=>typeof value==='number'?value+1:value===null?OTHER:/^[0-9a-f]{32,64}$/.test(value)?(value[0]==='a'?'b':'a')+value.slice(1):
  value.startsWith('{')?JSON.stringify({...JSON.parse(value),synthetic_change:true}):String(value)+'-changed';

function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const x={db,advance:ms=>{now+=ms;}};
  x.insert=(table,row)=>db.sqlite.prepare(`INSERT INTO ${table}(${Object.keys(row).join(',')}) VALUES(${Object.keys(row).map(()=>'?').join(',')})`).run(...Object.values(row));
  x.update=(table,key,changes)=>db.sqlite.prepare(`UPDATE ${table} SET ${Object.keys(changes).map(name=>name+'=?').join(',')} WHERE ${Object.keys(key).map(name=>name+'=?').join(' AND ')}`).run(...Object.values(changes),...Object.values(key));
  x.rows=table=>db.sqlite.prepare('SELECT * FROM '+table).all();
  const scope={tenant_id:V.intent.tenant,installation_id:V.intent.installation,environment:V.intent.environment,device_id:V.intent.device_id};
  x.scope=scope;
  x.insert('tenants',{tenant_id:scope.tenant_id});
  x.insert('installations',{tenant_id:scope.tenant_id,installation_id:scope.installation_id,environment:scope.environment,display_name:'Synthetic restart'});
  x.insert('admin_memberships',{tenant_id:scope.tenant_id,issuer:ISSUER,subject:'synthetic-owner',role:'tenant_admin',active:1});
  x.insert('devices',{...scope,alias:'Synthetic',state:'active',policy_epoch:V.intent.device_epoch,created_at:NOW});
  x.insert('device_credentials',{tenant_id:scope.tenant_id,device_id:scope.device_id,key_id:V.intent.key_id,generation:1,status:'active',ciphertext:'synthetic-never-deployed',kek_id:'synthetic',fingerprint:H,created_at:NOW,realm_epoch:V.intent.realm_epoch});
  x.insert('enrollments',{tenant_id:scope.tenant_id,enrollment_id:OTHER,installation_id:scope.installation_id,environment:scope.environment,alias:'Synthetic',token_hash:H,issued_at:NOW-1000,token_expires_at:NOW+1000,state:'active',claim_id:V.intent.claim_id,device_id:scope.device_id,key_id:V.intent.key_id,consent_revision:'sdc-consent-v1',realm_epoch:V.intent.realm_epoch});
  x.caseRow={...scope,case_id:V.intent.case_id,product:'hermes-mcs',purpose_code:'PROCESS_STALL',state:'open',case_epoch:V.intent.case_epoch,policy_epoch:V.intent.policy_epoch,device_epoch:V.intent.device_epoch,realm_epoch:V.intent.realm_epoch,created_by:H,creator_issuer:ISSUER,creator_subject:'synthetic-owner',created_at:NOW-60000,expires_at:NOW+1800000,content_expires_at:NOW+604800000};
  x.insert('support_cases',x.caseRow);
  x.registration={...scope,service_revision:1,service_id:'mcs.standalone',effects_profile:'mcs.standalone.restart.v1',policy_epoch:V.intent.policy_epoch,device_epoch:V.intent.device_epoch,realm_epoch:V.intent.realm_epoch,causal_evidence_supported:1,state:'active',registration_id:crypto.randomUUID(),body_hash:H,registered_by:H,created_at:NOW,not_before:NOW-1000,expires_at:NOW+86400000};
  x.insert('support_restart_registrations',x.registration);
  const context=Object.fromEntries(Object.entries(V.intent).filter(([key])=>['product','audience','tenant','installation','device_id','environment','case_id','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','service_revision','params','capability_revision','consent_revision'].includes(key)));
  x.inspection={...scope,inspection_id:V.intent.inspection_id,case_id:V.intent.case_id,key_id:V.intent.key_id,claim_id:V.intent.claim_id,service_revision:1,local_planning_consent_id:V.controls.inspection.local_planning_consent_id,body_hash:V.intent.inspection_hash,context:JSON.stringify(context),preflight:JSON.stringify(V.preflight),created_at:NOW,expires_at:NOW+300000};
  x.insert('support_restart_inspections',x.inspection);
  x.operation=(changes={})=>{
    const state=changes.state??'proposed',approved=!['proposed','denied'].includes(state),admitted=['locally_admitted',...CONSUMED].includes(state),consumed=CONSUMED.includes(state);
    const row={...scope,operation_id:crypto.randomUUID(),case_id:V.intent.case_id,inspection_id:V.intent.inspection_id,request_hash:H,requested_by:V.intent.requested_by,requester_issuer:ISSUER,requester_subject:'synthetic-owner',intent:JSON.stringify(V.intent),intent_hash:V.operation.intent_hash,created_at:NOW,expires_at:NOW+600000,updated_at:NOW,state,
      ...(approved?{approval_id:crypto.randomUUID(),approval_request_hash:H,approval_hash:V.approval.approval_hash,approval:JSON.stringify(V.approval),approver_issuer:ISSUER,approver_subject:'synthetic-owner',change_consent_id:crypto.randomUUID()}:{}),
      ...(!['proposed','approved','denied'].includes(state)?{payload:JSON.stringify(V.operation),payload_hash:V.operation.payload_hash,envelope:'{}',accept_id:crypto.randomUUID()}:{}),
      ...(admitted?{receipt_id:crypto.randomUUID(),admission_id:crypto.randomUUID(),owner_generation:V.admission.owner_generation}:{}),
      ...(consumed?{grant_request_id:crypto.randomUUID(),grant_id:crypto.randomUUID(),grant_envelope:'{}',grant_expires_at:NOW+30000}:{}),...changes};
    x.insert('support_restart_operations',row);return row;
  };
  x.diagnostic=(changes={})=>{
    const row={...scope,operation_id:crypto.randomUUID(),case_id:V.intent.case_id,request_hash:H,requested_by:H,requester_issuer:ISSUER,requester_subject:'synthetic-owner',intent:'{}',intent_hash:H,state:'proposed',created_at:NOW,expires_at:NOW+600000,updated_at:NOW,...changes};
    x.insert('support_operations',row);return row;
  };
  x.bundle=({saveAcceptance=true,saveResult=true}={})=>{
    const operation=x.operation({state:'grant_consumed'}),base={tenant_id:scope.tenant_id,device_id:scope.device_id,operation_id:operation.operation_id,case_id:operation.case_id,key_id:V.intent.key_id,claim_id:V.intent.claim_id};
    const preview={...base,preview_id:crypto.randomUUID(),body_hash:H,binding_hash:V.preview.change_binding_hash,payload_hash:V.operation.preview_payload_hash,payload:JSON.stringify(V.preview),response:'{}',created_at:NOW,expires_at:NOW+300000};
    x.insert('support_restart_previews',preview);
    const acceptance={...base,accept_id:crypto.randomUUID(),preview_id:preview.preview_id,local_receipt_id:crypto.randomUUID(),local_receipt_hash:V.operation.local_change_receipt_hash,preview_payload_hash:preview.payload_hash,body_hash:H,binding_hash:preview.binding_hash,response:JSON.stringify({...V.acceptance,accepted_at:NOW}),created_at:NOW,expires_at:NOW+540000};
    if(saveAcceptance)x.insert('support_restart_acceptances',acceptance);
    const request={...base,request_id:crypto.randomUUID(),kind:'poll',body_hash:H,response:'{}',created_at:NOW};x.insert('support_restart_requests',request);
    const result={tenant_id:scope.tenant_id,operation_id:operation.operation_id,case_id:operation.case_id,device_id:scope.device_id,result_hash:H,result:JSON.stringify(V.result),state_revision:1,created_at:NOW,expires_at:NOW+1000};
    if(saveResult)x.insert('support_restart_results',result);return {operation,preview,acceptance,request,result};
  };
  return x;
}

test('R4b storage migration adds seven isolated tables with foreign keys and keeps existing diagnostic columns',t=>{
  const x=setup(t);assert.equal(x.db.sqlite.prepare('PRAGMA foreign_keys').get().foreign_keys,1);
  for(const table of TABLES)assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE type='table' AND name=?").get(table).n,1,table);
  const columns=x.db.sqlite.prepare('PRAGMA table_info(support_operations)').all().map(row=>row.name);
  for(const key of ['inspection_id','change_consent_id','accept_id'])assert.equal(columns.includes(key),false,key);
  assert.equal(x.db.sqlite.prepare('PRAGMA foreign_key_check').all().length,0);
});

test('R4b storage registration identity capability and lifetime cannot change and revoked cannot reactivate',t=>{
  const x=setup(t),key={tenant_id:x.scope.tenant_id,device_id:x.scope.device_id,service_revision:1};
  for(const [name,value]of Object.entries(x.registration))if(name!=='state')blocked(()=>x.update('support_restart_registrations',key,{[name]:name==='causal_evidence_supported'?0:changed(value)}));
  blocked(()=>x.insert('support_restart_registrations',{...x.registration,service_revision:2,registration_id:crypto.randomUUID()}));
  const revocation={revocation_id:crypto.randomUUID(),revocation_hash:'b'.repeat(64),revoked_by:'c'.repeat(64)};
  x.update('support_restart_registrations',key,{state:'revoked',...revocation});blocked(()=>x.update('support_restart_registrations',key,{state:'active'}));
  for(const [name,value]of Object.entries(revocation)) {
    blocked(()=>x.update('support_restart_registrations',key,{[name]:changed(value)}));blocked(()=>x.update('support_restart_registrations',key,{[name]:null}));
  }
  x.insert('support_restart_registrations',{...x.registration,service_revision:2,registration_id:crypto.randomUUID()});
  blocked(()=>x.insert('support_restart_registrations',{...x.registration,service_revision:3,state:'revoked',registration_id:crypto.randomUUID(),...revocation}));
  assert.equal(x.rows('support_restart_registrations').filter(row=>row.state==='active').length,1);
});

test('R4b storage case and inspection foreign keys reject mismatched device installation environment credential and claim',t=>{
  const x=setup(t);
  for(const change of [{tenant_id:'other'},{device_id:OTHER},{case_id:OTHER},{installation_id:'other'},{environment:'other'},{key_id:OTHER},{claim_id:OTHER},{service_revision:2}])blocked(()=>x.insert('support_restart_inspections',{...x.inspection,inspection_id:crypto.randomUUID(),...change}));
  for(const change of [{inspection_id:OTHER},{case_id:OTHER},{installation_id:'other'},{environment:'other'},{device_id:OTHER}])blocked(()=>x.operation(change));
  assert.equal(x.rows('support_restart_operations').length,0);
});

test('R4b storage inspection preview acceptance and device requests are immutable including exact saved ACKs',t=>{
  const x=setup(t),b=x.bundle();
  for(const [table,row,key]of [
    ['support_restart_inspections',x.inspection,{tenant_id:x.scope.tenant_id,device_id:x.scope.device_id,inspection_id:x.inspection.inspection_id}],
    ['support_restart_previews',b.preview,{tenant_id:x.scope.tenant_id,device_id:x.scope.device_id,preview_id:b.preview.preview_id}],
    ['support_restart_acceptances',b.acceptance,{tenant_id:x.scope.tenant_id,device_id:x.scope.device_id,accept_id:b.acceptance.accept_id}],
    ['support_restart_requests',b.request,{tenant_id:x.scope.tenant_id,device_id:x.scope.device_id,request_id:b.request.request_id}],
  ])for(const [name,value]of Object.entries(row))blocked(()=>x.update(table,key,{[name]:changed(value)}));
  assert.equal(JSON.parse(x.rows('support_restart_acceptances')[0].response).accepted_at,NOW);
});

test('R4b storage previews acceptances requests and results cannot bind another operation or case',t=>{
  const x=setup(t),b=x.bundle({saveAcceptance:false,saveResult:false});
  for(const change of [{operation_id:OTHER},{case_id:OTHER},{device_id:OTHER},{key_id:OTHER},{claim_id:OTHER}])blocked(()=>x.insert('support_restart_previews',{...b.preview,preview_id:crypto.randomUUID(),...change}));
  for(const change of [{operation_id:OTHER},{case_id:OTHER},{device_id:OTHER},{preview_id:OTHER},{key_id:OTHER},{claim_id:OTHER}])blocked(()=>x.insert('support_restart_acceptances',{...b.acceptance,accept_id:crypto.randomUUID(),local_receipt_id:crypto.randomUUID(),...change}));
  for(const change of [{operation_id:OTHER},{case_id:OTHER},{device_id:OTHER},{key_id:OTHER},{claim_id:OTHER}])blocked(()=>x.insert('support_restart_requests',{...b.request,request_id:crypto.randomUUID(),...change}));
  for(const change of [{operation_id:OTHER},{case_id:OTHER},{device_id:OTHER}])blocked(()=>x.insert('support_restart_results',{...b.result,...change}));
  x.insert('support_restart_acceptances',b.acceptance);x.insert('support_restart_results',b.result);
  assert.equal(x.db.sqlite.prepare('PRAGMA foreign_key_check').all().length,0);
});

test('R4b storage immutable operation target intent actors expiry and assigned approval admission grant cannot be rebound',t=>{
  const x=setup(t),operation=x.operation({state:'grant_consumed'}),key={tenant_id:x.scope.tenant_id,operation_id:operation.operation_id};
  for(const name of ['tenant_id','operation_id','case_id','installation_id','environment','device_id','inspection_id','request_hash','requested_by','requester_issuer','requester_subject','intent','intent_hash','created_at','expires_at'])blocked(()=>x.update('support_restart_operations',key,{[name]:changed(operation[name])}));
  for(const name of ['approval_id','approval_request_hash','approval_hash','approval','approver_issuer','approver_subject','change_consent_id','payload','payload_hash','envelope','accept_id','receipt_id','admission_id','owner_generation','grant_request_id','grant_id','grant_envelope','grant_expires_at']) {
    blocked(()=>x.update('support_restart_operations',key,{[name]:null}));blocked(()=>x.update('support_restart_operations',key,{[name]:changed(operation[name])}));
  }
});

test('R4b storage consumed unknown and terminal states never become a new execution budget',t=>{
  for(const state of CONSUMED) {
    const x=setup(t),operation=x.operation({state}),key={tenant_id:x.scope.tenant_id,operation_id:operation.operation_id};
    for(const next of [...PREGRANT,'canceled','expired','denied'])blocked(()=>x.update('support_restart_operations',key,{state:next}));
    if(['succeeded','failed'].includes(state))for(const next of CONSUMED.filter(value=>value!==state))blocked(()=>x.update('support_restart_operations',key,{state:next}));
    if(state==='unknown') {
      blocked(()=>x.update('support_restart_operations',key,{state:'running'}));blocked(()=>x.update('support_restart_operations',key,{state:'grant_consumed'}));
      x.update('support_restart_operations',key,{state:'succeeded',state_revision:2,observed_at:NOW});
      assert.equal(x.rows('support_restart_operations')[0].state,'succeeded');
    }
  }
  for(const state of ['canceled','expired','denied']) {
    const x=setup(t),operation=x.operation({state});blocked(()=>x.update('support_restart_operations',{tenant_id:x.scope.tenant_id,operation_id:operation.operation_id},{state:'proposed'}));
  }
});

test('R4b storage accepts the normal phase progression and late terminal evidence without decreasing revision or watermark',t=>{
  const x=setup(t),operation=x.operation(),key={tenant_id:x.scope.tenant_id,operation_id:operation.operation_id};
  for(const state of ['approved','queued','locally_admitted'])x.update('support_restart_operations',key,{state,updated_at:NOW+1});
  x.update('support_restart_operations',key,{state:'grant_consumed',grant_id:crypto.randomUUID()});
  x.update('support_restart_operations',key,{state:'running',state_revision:1,observed_at:NOW});
  x.update('support_restart_operations',key,{state:'unknown',state_revision:2,observed_at:NOW+1000});
  blocked(()=>x.update('support_restart_operations',key,{state_revision:1}));blocked(()=>x.update('support_restart_operations',key,{observed_at:NOW}));
  x.update('support_restart_operations',key,{state:'failed',state_revision:3,observed_at:NOW+1000});
  assert.equal(x.rows('support_restart_operations')[0].state,'failed');
});

test('R4b storage case close expiry and epoch renewal cancel only four unconsumed states',t=>{
  for(const state of PREGRANT)for(const mode of ['closed','expired','epoch']) {
    const x=setup(t);x.operation({state});
    x.update('support_cases',{tenant_id:x.scope.tenant_id,case_id:V.intent.case_id},mode==='epoch'?{case_epoch:V.intent.case_epoch+1}:{state:mode});
    assert.equal(x.rows('support_restart_operations')[0].state,mode==='expired'?'expired':'canceled');
  }
  for(const state of CONSUMED) {
    const x=setup(t);x.operation({state});x.update('support_cases',{tenant_id:x.scope.tenant_id,case_id:V.intent.case_id},{state:'closed'});
    assert.equal(x.rows('support_restart_operations')[0].state,state);
  }
});

test('R4b storage revocation cancels only the matching service revision before consumption',t=>{
  for(const state of [...PREGRANT,...CONSUMED]) {
    const x=setup(t);x.operation({state});x.update('support_restart_registrations',{tenant_id:x.scope.tenant_id,device_id:x.scope.device_id,service_revision:1},{state:'revoked'});
    assert.equal(x.rows('support_restart_operations')[0].state,PREGRANT.includes(state)?'canceled':state);
  }
  const x=setup(t);x.update('support_restart_registrations',{tenant_id:x.scope.tenant_id,device_id:x.scope.device_id,service_revision:1},{state:'revoked'});
  x.insert('support_restart_registrations',{...x.registration,service_revision:2,registration_id:crypto.randomUUID()});
  x.operation({state:'proposed'});x.update('support_restart_registrations',{tenant_id:x.scope.tenant_id,device_id:x.scope.device_id,service_revision:2},{state:'revoked'});
  assert.equal(x.rows('support_restart_operations')[0].state,'proposed');
});

test('R4b storage shares one unresolved device slot across diagnostic and restart inserts and stale reactivation',t=>{
  for(const state of [...PREGRANT,'grant_consumed','running','unknown']) {
    const a=setup(t);a.diagnostic({state});blocked(()=>a.operation());
    const b=setup(t);b.operation({state});blocked(()=>b.diagnostic());
  }
  const x=setup(t),old=x.diagnostic({state:'succeeded'});x.operation();
  blocked(()=>x.update('support_operations',{tenant_id:x.scope.tenant_id,operation_id:old.operation_id},{state:'unknown'}));
  const y=setup(t),restart=y.operation({state:'canceled'});y.diagnostic();
  blocked(()=>y.update('support_restart_operations',{tenant_id:y.scope.tenant_id,operation_id:restart.operation_id},{state:'proposed'}));
});

test('R4b storage result revisions update within original retention but expired content cannot resurrect after purge',t=>{
  const x=setup(t),b=x.bundle(),key={tenant_id:x.scope.tenant_id,operation_id:b.operation.operation_id};
  x.update('support_restart_results',key,{state_revision:2,result_hash:'b'.repeat(64),result:'{"synthetic":"new-evidence"}'});
  blocked(()=>x.update('support_restart_results',key,{state_revision:1}));blocked(()=>x.update('support_restart_results',key,{result:'{"synthetic":"same-revision-overwrite"}'}));
  for(const name of ['tenant_id','operation_id','case_id','device_id','created_at','expires_at'])blocked(()=>x.update('support_restart_results',key,{[name]:changed(b.result[name])}));
  x.advance(1000);x.update('support_restart_results',key,{result:null});
  blocked(()=>x.update('support_restart_results',key,{state_revision:3,result_hash:'c'.repeat(64),result:'{"synthetic":"expired"}'}));
  assert.equal(x.rows('support_restart_results')[0].result,null);assert.equal(x.rows('support_restart_results')[0].expires_at,b.result.expires_at);
  const other=x.operation({state:'failed'});
  blocked(()=>x.insert('support_restart_results',{...b.result,operation_id:other.operation_id,expires_at:NOW+1000}));
});

test('R4b storage retains all seven metadata tombstones while permitting result content purge',t=>{
  const x=setup(t);x.bundle();
  for(const table of TABLES)blocked(()=>x.db.sqlite.prepare('DELETE FROM '+table).run());
  x.db.sqlite.prepare('UPDATE support_restart_results SET result=NULL').run();assert.equal(x.rows('support_restart_results')[0].result,null);
  for(const table of TABLES)assert.equal(x.rows(table).length,1,table);
});
