import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase } from './support.js';

// Completely synthetic, storage-only fixtures. No R2, network, keys or product
// process is used; authority/current-time decisions remain the runtime's job.
const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const HASH='a'.repeat(64),OTHER_HASH='b'.repeat(64);
const uuid=()=>crypto.randomUUID();
function insert(db,table,row,replace=false) {
  const fields=Object.keys(row);
  return db.sqlite.prepare(`INSERT ${replace?'OR REPLACE ':''}INTO ${table}(${fields.join(',')}) VALUES(${fields.map(()=>'?').join(',')})`).run(...Object.values(row));
}
function update(db,table,where,args,changes) {
  return db.sqlite.prepare(`UPDATE ${table} SET ${Object.keys(changes).map(k=>`${k}=?`).join(',')} WHERE ${where}`).run(...Object.values(changes),...args);
}
function fixture(t) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const deviceId=uuid(),caseId=uuid();
  function addCase(device=deviceId) {
    const id=uuid();
    insert(db,'support_cases',{tenant_id:'self',case_id:id,installation_id:'self',environment:'synthetic',device_id:device,
      product:'hermes-mcs',purpose_code:'HEALTH_CHECK',state:'open',case_epoch:1,policy_epoch:1,device_epoch:1,realm_epoch:'synthetic-transfer-realm',
      created_by:HASH,creator_issuer:ISSUER,creator_subject:'synthetic-owner',created_at:NOW,expires_at:NOW+1800000,content_expires_at:NOW+7*DAY});
    return id;
  }
  insert(db,'devices',{tenant_id:'self',device_id:deviceId,installation_id:'self',environment:'synthetic',alias:'Synthetic transfer device',state:'active',created_at:NOW});
  // The fixed case identity is shared only within this isolated in-memory fixture.
  insert(db,'support_cases',{tenant_id:'self',case_id:caseId,installation_id:'self',environment:'synthetic',device_id:deviceId,
    product:'hermes-mcs',purpose_code:'HEALTH_CHECK',state:'open',case_epoch:1,policy_epoch:1,device_epoch:1,realm_epoch:'synthetic-transfer-realm',
    created_by:HASH,creator_issuer:ISSUER,creator_subject:'synthetic-owner',created_at:NOW,expires_at:NOW+1800000,content_expires_at:NOW+7*DAY});
  const binding={tenant:'self',installation:'self',device_id:deviceId,case_id:caseId,environment:'synthetic',product:'hermes-mcs',audience:'sdc:synthetic',
    realm_epoch:'synthetic-transfer-realm',policy_epoch:1,device_epoch:1,case_epoch:1,local_consent_epoch:1,policy_revision:1,policy_hash:HASH,
    direction:'device_to_central',data_type:'diagnostic_report',payload_schema:'sdc.support.diagnostic-report.v1',generator_id:'mcs.diagnostic-report',recipient_id:'csdc.support-case',
    requester_issuer:ISSUER,requester_subject:'synthetic-owner',requested_by:HASH,claim_id:uuid(),key_id:uuid()};
  const x={db,deviceId,caseId,binding,addCase,advance:ms=>{now+=ms;}};
  x.record=(changes={})=>({tenant_id:'self',transfer_id:uuid(),artifact_id:uuid(),device_id:deviceId,case_id:caseId,installation_id:'self',environment:'synthetic',
    binding:JSON.stringify(binding),intent_hash:HASH,propose_hash:HASH,max_bytes:1048576,issued_at:NOW,expires_at:NOW+1800000,content_expires_at:NOW+7*DAY,created_at:NOW,updated_at:NOW,...changes});
  x.transfer=changes=>{const row=x.record(changes);insert(db,'support_transfers',row);return row;};
  x.row=id=>db.sqlite.prepare('SELECT * FROM support_transfers WHERE tenant_id=? AND transfer_id=?').get('self',id);
  x.change=(id,changes)=>update(db,'support_transfers','tenant_id=? AND transfer_id=?',['self',id],changes);
  x.attempt=(transfer,changes={})=>{
    const row={tenant_id:'self',attempt_id:uuid(),transfer_id:transfer.transfer_id,ordinal:1,owner_token:uuid(),receive_state:'active',receive_expires_at:NOW+300000,created_at:NOW,updated_at:NOW,...changes};
    insert(db,'support_transfer_attempts',row);return row;
  };
  x.io=(transfer,attempt,changes={})=>{
    const row={tenant_id:'self',io_id:attempt.attempt_id,transfer_id:transfer.transfer_id,attempt_id:attempt.attempt_id,kind:'put',state:'intent',created_at:NOW,...changes};
    insert(db,'support_transfer_io',row);return row;
  };
  x.slot=(transfer,attempt)=>({tenant_id:'self',device_id:deviceId,transfer_id:transfer.transfer_id,attempt_id:attempt.attempt_id,acquired_at:NOW,updated_at:NOW});
  x.authorityReceipt=(changes={})=>({approval_id:uuid(),payload_hash:HASH,realm_epoch:'synthetic-transfer-realm',policy_revision:1,policy_hash:HASH,created_at:NOW,...changes});
  return x;
}
function rejectsUnchanged(x,row,changes) {
  const before=x.row(row.transfer_id);
  assert.throws(()=>x.change(row.transfer_id,changes));
  assert.deepEqual(x.row(row.transfer_id),before);
}

test('R4c storage accepts an unreserved proposal and keeps artifact scope and binding immutable',t=>{
  const x=fixture(t),row=x.transfer();
  assert.equal(x.row(row.transfer_id).prepared_at,null);assert.equal(x.row(row.transfer_id).object_key,null);assert.equal(x.row(row.transfer_id).sha256,null);
  const otherCase=x.addCase();
  for(const changes of [{tenant_id:'other'},{transfer_id:uuid()},{artifact_id:uuid()},{device_id:uuid()},{case_id:otherCase},{installation_id:'other'},{environment:'other'},
    {binding:JSON.stringify({...x.binding,case_epoch:2})},{intent_hash:OTHER_HASH},{propose_hash:OTHER_HASH},{max_bytes:16384},
    {issued_at:NOW+1},{expires_at:NOW+1799999},{content_expires_at:NOW+6*DAY},{created_at:NOW-1}])rejectsUnchanged(x,row,changes);
});

test('R4c storage refuses missing JSON bindings scope mismatch and unregistered direction/type pairs',t=>{
  const x=fixture(t);
  const missing={...x.binding};delete missing.policy_hash;
  for(const binding of [null,[],missing,{...x.binding,tenant:'other'},{...x.binding,installation:'other'},{...x.binding,device_id:uuid()},
    {...x.binding,case_id:uuid()},{...x.binding,environment:'other'},{...x.binding,device_epoch:0},{...x.binding,local_consent_epoch:null},
    {...x.binding,direction:'central_to_device'},{...x.binding,payload_schema:'arbitrary.json.v1'},{...x.binding,generator_id:'arbitrary.reader'}]) {
    assert.throws(()=>x.transfer({binding:JSON.stringify(binding)}));
  }
  assert.throws(()=>x.transfer({binding:'{not-json'}));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfers').get().n,0);
});

test('R4c storage compound case foreign key rejects a valid different device even with matching row binding',t=>{
  const x=fixture(t),otherDevice=uuid();
  insert(x.db,'devices',{tenant_id:'self',device_id:otherDevice,installation_id:'self',environment:'synthetic',alias:'Synthetic other device',state:'pending',created_at:NOW});
  assert.throws(()=>x.transfer({device_id:otherDevice,binding:JSON.stringify({...x.binding,device_id:otherDevice})}));
  const otherCase=x.addCase(otherDevice);
  const row=x.transfer({device_id:otherDevice,case_id:otherCase,binding:JSON.stringify({...x.binding,device_id:otherDevice,case_id:otherCase})});
  assert.equal(x.row(row.transfer_id).device_id,otherDevice);
});

test('R4c storage enforces fixed sizes and metadata lifetimes without using the database clock as authorization',t=>{
  const x=fixture(t);
  for(const changes of [{max_bytes:0},{max_bytes:1048577},{max_bytes:1.5},{size:1048577},{size:0},{state:'succeeded'},{deny_reason:'allowed'},
    {expires_at:NOW},{expires_at:NOW+1800001},{content_expires_at:NOW+7*DAY+1},{content_expires_at:NOW+1},{updated_at:NOW-1}])assert.throws(()=>x.transfer(changes));
  const config={...x.binding,data_type:'config_excerpt',payload_schema:'sdc.support.config-excerpt.v1',generator_id:'mcs.support-profile'};
  assert.throws(()=>x.transfer({binding:JSON.stringify(config),max_bytes:16385}));
  const valid=x.transfer({binding:JSON.stringify(config),max_bytes:16384,size:16384});
  assert.equal(x.row(valid.transfer_id).size,16384);
  x.advance(8*DAY);assert.equal(x.row(valid.transfer_id).deny_reason,'none');
});

test('R4c storage fixes approved identity atomically and permits the same authorized requester and approver',t=>{
  const x=fixture(t),row=x.transfer();
  rejectsUnchanged(x,row,{approval_id:uuid()});
  const approval={approval_id:uuid(),approval_hash:HASH,approver_issuer:ISSUER,approver_subject:'synthetic-owner',approved_by:HASH};
  x.change(row.transfer_id,approval);
  for(const field of Object.keys(approval))rejectsUnchanged(x,row,{[field]:null});
  rejectsUnchanged(x,row,{approval_id:uuid()});rejectsUnchanged(x,row,{approval_hash:OTHER_HASH});
  assert.equal(x.row(row.transfer_id).approved_by,x.binding.requested_by);
});

test('R4c storage fixes signed request and prepared manifest identity once while allowing active attempt release',t=>{
  const x=fixture(t),row=x.transfer(),attempt=x.attempt(row);
  const fixed={request_hash:HASH,signed_request:'{}',envelope:'{}',sha256:HASH,size:256,object_key:'support-transfer/v1/synthetic/one',object_version:'synthetic-r2-version',
    manifest_hash:HASH,local_receipt_id:uuid(),prepare_hash:HASH,put_attempt_id:attempt.attempt_id,prepared_at:NOW};
  x.change(row.transfer_id,{...fixed,active_attempt_id:attempt.attempt_id});
  x.change(row.transfer_id,{active_attempt_id:null});assert.equal(x.row(row.transfer_id).active_attempt_id,null);
  for(const field of Object.keys(fixed))rejectsUnchanged(x,row,{[field]:null});
  for(const changes of [{sha256:OTHER_HASH},{size:257},{object_key:'support-transfer/v1/synthetic/two'},{object_version:'synthetic-other-version'},
    {manifest_hash:OTHER_HASH},{local_receipt_id:uuid()},{prepare_hash:OTHER_HASH},{signed_request:'{"changed":true}'},{envelope:'{"changed":true}'}])rejectsUnchanged(x,row,changes);
});

test('R4c private central staging is bounded JSON and may only be cleared after proposal creation',t=>{
  const x=fixture(t),binding={...x.binding,direction:'central_to_device',payload_schema:'sdc.support.review-summary.v1',generator_id:'csdc.support-review',recipient_id:'mcs.support-viewer'};
  const content=JSON.stringify({schema_version:'sdc.support.review-summary.v1',case_id:x.caseId,findings:[],recommendations:[]});
  assert.throws(()=>x.transfer({content_source:content}));
  assert.throws(()=>x.transfer({binding:JSON.stringify(binding),max_bytes:16384,content_source:content+' '.repeat(16384)}));
  assert.throws(()=>x.transfer({binding:JSON.stringify(binding),max_bytes:16384,content_source:JSON.stringify({schema_version:'sdc.support.review-summary.v1',case_id:uuid()})}));
  const row=x.transfer({binding:JSON.stringify(binding),max_bytes:16384,content_source:content});
  rejectsUnchanged(x,row,{content_source:content+' '});
  x.change(row.transfer_id,{content_source:null});assert.equal(x.row(row.transfer_id).content_source,null);
  rejectsUnchanged(x,row,{content_source:content});
});

test('R4c storage keeps denial independent from cleanup phase and prevents tombstone resurrection',t=>{
  const x=fixture(t),row=x.transfer();
  x.change(row.transfer_id,{deny_reason:'revoked',state:'reconciling',revision:1,attempts_used:1});
  for(const changes of [{deny_reason:'none'},{deny_reason:'expired'},{revision:0},{attempts_used:0},{attempts_used:5}])rejectsUnchanged(x,row,changes);
  x.change(row.transfer_id,{state:'deleted',revision:2});
  assert.equal(x.row(row.transfer_id).deny_reason,'revoked');
  rejectsUnchanged(x,row,{state:'available'});
  assert.throws(()=>x.db.sqlite.prepare('DELETE FROM support_transfers WHERE tenant_id=? AND transfer_id=?').run('self',row.transfer_id));
  assert.equal(x.row(row.transfer_id).state,'deleted');
});

test('R4c transfer artifact approval and global object identities cannot be reused by replacement',t=>{
  const x=fixture(t),row=x.transfer({object_key:'support-transfer/v1/synthetic/permanent-key'});
  x.change(row.transfer_id,{approval_id:uuid(),approval_hash:HASH,approver_issuer:ISSUER,approver_subject:'synthetic-owner',approved_by:HASH});
  const original=x.row(row.transfer_id);
  for(const changes of [{transfer_id:row.transfer_id},{artifact_id:row.artifact_id},{object_key:original.object_key},
    {approval_id:original.approval_id,approval_hash:HASH,approver_issuer:ISSUER,approver_subject:'synthetic-owner',approved_by:HASH}]) {
    assert.throws(()=>insert(x.db,'support_transfers',x.record(changes),true));
    assert.deepEqual(x.row(row.transfer_id),original);
  }
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfers').get().n,1);
});

test('R4c attempts keep their owner deadline and ordinal and cannot restart a terminal receive',t=>{
  const x=fixture(t),row=x.transfer(),attempt=x.attempt(row),where='tenant_id=? AND attempt_id=?',args=['self',attempt.attempt_id];
  for(const changes of [{owner_token:uuid()},{receive_expires_at:NOW+600000},{ordinal:2},{created_at:NOW-1}])assert.throws(()=>update(x.db,'support_transfer_attempts',where,args,changes));
  update(x.db,'support_transfer_attempts',where,args,{put_started_at:NOW,receive_state:'validated'});
  assert.throws(()=>update(x.db,'support_transfer_attempts',where,args,{put_started_at:null}));
  assert.throws(()=>update(x.db,'support_transfer_attempts',where,args,{receive_state:'active'}));
  assert.throws(()=>x.attempt(row,{attempt_id:uuid(),ordinal:1}));
  assert.throws(()=>x.attempt(row,{ordinal:5}));
  assert.throws(()=>x.attempt(row,{ordinal:2,receive_expires_at:NOW+1800001}));
  assert.throws(()=>insert(x.db,'support_transfer_attempts',{...attempt,owner_token:uuid()},true));
  assert.throws(()=>x.db.sqlite.prepare('DELETE FROM support_transfer_attempts WHERE tenant_id=? AND attempt_id=?').run(...args));
});

test('R4c one PUT intent survives unknown and a second attempt cannot create another PUT',t=>{
  const x=fixture(t),row=x.transfer(),first=x.attempt(row),second=x.attempt(row,{ordinal:2});
  x.io(row,first);
  const where='tenant_id=? AND io_id=?',args=['self',first.attempt_id];
  update(x.db,'support_transfer_io',where,args,{state:'unknown',code:'R2_PUT_UNKNOWN',ended_at:NOW});
  assert.throws(()=>x.io(row,second));
  assert.throws(()=>x.io(row,second,{io_id:uuid()}));
  assert.throws(()=>update(x.db,'support_transfer_io',where,args,{state:'intent'}));
  update(x.db,'support_transfer_io',where,args,{state:'stored',object_version:'synthetic-r2-committed',code:'R2_PUT_STORED',ended_at:NOW+1});
  for(const changes of [{state:'unknown'},{object_version:'changed'},{code:'CHANGED'},{ended_at:NOW+2}])assert.throws(()=>update(x.db,'support_transfer_io',where,args,changes));
  assert.throws(()=>insert(x.db,'support_transfer_io',{tenant_id:'self',io_id:first.attempt_id,transfer_id:row.transfer_id,attempt_id:first.attempt_id,kind:'put',state:'intent',created_at:NOW},true));
  assert.throws(()=>x.db.sqlite.prepare('DELETE FROM support_transfer_io WHERE tenant_id=? AND io_id=?').run(...args));
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_transfer_io WHERE kind='put'").get().n,1);
});

test('R4c IO attempts and device slots cannot be rebound to another transfer',t=>{
  const x=fixture(t),one=x.transfer(),two=x.transfer(),first=x.attempt(one),second=x.attempt(two);
  assert.throws(()=>x.io(two,first));
  assert.throws(()=>insert(x.db,'support_transfer_slots',{...x.slot(one,first),attempt_id:second.attempt_id}));
  insert(x.db,'support_transfer_slots',x.slot(one,first));
  assert.throws(()=>insert(x.db,'support_transfer_slots',x.slot(two,second)));
  assert.throws(()=>insert(x.db,'support_transfer_slots',x.slot(two,second),true));
  assert.throws(()=>update(x.db,'support_transfer_slots','tenant_id=? AND device_id=?',['self',x.deviceId],{transfer_id:two.transfer_id,attempt_id:second.attempt_id}));
  const stale=x.db.sqlite.prepare('DELETE FROM support_transfer_slots WHERE tenant_id=? AND device_id=? AND transfer_id=? AND attempt_id=?').run('self',x.deviceId,two.transfer_id,second.attempt_id);
  assert.equal(stale.changes,0);
  const release=x.db.sqlite.prepare('DELETE FROM support_transfer_slots WHERE tenant_id=? AND device_id=? AND transfer_id=? AND attempt_id=?').run('self',x.deviceId,one.transfer_id,first.attempt_id);
  assert.equal(release.changes,1);insert(x.db,'support_transfer_slots',x.slot(two,second));
});

test('R4c definite not_sent is terminal and cannot be manufactured from an unknown PUT',t=>{
  const x=fixture(t),row=x.transfer(),attempt=x.attempt(row);x.io(row,attempt);
  const args=['self',attempt.attempt_id];
  update(x.db,'support_transfer_io','tenant_id=? AND io_id=?',args,{state:'not_sent',code:'PUT_NOT_SENT',ended_at:NOW});
  for(const state of ['intent','stored','unknown'])assert.throws(()=>update(x.db,'support_transfer_io','tenant_id=? AND io_id=?',args,{state}));
  const second=x.transfer(),other=x.attempt(second);x.io(second,other,{state:'unknown',ended_at:NOW});
  assert.throws(()=>update(x.db,'support_transfer_io','tenant_id=? AND io_id=?',['self',other.attempt_id],{state:'not_sent',code:'PUT_NOT_SENT',ended_at:NOW}));
  assert.equal(x.db.sqlite.prepare('SELECT state FROM support_transfer_io WHERE io_id=?').get(other.attempt_id).state,'unknown');
});

test('R4c storage never removes an unknown writer slot merely because clocks and deadlines advance',t=>{
  const x=fixture(t),row=x.transfer(),attempt=x.attempt(row);
  x.io(row,attempt,{state:'unknown',code:'R2_PUT_UNKNOWN',ended_at:NOW});insert(x.db,'support_transfer_slots',x.slot(row,attempt));
  x.change(row.transfer_id,{active_attempt_id:attempt.attempt_id,put_attempt_id:attempt.attempt_id,state:'reconciling',attempts_used:1});
  x.advance(8*DAY);x.change(row.transfer_id,{deny_reason:'expired',updated_at:NOW+8*DAY,last_checked_at:NOW+8*DAY});
  const slot=x.db.sqlite.prepare('SELECT * FROM support_transfer_slots WHERE tenant_id=? AND device_id=?').get('self',x.deviceId);
  assert.equal(slot.attempt_id,attempt.attempt_id);assert.equal(slot.transfer_id,row.transfer_id);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM support_transfer_io WHERE tenant_id=? AND io_id=?').get('self',attempt.attempt_id).state,'unknown');
  assert.equal(x.row(row.transfer_id).deny_reason,'expired');
});

test('R4c action receipts are immutable scoped metadata and permit a poll with no transfer',t=>{
  const x=fixture(t),row=x.transfer(),action={tenant_id:'self',kind:'prepare',action_id:uuid(),transfer_id:row.transfer_id,case_id:x.caseId,device_id:x.deviceId,key_id:null,actor_ref:HASH,body_hash:HASH,result:'{}',created_at:NOW};
  insert(x.db,'support_transfer_actions',action);
  const where='tenant_id=? AND kind=? AND action_id=?',args=['self','prepare',action.action_id];
  assert.throws(()=>update(x.db,'support_transfer_actions',where,args,{body_hash:OTHER_HASH}));
  assert.throws(()=>insert(x.db,'support_transfer_actions',{...action,body_hash:OTHER_HASH},true));
  assert.throws(()=>x.db.sqlite.prepare('DELETE FROM support_transfer_actions WHERE '+where).run(...args));
  assert.throws(()=>insert(x.db,'support_transfer_actions',{...action,action_id:uuid(),case_id:x.addCase()}));
  insert(x.db,'support_transfer_actions',{...action,kind:'poll',action_id:uuid(),transfer_id:null});
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfer_actions').get().n,2);
});

test('R4c authority receipts permanently reserve their approval ID and realm revision',t=>{
  const x=fixture(t),receipt=x.authorityReceipt();insert(x.db,'support_transfer_authority_receipts',receipt);
  assert.throws(()=>insert(x.db,'support_transfer_authority_receipts',x.authorityReceipt({policy_hash:OTHER_HASH})));
  assert.throws(()=>insert(x.db,'support_transfer_authority_receipts',{...receipt,policy_revision:2}));
  assert.throws(()=>insert(x.db,'support_transfer_authority_receipts',{...receipt,payload_hash:OTHER_HASH},true));
  assert.throws(()=>update(x.db,'support_transfer_authority_receipts','approval_id=?',[receipt.approval_id],{policy_revision:2}));
  assert.throws(()=>x.db.sqlite.prepare('DELETE FROM support_transfer_authority_receipts WHERE approval_id=?').run(receipt.approval_id));
  insert(x.db,'support_transfer_authority_receipts',x.authorityReceipt({realm_epoch:'synthetic-next-realm'}));
  insert(x.db,'support_transfer_authority',{singleton:1,realm_epoch:receipt.realm_epoch,policy_revision:1,policy_hash:HASH,updated_at:NOW});
  assert.throws(()=>insert(x.db,'support_transfer_authority',{singleton:2,realm_epoch:receipt.realm_epoch,policy_revision:1,policy_hash:HASH,updated_at:NOW}));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfer_authority_receipts').get().n,2);
});

test('R4c GC stores structural cursor state and preserves an orphan as manual',t=>{
  const x=fixture(t),prefix='support-transfer/v1/synthetic/';
  insert(x.db,'support_transfer_gc_cursors',{prefix,realm_epoch:'synthetic-transfer-realm',updated_at:NOW});
  assert.throws(()=>update(x.db,'support_transfer_gc_cursors','prefix=?',[prefix],{seen_cursors:'{}'}));
  assert.throws(()=>update(x.db,'support_transfer_gc_cursors','prefix=?',[prefix],{complete:2}));
  const orphan={object_key:prefix+'unclaimed',realm_epoch:'synthetic-transfer-realm',first_seen_at:NOW,last_checked_at:NOW};
  insert(x.db,'support_transfer_orphans',orphan);
  assert.throws(()=>update(x.db,'support_transfer_orphans','object_key=?',[orphan.object_key],{state:'deleted'}));
  assert.throws(()=>update(x.db,'support_transfer_orphans','object_key=?',[orphan.object_key],{realm_epoch:'synthetic-other-realm'}));
  x.advance(8*DAY);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM support_transfer_orphans WHERE object_key=?').get(orphan.object_key).state,'manual');
});
