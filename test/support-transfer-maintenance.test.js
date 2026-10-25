import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase } from './support.js';
import { FleetRepository } from '../fleet/repository.js';
import { digest } from '../src/security.js';
import { reconcileTransfers, transferRetentionWrites } from '../fleet/support/transfer-maintenance.js';
import { transferObjectPrefix } from '../fleet/support/transfer-store.js';

const DAY=86400000,HASH='a'.repeat(64),ISSUER='https://synthetic.cloudflareaccess.com';
const uuid=()=>crypto.randomUUID();
const encode=v=>new TextEncoder().encode(JSON.stringify(v));
const hashBytes=h=>Uint8Array.from(h.match(/../g),v=>Number.parseInt(v,16));
function insert(db,table,row) {
  const keys=Object.keys(row);db.sqlite.prepare(`INSERT INTO ${table}(${keys.join(',')}) VALUES(${keys.map(()=>'?').join(',')})`).run(...Object.values(row));
}
function update(db,table,id,value,changes) {
  db.sqlite.prepare(`UPDATE ${table} SET ${Object.keys(changes).map(k=>`${k}=?`).join(',')} WHERE ${id}=?`).run(...Object.values(changes),value);
}

// This binding stores only synthetic DTO bytes. Every GET supplies a fresh stream, as an R2 binding would.
class Bucket {
  constructor(){this.objects=new Map();this.gets=[];this.deletes=[];this.lists=[];this.pages=[];this.puts=0;}
  seed(row,attemptId,raw,{version='synthetic-version-1',metadata={}}={}) {
    this.objects.set(row.object_key,{key:row.object_key,size:raw.byteLength,version,raw:raw.slice(),checksums:{sha256:hashBytes(row.sha256).buffer},
      customMetadata:{sdc_kind:'artifact-v1',transfer_id:row.transfer_id,attempt_id:attemptId,manifest_hash:row.manifest_hash,...metadata}});
  }
  async put(){this.puts++;throw new Error('SYNTHETIC_MAINTENANCE_MUST_NOT_PUT');}
  async get(key) {
    this.gets.push(key);if(this.onGet)await this.onGet(key);
    const object=this.objects.get(key);if(!object)return null;
    return {...object,raw:undefined,customMetadata:{...object.customMetadata},body:new ReadableStream({start(controller){controller.enqueue(object.raw.slice());controller.close();}})};
  }
  async delete(key) {
    this.deletes.push(key);this.objects.delete(key);
    if(this.loseDeleteAck){this.loseDeleteAck=false;throw new Error('SYNTHETIC_DELETE_ACK_LOST');}
  }
  async list(options) {
    this.lists.push({...options});
    if(this.pages.length)return this.pages.shift();
    return {objects:[...this.objects.keys()].filter(k=>k.startsWith(options.prefix)).sort().map(key=>({key})),truncated:false};
  }
}

async function fixture(t) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const s={tenant:'self',installation:'self',environment:'synthetic'},realm='synthetic-transfer-realm',bucket=new Bucket();
  const env={ENVIRONMENT:s.environment,REALM_EPOCH:realm,SUPPORT_ENABLED:'true',SUPPORT_TRANSFER_ENABLED:'true',SUPPORT_ARTIFACTS:bucket};
  const repo=new FleetRepository(db,()=>now,{tenant:s.tenant,globalLimits:true}),deviceId=uuid(),caseId=uuid(),prefix=await transferObjectPrefix(realm);
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(realm);
  insert(db,'support_transfer_authority',{singleton:1,realm_epoch:realm,policy_revision:1,policy_hash:HASH,updated_at:NOW});
  insert(db,'devices',{tenant_id:s.tenant,device_id:deviceId,installation_id:s.installation,environment:s.environment,alias:'Synthetic transfer device',state:'active',created_at:NOW});
  insert(db,'support_cases',{tenant_id:s.tenant,case_id:caseId,installation_id:s.installation,environment:s.environment,device_id:deviceId,
    product:'hermes-mcs',purpose_code:'HEALTH_CHECK',state:'open',case_epoch:1,policy_epoch:1,device_epoch:1,realm_epoch:realm,
    created_by:HASH,creator_issuer:ISSUER,creator_subject:'synthetic-owner',created_at:NOW,expires_at:NOW+1800000,content_expires_at:NOW+7*DAY});
  const binding={...s,device_id:deviceId,case_id:caseId,product:'hermes-mcs',audience:'sdc:synthetic',realm_epoch:realm,
    policy_epoch:1,device_epoch:1,case_epoch:1,local_consent_epoch:1,policy_revision:1,policy_hash:HASH,requested_by:HASH,
    requester_issuer:ISSUER,requester_subject:'synthetic-owner',claim_id:uuid(),key_id:uuid(),direction:'device_to_central',data_type:'diagnostic_report',
    payload_schema:'sdc.support.diagnostic-report.v1',generator_id:'mcs.diagnostic-report',recipient_id:'csdc.support-case'};
  const raw=encode({schema_version:'sdc.support.diagnostic-report.v1',case_id:caseId,generated_at:null,events:[],dropped_events:0,partial:false});
  const sha256=await digest(raw);
  const x={db,s,env,repo,bucket,realm,prefix,binding,raw,advance:ms=>{now+=ms;},now:()=>now};
  x.row=id=>db.sqlite.prepare('SELECT * FROM support_transfers WHERE transfer_id=?').get(id);
  x.io=id=>db.sqlite.prepare("SELECT * FROM support_transfer_io WHERE transfer_id=? AND kind='put'").get(id);
  x.slots=()=>db.sqlite.prepare('SELECT * FROM support_transfer_slots').all();
  x.audit=()=>db.sqlite.prepare('SELECT action,result FROM audit_events ORDER BY rowid').all();
  x.gc=()=>reconcileTransfers(env,s,repo);
  x.transfer=({put=null,slot=put!==null,receiver=false,state=put?'reconciling':'prepared',deny='none',stored=put==='stored',changes={}}={})=>{
    const transferId=uuid(),row={tenant_id:s.tenant,transfer_id:transferId,artifact_id:uuid(),device_id:deviceId,case_id:caseId,installation_id:s.installation,environment:s.environment,
      binding:JSON.stringify(binding),intent_hash:HASH,propose_hash:HASH,max_bytes:1048576,sha256,size:raw.byteLength,object_key:prefix+uuid().replaceAll('-',''),
      object_version:stored?'synthetic-version-1':null,manifest_hash:HASH,local_receipt_id:uuid(),prepare_hash:HASH,state,deny_reason:deny,
      issued_at:NOW,expires_at:NOW+1800000,content_expires_at:NOW+7*DAY,prepared_at:NOW,available_at:state==='available'?NOW:null,created_at:NOW,updated_at:NOW,...changes};
    insert(db,'support_transfers',row);let attempt=null;
    if(put||receiver) {
      attempt={tenant_id:s.tenant,attempt_id:uuid(),transfer_id:transferId,ordinal:1,owner_token:uuid(),receive_state:put?'validated':'active',
        receive_expires_at:NOW+30000,put_started_at:put?NOW:null,created_at:NOW,updated_at:NOW};
      insert(db,'support_transfer_attempts',attempt);
      if(put)insert(db,'support_transfer_io',{tenant_id:s.tenant,io_id:attempt.attempt_id,transfer_id:transferId,attempt_id:attempt.attempt_id,kind:'put',state:put,
        object_version:stored?'synthetic-version-1':null,code:put==='unknown'?'PUT_UNKNOWN':put==='stored'?'PUT_STORED':null,created_at:NOW,ended_at:put==='intent'?null:NOW});
      update(db,'support_transfers','transfer_id',transferId,{put_attempt_id:put?attempt.attempt_id:null,active_attempt_id:slot?attempt.attempt_id:null,attempts_used:1});
      if(slot)insert(db,'support_transfer_slots',{tenant_id:s.tenant,device_id:deviceId,transfer_id:transferId,attempt_id:attempt.attempt_id,acquired_at:NOW,updated_at:NOW});
    }
    return {row:x.row(transferId),attempt};
  };
  return x;
}

test('R4c GC preserves an unknown PUT and its device slot after negative GETs and advancing clocks',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({put:'unknown'});x.advance(1800000);
  await x.gc();assert.equal(x.row(row.transfer_id).deny_reason,'expired');assert.equal(x.row(row.transfer_id).state,'reconciling');
  assert.equal(x.io(row.transfer_id).state,'unknown');assert.equal(x.slots()[0].attempt_id,attempt.attempt_id);assert.equal(x.bucket.deletes.length,0);
  x.advance(8*DAY);await x.gc();
  assert.equal(x.io(row.transfer_id).state,'unknown');assert.equal(x.slots().length,1);assert.notEqual(x.row(row.transfer_id).state,'deleted');
  assert.ok(x.row(row.transfer_id).cleanup_started_at<=NOW+DAY);assert.equal(x.bucket.puts,0);assert.equal(x.bucket.deletes.length,0);
});

test('R4c late exact object bytes settle only that PUT then retain denial through delete and absence',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({put:'unknown'});x.advance(1800000);await x.gc();
  x.bucket.seed(x.row(row.transfer_id),attempt.attempt_id,x.raw);await x.gc();
  const saved=x.row(row.transfer_id);assert.equal(saved.state,'deleted');assert.equal(saved.deny_reason,'expired');assert.equal(saved.available_at,null);
  assert.equal(x.io(row.transfer_id).state,'stored');assert.equal(x.io(row.transfer_id).object_version,'synthetic-version-1');assert.equal(x.slots().length,0);
  assert.deepEqual(x.bucket.deletes,[row.object_key]);assert.equal(x.bucket.objects.size,0);assert.equal(x.bucket.puts,0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_transfer_io WHERE kind='put'").get().n,1);
});

test('R4c GC never resolves or deletes an unknown PUT from mismatching ownership metadata',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({put:'unknown',deny:'revoked'});
  x.bucket.seed(row,attempt.attempt_id,x.raw,{metadata:{manifest_hash:'b'.repeat(64)}});await x.gc();
  assert.equal(x.io(row.transfer_id).state,'unknown');assert.equal(x.row(row.transfer_id).deny_reason,'revoked');assert.equal(x.slots().length,1);
  assert.equal(x.bucket.deletes.length,0);assert.ok(x.bucket.objects.has(row.object_key));assert.ok(x.audit().some(a=>a.action==='SUPPORT_TRANSFER_GC_PUT_MISMATCH'));
});

test('R4c a reserved key with no PUT intent can end only after absence; a present foreign object stays manual',async t=>{
  const x=await fixture(t),absent=x.transfer({deny:'revoked'}).row;
  await x.gc();assert.equal(x.row(absent.transfer_id).state,'deleted');assert.deepEqual(x.bucket.gets,[absent.object_key]);assert.equal(x.bucket.deletes.length,0);
  const foreign=x.transfer({deny:'revoked'}).row;x.bucket.seed(foreign,uuid(),x.raw);await x.gc();
  assert.notEqual(x.row(foreign.transfer_id).state,'deleted');assert.equal(x.row(foreign.transfer_id).deny_reason,'revoked');assert.equal(x.bucket.deletes.length,0);
  assert.ok(x.bucket.objects.has(foreign.object_key));assert.ok(x.audit().some(a=>a.action==='SUPPORT_TRANSFER_GC_UNOWNED_OBJECT'));
});

test('R4c expired pre-PUT receivers are fenced and release only their original slot without dispatching',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({receiver:true,slot:true});x.advance(30000);await x.gc();
  assert.equal(x.db.sqlite.prepare('SELECT receive_state FROM support_transfer_attempts WHERE attempt_id=?').get(attempt.attempt_id).receive_state,'stopped');
  assert.equal(x.slots().length,0);assert.equal(x.row(row.transfer_id).active_attempt_id,null);assert.equal(x.row(row.transfer_id).state,'prepared');
  assert.equal(x.row(row.transfer_id).attempts_used,1);assert.equal(x.io(row.transfer_id),undefined);assert.equal(x.bucket.gets.length,0);assert.equal(x.bucket.puts,0);
});

test('R4c an unknown DELETE ACK is held until a later returned delete plus absence, without another PUT',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({put:'stored',deny:'revoked'});x.bucket.seed(row,attempt.attempt_id,x.raw);x.bucket.loseDeleteAck=true;
  await x.gc();assert.equal(x.row(row.transfer_id).state,'reconciling');assert.equal(x.row(row.transfer_id).deny_reason,'revoked');
  assert.equal(x.db.sqlite.prepare("SELECT state FROM support_transfer_io WHERE kind='delete'").get().state,'unknown');
  await x.gc();assert.equal(x.row(row.transfer_id).state,'deleted');assert.equal(x.bucket.deletes.length,2);assert.equal(x.bucket.puts,0);
  assert.deepEqual(x.db.sqlite.prepare("SELECT state FROM support_transfer_io WHERE kind='delete' ORDER BY rowid").all().map(r=>r.state),['unknown','delete_returned']);
});

test('R4c empty truncated LIST pages advance persistent cursors and unowned keys remain manual',async t=>{
  const x=await fixture(t),key=x.prefix+uuid().replaceAll('-','');
  x.bucket.pages.push({objects:[],truncated:true,cursor:'synthetic-cursor-1'},{objects:[],truncated:true,cursor:'synthetic-cursor-2'},{objects:[{key}],truncated:false});
  await x.gc();let c=x.db.sqlite.prepare('SELECT * FROM support_transfer_gc_cursors WHERE prefix=?').get(x.prefix);assert.equal(c.cursor,'synthetic-cursor-1');assert.equal(c.complete,0);
  await x.gc();c=x.db.sqlite.prepare('SELECT * FROM support_transfer_gc_cursors WHERE prefix=?').get(x.prefix);assert.equal(c.cursor,'synthetic-cursor-2');assert.equal(c.complete,0);
  await x.gc();c=x.db.sqlite.prepare('SELECT * FROM support_transfer_gc_cursors WHERE prefix=?').get(x.prefix);assert.equal(c.cursor,null);assert.equal(c.complete,1);
  assert.deepEqual(x.bucket.lists.map(v=>v.cursor),[undefined,'synthetic-cursor-1','synthetic-cursor-2']);
  const orphan=x.db.sqlite.prepare('SELECT * FROM support_transfer_orphans WHERE object_key=?').get(key);assert.equal(orphan.state,'manual');assert.equal(orphan.realm_epoch,x.realm);
  assert.equal(x.bucket.deletes.length,0);assert.equal(x.bucket.puts,0);
});

test('R4c a multi-page cursor cycle persists manual hold without restarting or deleting objects',async t=>{
  const x=await fixture(t);x.bucket.pages.push({objects:[],truncated:true,cursor:'cursor-a'},{objects:[],truncated:true,cursor:'cursor-b'},{objects:[],truncated:true,cursor:'cursor-a'});
  await x.gc();await x.gc();await x.gc();const before=x.bucket.lists.length;await x.gc();
  const c=x.db.sqlite.prepare('SELECT * FROM support_transfer_gc_cursors WHERE prefix=?').get(x.prefix);
  assert.equal(c.complete,0);assert.deepEqual(JSON.parse(c.seen_cursors),['cursor-a','cursor-b','cursor-a']);assert.equal(x.bucket.lists.length,before);
  assert.ok(x.audit().some(a=>a.action==='SUPPORT_TRANSFER_GC_CURSOR_CYCLE'));assert.ok(x.audit().some(a=>a.action==='SUPPORT_TRANSFER_GC_CURSOR_MANUAL'));assert.equal(x.bucket.deletes.length,0);
});

test('R4c a foreign-prefix page neither advances a cursor nor imports or deletes that key',async t=>{
  const x=await fixture(t),foreign=(await transferObjectPrefix('synthetic-other-realm'))+uuid().replaceAll('-','');
  x.bucket.pages.push({objects:[{key:foreign}],truncated:true,cursor:'foreign-next'});await x.gc();
  const c=x.db.sqlite.prepare('SELECT * FROM support_transfer_gc_cursors WHERE prefix=?').get(x.prefix);
  assert.equal(c.cursor,null);assert.equal(c.complete,0);assert.deepEqual(JSON.parse(c.seen_cursors),[]);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_transfer_orphans').get().n,0);assert.equal(x.bucket.deletes.length,0);
  assert.ok(x.audit().some(a=>a.action==='SUPPORT_TRANSFER_GC_LIST_UNKNOWN'));
});

test('R4c restored old-realm objects stay denied and cleanup requires the current external realm and quarantine clearance',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({put:'stored',slot:false,state:'available'});x.bucket.seed(row,attempt.attempt_id,x.raw);
  x.db.sqlite.prepare('UPDATE realm_settings SET realm_epoch=?,quarantine=1').run('synthetic-restored-realm');
  await assert.rejects(x.gc(),e=>e.status===403);assert.equal(x.bucket.gets.length,0);assert.equal(x.bucket.deletes.length,0);
  x.env.REALM_EPOCH='synthetic-restored-realm';await assert.rejects(x.gc(),e=>e.status===403);assert.equal(x.bucket.gets.length,0);
  x.db.sqlite.exec('UPDATE realm_settings SET quarantine=0');await x.gc();
  assert.equal(x.row(row.transfer_id).deny_reason,'revoked');assert.equal(x.row(row.transfer_id).state,'deleted');assert.equal(x.bucket.puts,0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_transfers WHERE state='available'").get().n,0);
  assert.ok(x.db.sqlite.prepare('SELECT realm_epoch FROM support_transfer_gc_cursors').all().some(c=>c.realm_epoch===x.realm));
});

test('R4c a realm change during object inspection prevents a stale worker from dispatching DELETE',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({put:'unknown',deny:'revoked'});x.bucket.seed(row,attempt.attempt_id,x.raw);
  x.bucket.onGet=()=>{x.bucket.onGet=null;x.db.sqlite.prepare('UPDATE realm_settings SET realm_epoch=?,quarantine=1').run('synthetic-next-realm');};
  await x.gc();assert.equal(x.bucket.deletes.length,0);assert.equal(x.io(row.transfer_id).state,'unknown');assert.notEqual(x.row(row.transfer_id).state,'deleted');assert.equal(x.row(row.transfer_id).deny_reason,'revoked');
});

test('R4c available objects remain retained after case expiry, then access expiry triggers deletion at seven days',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({put:'stored',slot:false,state:'available'});x.bucket.seed(row,attempt.attempt_id,x.raw);
  x.advance(6*DAY);await x.gc();assert.equal(x.row(row.transfer_id).state,'available');assert.equal(x.row(row.transfer_id).deny_reason,'none');assert.equal(x.bucket.deletes.length,0);
  x.advance(DAY);await x.gc();const saved=x.row(row.transfer_id);assert.equal(saved.state,'deleted');assert.equal(saved.deny_reason,'expired');assert.equal(saved.cleanup_started_at,NOW+7*DAY);
  assert.deepEqual(x.bucket.deletes,[row.object_key]);assert.equal(x.bucket.puts,0);
});

test('R4c lifecycle stop clears bounded private central staging and denial never returns to none',async t=>{
  const x=await fixture(t),content=JSON.stringify({schema_version:'sdc.support.review-summary.v1',case_id:x.binding.case_id,findings:[],recommendations:[]});
  const binding={...x.binding,direction:'central_to_device',payload_schema:'sdc.support.review-summary.v1',generator_id:'csdc.support-review',recipient_id:'mcs.support-viewer'};
  const {row}=x.transfer({changes:{binding:JSON.stringify(binding),max_bytes:16384,content_source:content,sha256:null,size:null,object_key:null,
    manifest_hash:null,local_receipt_id:null,prepare_hash:null,prepared_at:null}});
  await x.repo.commit('self',uuid(),x.now(),'synthetic_stop','1=1',[],transferRetentionWrites(x.s,{mode:'stop'}));
  assert.equal(x.row(row.transfer_id).content_source,null);assert.equal(x.row(row.transfer_id).deny_reason,'revoked');
  await x.repo.commit('self',uuid(),x.now(),'synthetic_expire','1=1',[],transferRetentionWrites(x.s,{mode:'expire'}));
  assert.equal(x.row(row.transfer_id).deny_reason,'revoked');assert.equal(x.bucket.puts,0);assert.equal(x.bucket.deletes.length,0);
});

test('R4c turning transfer admission OFF still cleans an installed authority while refusing resurrection',async t=>{
  const x=await fixture(t),{row,attempt}=x.transfer({put:'stored',slot:false,state:'available'});x.bucket.seed(row,attempt.attempt_id,x.raw);
  x.env.SUPPORT_TRANSFER_ENABLED='false';x.env.SUPPORT_ENABLED='false';x.advance(7*DAY);await x.gc();
  assert.equal(x.row(row.transfer_id).state,'deleted');assert.equal(x.row(row.transfer_id).deny_reason,'expired');assert.equal(x.bucket.puts,0);
  await x.gc();assert.equal(x.row(row.transfer_id).state,'deleted');assert.equal(x.bucket.deletes.length,1);
});

test('R4c GC uses a fair twenty-record batch and leaves heartbeat admission budgets unchanged',async t=>{
  const x=await fixture(t),cases=[x.binding.case_id,uuid(),uuid()];
  const original=x.db.sqlite.prepare('SELECT * FROM support_cases WHERE case_id=?').get(cases[0]);
  for(const caseId of cases.slice(1))insert(x.db,'support_cases',{...original,case_id:caseId});
  for(let i=0;i<21;i++){const caseId=cases[i%cases.length];x.transfer({deny:'revoked',changes:{case_id:caseId,binding:JSON.stringify({...x.binding,case_id:caseId})}});}
  x.db.sqlite.exec(`INSERT INTO global_request_limits VALUES(1,1,1);
    INSERT INTO global_admission_usage SELECT date(${NOW}/1000,'unixepoch'),1;
    INSERT INTO global_admission_usage SELECT strftime('%Y-%m',${NOW}/1000,'unixepoch'),1;`);
  const counts=()=>x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_transfers WHERE state='deleted'").get().n;
  const first=await x.gc();assert.equal(first.checked,20);assert.equal(counts(),20);
  const second=await x.gc();assert.equal(second.checked,1);assert.equal(counts(),21);
  assert.deepEqual(x.db.sqlite.prepare('SELECT count FROM global_admission_usage').all().map(r=>r.count),[1,1]);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM admission_usage WHERE resource IN ('fleet',?)").get(x.binding.device_id).n,0);
  assert.equal(x.bucket.puts,0);assert.equal(x.bucket.deletes.length,0);
});
