import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest } from './support.js';
import { digest } from '../src/security.js';
import { bytes, encryptKey, verifyDevice } from '../fleet/crypto.js';
import { resolveDeviceScope } from '../fleet/tenancy.js';
import { FleetRepository } from '../fleet/repository.js';
import { readOperationStatus } from '../fleet/support/receipts.js';
import { canonical } from '../fleet/support/contracts.js';

const DAY=86400000,HEX='a'.repeat(64),REPORT_HASH='b'.repeat(64),ISSUER='https://synthetic.cloudflareaccess.com';
const denied=error=>error.status>=400&&error.status<500;

async function setup(t,{self=false,reported=true,pregrant=false}={}) {
  if(pregrant)reported=false;
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-receipt-realm'};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);
  const tenant=self?'self':'tenant-a',installation=self?'self':'installation-a',s={tenant,installation,environment:'synthetic'};
  if(!self) {
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);
    db.sqlite.prepare("INSERT INTO installations VALUES(?,?,'synthetic','Synthetic')").run(tenant,installation);
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,NOW-1,NOW+10*DAY,NOW,NOW);
    db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,?,'tenant_admin',1)").run(tenant,ISSUER,'synthetic-owner');
  }
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()},caseId=crypto.randomUUID(),operationId=crypto.randomUUID(),receiptId=crypto.randomUUID(),reportId=crypto.randomUUID(),admissionId=crypto.randomUUID();
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)").run(tenant,identity.device_id,installation,NOW);
  db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)`)
    .run(tenant,identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
  db.sqlite.prepare(`INSERT INTO support_cases(tenant_id,case_id,installation_id,environment,device_id,product,purpose_code,state,case_epoch,policy_epoch,device_epoch,realm_epoch,created_by,creator_issuer,creator_subject,created_at,expires_at,content_expires_at)
    VALUES(?,?,?,'synthetic',?,'hermes-mcs','HEALTH_CHECK','open',1,1,1,?,?,?,?,?,?,?)`)
    .run(tenant,caseId,installation,identity.device_id,env.REALM_EPOCH,HEX,ISSUER,'synthetic-owner',NOW,NOW+1800000,NOW+7*DAY);
  db.sqlite.prepare(`INSERT INTO support_operations(tenant_id,operation_id,case_id,installation_id,environment,device_id,request_hash,requested_by,requester_issuer,requester_subject,intent,intent_hash,payload_hash,state,receipt_id,grant_id,state_revision,created_at,expires_at,updated_at)
    VALUES(?,?,?,?,'synthetic',?,?,?,?,?,'{}',?,?,?, ?,?,?,?, ?,?)`)
    .run(tenant,operationId,caseId,installation,identity.device_id,HEX,HEX,ISSUER,'synthetic-owner',HEX,HEX,pregrant?'locally_admitted':reported?'succeeded':'unknown',receiptId,pregrant?null:crypto.randomUUID(),pregrant?0:reported?2:1,NOW,NOW+1800000,NOW);
  if(pregrant) {
    db.sqlite.prepare('UPDATE support_operations SET admission_id=?,owner_generation=? WHERE operation_id=?').run(admissionId,'c'.repeat(32),operationId);
    db.sqlite.prepare(`INSERT INTO support_device_requests(tenant_id,device_id,request_id,case_id,kind,body_hash,operation_id,response,created_at) VALUES(?,?,?,?,'admit',?,?,?,?)`)
      .run(tenant,identity.device_id,admissionId,caseId,HEX,operationId,canonical({schema_version:'sdc.support.v1',operation_id:operationId,receipt_id:receiptId,state:'locally_admitted'}),NOW);
  }
  const reportResponse={schema_version:'sdc.support.v1',operation_id:operationId,receipt_id:receiptId,state:'succeeded',state_revision:2};
  const saveReport=()=>db.sqlite.prepare(`INSERT INTO support_device_requests(tenant_id,device_id,request_id,case_id,kind,body_hash,operation_id,response,created_at) VALUES(?,?,?,?,'report',?,?,?,?)`)
    .run(tenant,identity.device_id,reportId,caseId,REPORT_HASH,operationId,JSON.stringify(reportResponse),now);
  if(reported)saveReport();
  if(!pregrant)db.sqlite.prepare(`INSERT INTO support_diagnostic_results(tenant_id,operation_id,case_id,device_id,diagnostic_id,result_hash,result,created_at,expires_at) VALUES(?,?,?,?,'runtime.status.v1',?,'{"synthetic":"not-returned"}',?,?)`)
    .run(tenant,operationId,caseId,identity.device_id,HEX,NOW,NOW+7*DAY);
  const repo=new FleetRepository(db,()=>now,{tenant});
  const body={schema_version:'sdc.support.v1',status_id:crypto.randomUUID(),operation_id:operationId,payload_hash:HEX,receipt_id:receiptId,report_id:reportId};
  const x={db,env,s,repo,identity,body,caseId,operationId,receiptId,reportId,admissionId,saveReport,advance:ms=>{now+=ms;}};
  x.send=async (value=body,{identity:who=identity,raw,afterAuth}={})=>{
    const request=await fleetRequest('/v2/support/operations/status',value,who,{now,host:'support.invalid',raw});
    const target=await resolveDeviceScope(db,who,env),payload=new Uint8Array(await request.arrayBuffer());
    const auth=await verifyDevice(request,payload,env,target,repo,now);
    if(afterAuth)await afterAuth(auth);
    return readOperationStatus(value,env,target,repo,auth,crypto.randomUUID(),now);
  };
  return x;
}

for(const self of [false,true])test(`R4a ${self?'self':'customer'} receipt-only status reconciles accepted report after case cancellation and expiry`,async t=>{
  const x=await setup(t,{self});
  x.db.sqlite.prepare("UPDATE support_cases SET state='canceled',case_epoch=case_epoch+1 WHERE case_id=?").run(x.caseId);
  x.advance(1800001);
  const data=await x.send();
  assert.deepEqual(data,{schema_version:'sdc.support.v1',operation_id:x.operationId,receipt_id:x.receiptId,report_id:x.reportId,
    report:{body_hash:REPORT_HASH,state:'succeeded',state_revision:2},operation:{state:'succeeded',state_revision:2}});
  const text=JSON.stringify(data);for(const field of ['synthetic','grant','signature','diagnostic','case_id','payload'])assert.equal(text.includes(field),false,field);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='SUPPORT_RECEIPT_READ'").get().n,1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_device_requests').get().n,1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM nonces').get().n,1);
});

test('R4a receipt status is a current observation and report null never changes unknown to failure',async t=>{
  const x=await setup(t,{reported:false});let data=await x.send();
  assert.equal(data.report,null);assert.deepEqual(data.operation,{state:'unknown',state_revision:1});
  // unknownからの逆行はDBトリガで拒否される(grant_consumedへ戻れない)
  assert.throws(()=>x.db.sqlite.prepare("UPDATE support_operations SET state='grant_consumed',state_revision=0 WHERE operation_id=?").run(x.operationId),/SUPPORT_OPERATION_STATE/);
  x.saveReport();x.db.sqlite.prepare("UPDATE support_operations SET state='succeeded',state_revision=2 WHERE operation_id=?").run(x.operationId);
  data=await x.send();assert.equal(data.report.body_hash,REPORT_HASH);assert.equal(data.operation.state,'succeeded');
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_device_requests WHERE kind!='report'").get().n,0);
});

for(const self of [false,true])test(`R4a ${self?'self':'customer'} pregrant status reconciles a saved admission ACK without granting or reporting`,async t=>{
  for(const terminal of ['canceled','expired']) {
    const x=await setup(t,{self,pregrant:true});
    const expected=state=>({schema_version:'sdc.support.v1',operation_id:x.operationId,receipt_id:x.receiptId,report_id:x.reportId,
      report:null,operation:{state,state_revision:0}});
    assert.deepEqual(await x.send(),expected('locally_admitted'));
    x.advance(1800001);
    assert.deepEqual(await x.send(),expected('locally_admitted'));
    x.db.sqlite.prepare('UPDATE support_cases SET state=?,case_epoch=case_epoch+1 WHERE case_id=?').run(terminal,x.caseId);
    assert.deepEqual(await x.send(),expected(terminal));
    const operation=x.db.sqlite.prepare('SELECT state,state_revision,grant_id,admission_id,receipt_id FROM support_operations WHERE operation_id=?').get(x.operationId);
    assert.deepEqual({...operation},{state:terminal,state_revision:0,grant_id:null,admission_id:x.admissionId,receipt_id:x.receiptId});
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_device_requests WHERE kind='admit'").get().n,1);
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_device_requests WHERE kind!='admit'").get().n,0);
    assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_diagnostic_results').get().n,0);
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='SUPPORT_RECEIPT_READ'").get().n,3);
  }
});

test('R4a pregrant status requires the exact saved admission rather than a planned or forged receipt',async t=>{
  for(const change of ['missing','admission_id','admission_id_mismatch','kind','operation','case','ack_operation','ack_receipt','ack_state','ack_extra','body_hash',
    'proposed','approved','queued','denied','unknown','running','succeeded','revision','installation','environment']) {
    const x=await setup(t,{pregrant:true});
    // リプレイ表・識別子列の書換はDBトリガが先に止める。書込が通った変更だけendpointで検証する。
    const corrupt=fn=>{try{fn();return true;}catch(error){assert.match(String(error),/SUPPORT_OPERATION_(IDENTITY|STATE)|SUPPORT_REQUEST_(IMMUTABLE|RETAINED)/,change);return false;}};
    let alive=true;
    if(change==='missing')alive=corrupt(()=>x.db.sqlite.prepare('DELETE FROM support_device_requests').run());
    else if(change==='admission_id')alive=corrupt(()=>x.db.sqlite.prepare('UPDATE support_operations SET admission_id=NULL').run());
    else if(change==='admission_id_mismatch')alive=corrupt(()=>x.db.sqlite.prepare('UPDATE support_operations SET admission_id=?').run(crypto.randomUUID()));
    else if(change==='kind')alive=corrupt(()=>x.db.sqlite.prepare("UPDATE support_device_requests SET kind='poll'").run());
    else if(change==='operation')alive=corrupt(()=>x.db.sqlite.prepare('UPDATE support_device_requests SET operation_id=?').run(crypto.randomUUID()));
    else if(change==='case') {
      const other=crypto.randomUUID();
      x.db.sqlite.prepare(`INSERT INTO support_cases(tenant_id,case_id,installation_id,environment,device_id,product,purpose_code,state,case_epoch,policy_epoch,device_epoch,realm_epoch,created_by,creator_issuer,creator_subject,created_at,expires_at,content_expires_at)
        SELECT tenant_id,?,installation_id,environment,device_id,product,purpose_code,state,case_epoch,policy_epoch,device_epoch,realm_epoch,created_by,creator_issuer,creator_subject,created_at,expires_at,content_expires_at FROM support_cases WHERE case_id=?`).run(other,x.caseId);
      alive=corrupt(()=>x.db.sqlite.prepare('UPDATE support_device_requests SET case_id=?').run(other));
    }
    else if(change.startsWith('ack_')) {
      const ack={schema_version:'sdc.support.v1',operation_id:x.operationId,receipt_id:x.receiptId,state:'locally_admitted'};
      if(change==='ack_operation')ack.operation_id=crypto.randomUUID();
      if(change==='ack_receipt')ack.receipt_id=crypto.randomUUID();
      if(change==='ack_state')ack.state='queued';
      if(change==='ack_extra')ack.extra=1;
      alive=corrupt(()=>x.db.sqlite.prepare('UPDATE support_device_requests SET response=?').run(canonical(ack)));
    }
    else if(change==='body_hash')alive=corrupt(()=>x.db.sqlite.prepare("UPDATE support_device_requests SET body_hash='unverified'").run());
    else if(change==='revision')alive=corrupt(()=>x.db.sqlite.prepare('UPDATE support_operations SET state_revision=1').run());
    else if(change==='installation')alive=corrupt(()=>x.db.sqlite.prepare("UPDATE support_operations SET installation_id='other'").run());
    else if(change==='environment')alive=corrupt(()=>x.db.sqlite.prepare("UPDATE support_operations SET environment='other'").run());
    else alive=corrupt(()=>x.db.sqlite.prepare('UPDATE support_operations SET state=?').run(change));
    if(alive)await assert.rejects(x.send(),error=>error.status===403&&error.code==='SCOPE_DENIED',change);
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='SUPPORT_RECEIPT_READ'").get().n,0,change);
  }
  const x=await setup(t,{pregrant:true});
  for(const change of [{operation_id:crypto.randomUUID()},{receipt_id:crypto.randomUUID()},{payload_hash:'c'.repeat(64)}])await assert.rejects(x.send({...x.body,...change}),error=>error.status===403&&error.code==='SCOPE_DENIED');
});

test('R4a pregrant status fails closed on any impossible report row including an unselected report ID',async t=>{
  const x=await setup(t,{pregrant:true});x.saveReport();
  await assert.rejects(x.send(),error=>error.status===403&&error.code==='SCOPE_DENIED');
  await assert.rejects(x.send({...x.body,report_id:crypto.randomUUID()}),error=>error.status===403&&error.code==='SCOPE_DENIED');
});

test('R4a pregrant status rechecks saved admission at commit and observes current terminal or consumed state',async t=>{
  for(const phase of ['beforeBatch','afterCommit']) {
    const x=await setup(t,{pregrant:true});
    // リプレイ表の削除はtombstoneトリガで拒否される
    x.db[phase]=()=>x.db.sqlite.prepare('DELETE FROM support_device_requests WHERE request_id=?').run(x.admissionId);
    await assert.rejects(x.send(),/SUPPORT_REQUEST_RETAINED/,phase);
  }
  for(const phase of ['beforeBatch','afterCommit'])for(const state of ['canceled','grant_consumed']) {
    const x=await setup(t,{pregrant:true});
    x.db[phase]=()=>{
      if(state==='canceled')x.db.sqlite.prepare("UPDATE support_cases SET state='canceled',case_epoch=case_epoch+1 WHERE case_id=?").run(x.caseId);
      else x.db.sqlite.prepare("UPDATE support_operations SET grant_id=?,state='grant_consumed' WHERE operation_id=?").run(crypto.randomUUID(),x.operationId);
    };
    const data=await x.send();assert.equal(data.report,null);assert.deepEqual(data.operation,{state,state_revision:0});
  }
});

test('R4a receipt status requires exact consumed receipt payload device and full scope without ID existence disclosure',async t=>{
  const x=await setup(t);
  for(const change of [{operation_id:crypto.randomUUID()},{receipt_id:crypto.randomUUID()},{payload_hash:'c'.repeat(64)}])await assert.rejects(x.send({...x.body,...change}),error=>error.status===403&&error.code==='SCOPE_DENIED');
  for(const change of [{extra:1},{status_id:'invalid'},{report_id:null},{schema_version:'other'},{payload_hash:HEX.toUpperCase()}])await assert.rejects(x.send({...x.body,...change}),error=>error.status===400);
  assert.equal((await x.send({...x.body,report_id:crypto.randomUUID()})).report,null);
  // 消費済みgrant識別子やscope列の書換はidentityトリガで拒否される
  for(const mutate of [
    ()=>x.db.sqlite.prepare('UPDATE support_operations SET grant_id=NULL WHERE operation_id=?').run(x.operationId),
    ()=>x.db.sqlite.prepare('UPDATE support_operations SET grant_id=? WHERE operation_id=?').run(crypto.randomUUID(),x.operationId),
    ()=>x.db.sqlite.prepare("UPDATE support_operations SET installation_id='other' WHERE operation_id=?").run(x.operationId),
  ])assert.throws(mutate,/SUPPORT_OPERATION_IDENTITY/);
});

for(const pregrant of [false,true])test(`R4a another authenticated device cannot read a ${pregrant?'pregrant':'consumed'} operation receipt`,async t=>{
  const x=await setup(t,{pregrant}),other={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};
  x.db.sqlite.prepare("UPDATE devices SET state='suspended'").run();
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Other','active',?)").run(x.s.tenant,other.device_id,x.s.installation,NOW);
  x.db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)`)
    .run(x.s.tenant,other.device_id,other.key_id,await encryptKey(x.env,x.s,other.device_id,other.key_id,KEY),x.env.KEK_ID,await digest(bytes(KEY)),NOW,x.env.REALM_EPOCH);
  await assert.rejects(x.send(x.body,{identity:other}),error=>error.status===403);
});

for(const pregrant of [false,true])test(`R4a ${pregrant?'pregrant':'consumed'} receipt status rechecks current auth at commit and after commit without returning stale data`,async t=>{
  for(const phase of ['beforeBatch','afterCommit'])for(const change of ['credential','device','realm','credential_realm','ciphertext','epoch','expiry','tenant','tenant_expiry','scope','nonce','time']) {
    const x=await setup(t,{pregrant});
    x.db[phase]=()=>{
      if(change==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
      if(change==='device')x.db.sqlite.prepare("UPDATE devices SET state='revoked'").run();
      if(change==='realm')x.db.sqlite.prepare("UPDATE realm_settings SET realm_epoch='synthetic-restored-realm'").run();
      if(change==='credential_realm')x.db.sqlite.prepare("UPDATE device_credentials SET realm_epoch='synthetic-old-realm'").run();
      if(change==='ciphertext')x.db.sqlite.prepare("UPDATE device_credentials SET ciphertext='synthetic-swapped-ciphertext'").run();
      if(change==='epoch')x.db.sqlite.prepare('UPDATE devices SET policy_epoch=policy_epoch+1').run();
      if(change==='expiry')x.db.sqlite.prepare('UPDATE device_credentials SET expires_at=?').run(NOW);
      if(change==='tenant')x.db.sqlite.prepare("UPDATE tenant_contracts SET state='stopping'").run();
      if(change==='tenant_expiry')x.db.sqlite.prepare('UPDATE tenant_contracts SET consent_expires_at=?').run(NOW);
      if(change==='scope') {
        x.db.sqlite.prepare("INSERT INTO installations VALUES(?,'installation-other','other','Other')").run(x.s.tenant);
        x.db.sqlite.prepare("UPDATE devices SET installation_id='installation-other',environment='other'").run();
      }
      if(change==='nonce')x.db.sqlite.prepare("INSERT INTO nonces(tenant_id,device_id,nonce,request_hash,expires_at) VALUES(?,?,?,'synthetic-other-hash',?) ON CONFLICT(tenant_id,device_id,nonce) DO UPDATE SET request_hash=excluded.request_hash").run(x.s.tenant,x.identity.device_id,x.auth.nonce,NOW+600000);
      if(change==='time')x.advance(301000);
    };
    await assert.rejects(x.send(x.body,{afterAuth:auth=>{x.auth=auth;}}),denied,`${phase}/${change}`);
  }
});

test('R4a receipt metadata never matches another operation or request kind and malformed storage fails closed',async t=>{
  const x=await setup(t);
  x.db.sqlite.prepare("UPDATE support_device_requests SET kind='poll'").run();assert.equal((await x.send()).report,null);
  x.db.sqlite.prepare("UPDATE support_device_requests SET kind='report',operation_id=?").run(crypto.randomUUID());assert.equal((await x.send()).report,null);
  x.db.sqlite.prepare("UPDATE support_device_requests SET operation_id=?,response=?").run(x.operationId,JSON.stringify({schema_version:'sdc.support.v1',operation_id:x.operationId,receipt_id:x.receiptId,state:'succeeded',state_revision:2,diagnostic:{synthetic:'not-returned'}}));
  await assert.rejects(x.send(),error=>error.status===503&&error.code==='SUPPORT_RECEIPT_UNAVAILABLE');
});

test('R4a receipt read audit failure rolls back nonce and returns no metadata',async t=>{
  const x=await setup(t);x.db.failSQL=/INSERT INTO audit_events/;
  await assert.rejects(x.send(),/SYNTHETIC_DB_FAILURE/);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM nonces').get().n,0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='SUPPORT_RECEIPT_READ'").get().n,0);
});
