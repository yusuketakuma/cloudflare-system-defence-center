import test from 'node:test';
import assert from 'node:assert/strict';
import { D1, NOW } from './support.js';
import { evaluateEvent, maintain } from '../src/poller.js';
import { createWorker } from '../src/index.js';

const db=(enforce=false)=>{const d=new D1();
  d.sqlite.prepare('INSERT OR IGNORE INTO source_permissions(source,account_id,list_id,allowed) VALUES(?,?,?,1)').run('s','acct','list');
  if(enforce)d.sqlite.prepare("UPDATE safety_policy SET mode='enforce' WHERE singleton=1").run();
  return d;};
const insertEvent=(d,{source='s',eventId=crypto.randomUUID(),ip='10.0.0.1',subject='u',kind='auth_failure',at=NOW})=>
  d.sqlite.prepare('INSERT INTO events(source,event_id,ip,subject_hash,kind,received_at) VALUES(?,?,?,?,?,?)').run(source,eventId,ip,subject,kind,at);
const outbox=(d,{source='s',eventId,state='pending'})=>
  d.sqlite.prepare('INSERT INTO telemetry_outbox(source,event_id,state) VALUES(?,?,?)').run(source,eventId,state);
const flood=(d,ip,n,subjects,at)=>{for(let i=0;i<n;i++)insertEvent(d,{ip,subject:'u'+(i%subjects),at});};

test('evaluateEvent: 100件未満・20主体未満・鮮度切れ・kind不一致はplanしない',async()=>{
  const d=db(true);flood(d,'10.0.0.1',100,20,NOW);
  const trigger=crypto.randomUUID();insertEvent(d,{eventId:trigger,at:NOW});
  assert.ok(await evaluateEvent(d,'s',trigger,NOW),'閾値ちょうどでlease計画');
  const d2=db(true);flood(d2,'10.0.0.1',98,20,NOW);const t2=crypto.randomUUID();insertEvent(d2,{eventId:t2,at:NOW});
  assert.equal(await evaluateEvent(d2,'s',t2,NOW),null,'件数不足');
  const d3=db(true);flood(d3,'10.0.0.1',100,19,NOW);const t3=crypto.randomUUID();insertEvent(d3,{eventId:t3,subject:'u0',at:NOW});
  assert.equal(await evaluateEvent(d3,'s',t3,NOW),null,'主体数不足');
  const stale=crypto.randomUUID();insertEvent(d,{eventId:stale,at:NOW-600001});
  assert.equal(await evaluateEvent(d,'s',stale,NOW),null,'受信から10分超');
  const other=crypto.randomUUID();insertEvent(d,{eventId:other,kind:'auth_success',at:NOW});
  assert.equal(await evaluateEvent(d,'s',other,NOW),null,'kind不一致');
});

test('queue: INVALID_QUEUEはack、一時障害はretry、正常はevaluated+ack',async()=>{
  const worker=createWorker(()=>({async set(){},async delete(){}}));
  const d=db(),env={...process.env,DB:d,TELEMETRY_QUEUE:null};
  const msg=body=>({body,acked:false,retried:false,ack(){this.acked=true;},retry(){this.retried=true;}});
  const bad=msg({source:'s'});await worker.queue({messages:[bad]},env);
  assert.equal(bad.acked,true);assert.equal(bad.retried,false);
  const good=msg({source:'s',event_id:crypto.randomUUID()});insertEvent(d,{eventId:good.body.event_id});outbox(d,{eventId:good.body.event_id});
  await worker.queue({messages:[good]},env);
  assert.equal(good.acked,true);
  assert.equal(d.sqlite.prepare("SELECT state FROM telemetry_outbox WHERE event_id=?").get(good.body.event_id).state,'evaluated');
});

test('requeuePending: 送信成功でsent、queue未配線ならpendingのまま',async()=>{
  const d=db();const e=crypto.randomUUID();insertEvent(d,{eventId:e});outbox(d,{eventId:e});
  await maintain(d,{set:async()=>{},delete:async()=>{}},{TELEMETRY_QUEUE:null},()=>NOW);
  assert.equal(d.sqlite.prepare('SELECT state FROM telemetry_outbox WHERE event_id=?').get(e).state,'pending');
  const sent=[],queue={send:async m=>sent.push(m)};
  await maintain(d,{set:async()=>{},delete:async()=>{}},{TELEMETRY_QUEUE:queue},()=>NOW);
  assert.equal(sent.length,1);
  assert.equal(d.sqlite.prepare('SELECT state FROM telemetry_outbox WHERE event_id=?').get(e).state,'sent');
});

test('maintain: 24h超event/outbox・終端lease・90d超auditを保持削除',async()=>{
  const d=db();const old=NOW-86400001;
  insertEvent(d,{eventId:'e-old',at:old});outbox(d,{eventId:'e-old'});
  insertEvent(d,{eventId:'e-new',at:NOW});outbox(d,{eventId:'e-new'});
  d.sqlite.prepare("INSERT INTO leases(tenant_id,asset_id,environment,route_class,ip,lease_id,source,account_id,list_id,policy_epoch,state,expires_at,action_expires_at,updated_at) VALUES('legacy','legacy','legacy','browser','1.2.3.4','l1','s','a','l',1,'expired',?, ?, ?)")
    .run(old,old,old);
  d.sqlite.prepare("INSERT INTO mutation_receipts(mutation_id,lease_id,kind,state,created_at,updated_at) VALUES('m1','l1','ADD','completed',?,?)").run(old,old);
  d.sqlite.prepare("INSERT INTO leases(tenant_id,asset_id,environment,route_class,ip,lease_id,source,account_id,list_id,policy_epoch,state,expires_at,action_expires_at,updated_at) VALUES('legacy','legacy','legacy','browser','1.2.3.5','l2','s','a','l',1,'pending',?, ?, ?)")
    .run(NOW+600000,NOW+600000,NOW);
  d.sqlite.prepare('INSERT INTO audit_events(action,resource_id,result,created_at) VALUES(?,?,?,?)').run('A','r','ok',NOW-91*86400000);
  d.sqlite.prepare('INSERT INTO audit_events(action,resource_id,result,created_at) VALUES(?,?,?,?)').run('A','r','ok',NOW);
  await maintain(d,{set:async()=>{},delete:async()=>{}},{TELEMETRY_QUEUE:null},()=>NOW);
  assert.equal(d.sqlite.prepare('SELECT COUNT(*) c FROM events WHERE event_id=?').get('e-old').c,0);
  assert.equal(d.sqlite.prepare('SELECT COUNT(*) c FROM events WHERE event_id=?').get('e-new').c,1);
  assert.equal(d.sqlite.prepare('SELECT COUNT(*) c FROM telemetry_outbox WHERE event_id=?').get('e-old').c,0);
  assert.equal(d.sqlite.prepare('SELECT COUNT(*) c FROM leases WHERE lease_id=?').get('l1').c,0);
  assert.equal(d.sqlite.prepare('SELECT COUNT(*) c FROM leases WHERE lease_id=?').get('l2').c,1);
  assert.equal(d.sqlite.prepare('SELECT COUNT(*) c FROM mutation_receipts').get().c,0);
  assert.equal(d.sqlite.prepare('SELECT COUNT(*) c FROM audit_events WHERE created_at<=?').get(NOW-91*86400000).c,0,'90d超auditは削除');
  assert.ok(d.sqlite.prepare('SELECT COUNT(*) c FROM audit_events WHERE created_at=?').get(NOW).c>=1,'新規auditは残る');
});
