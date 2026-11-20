import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, fleetEnv, NOW } from './support.js';
import { FleetRepository } from '../fleet/repository.js';
import { runRetention } from '../fleet/retention.js';

const DAY=86400000,H='a'.repeat(64),uuid=()=>crypto.randomUUID();
const sql=n=>readFileSync(new URL('../fleet/migrations/'+n,import.meta.url),'utf8');
const q=(db,text,...args)=>db.sqlite.prepare(text).run(...args);
const heads=(db,tenant='self')=>db.sqlite.prepare('SELECT operation_id FROM mcs_auto_health_heads WHERE tenant_id=?').all(tenant).map(r=>r.operation_id);

function setup(t,{auto=true}={}) {
  const db=fleetDatabase();t.after(()=>db.close());
  if(auto){db.sqlite.exec(sql('0020_mcs_auto_foundation.sql'));db.sqlite.exec(sql('0021_mcs_auto_rollout.sql'));}
  return db;
}
const env=(db,over={})=>({...fleetEnv(db),MCS_AUTO_ENABLED:'true',...over});
const s={tenant:'self',installation:'self',environment:'synthetic'};
const repo=(db,tenant='self')=>new FleetRepository(db,()=>NOW,{tenant});

function seedOp(db,{tenant='self',device=uuid(),phase='verified',updated=NOW-8*DAY}={}) {
  const operationId=uuid();
  q(db,`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
    installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
    VALUES(?,?,?,'hermes-mcs','td','synthetic','st','self','realm-1',?,?,?,0,1,1,?,?)`,
    tenant,device,operationId,H,H,phase,updated-DAY,updated);
  return {device,operationId};
}
function seedHead(db,{tenant='self',device,operationId,received=NOW-8*DAY}={}) {
  q(db,`INSERT INTO mcs_auto_health_heads(tenant_id,device_id,operation_id,latest_sequence,observation_sha256,
    boot_id,runtime_generation,observed_at,received_at,healthy_since,status,revision)
    VALUES(?,?,?,1,?, ?,1,?,?,?, 'healthy',1)`,
    tenant,device,operationId,H,'boot',received-1000,received,received-1000);
}

// 終端phaseのheadはoperation終端化(updated_at)からdiagnostic_days(既定7日)を
// 超えると削除される。直近終端と全未解決phaseのheadは保持する。
test('autoRetentionWrites: 終端opの期限超過headのみ削除し未解決phaseは保持する',async t=>{
  const db=setup(t);
  const stale=seedOp(db,{phase:'verified',updated:NOW-8*DAY}),stale2=seedOp(db,{phase:'released_prestart',updated:NOW-30*DAY});
  const fresh=seedOp(db,{phase:'cancelled',updated:NOW-DAY});
  const unresolved=[];
  for(const phase of ['signing_reserved','grant_issued','started','reported','unknown'])
    unresolved.push(seedOp(db,{phase,updated:NOW-30*DAY}));
  for(const op of [stale,stale2,fresh,...unresolved])seedHead(db,op);
  assert.equal(heads(db).length,8);
  const result=await runRetention(env(db),s,repo(db));assert.equal(result.code,'retained');
  const after=heads(db);
  assert.ok(!after.includes(stale.operationId),'terminal op past diagnostic_days must be deleted');
  assert.ok(!after.includes(stale2.operationId),'released_prestart past retention must be deleted');
  assert.ok(after.includes(fresh.operationId),'recent terminal head must be kept');
  for(const op of unresolved)assert.ok(after.includes(op.operationId),`unresolved ${op.operationId} must be kept`);
  // operation行自体は保持される(headのみ削除)
  assert.equal(db.sqlite.prepare('SELECT COUNT(*) n FROM mcs_auto_operations').get().n,8);
});

// MCS_AUTO_ENABLED OFFではexpire走査を行わず、期限超過headも保持する。
test('autoRetentionWrites: flag OFFでは削除しない',async t=>{
  const db=setup(t);
  const op=seedOp(db,{phase:'verified',updated:NOW-30*DAY});seedHead(db,op);
  await runRetention(env(db,{MCS_AUTO_ENABLED:'false'}),s,repo(db));
  assert.deepEqual(heads(db),[op.operationId]);
});

// 0021未適用のDBではauto走査をskipし、他familyのretentionは従来どおり動く。
test('autoRetentionWrites: mcs_auto表が無いDBでもretentionは完了する',async t=>{
  const db=setup(t,{auto:false});
  const result=await runRetention(env(db),s,repo(db));assert.equal(result.code,'retained');
});

// tenant_contracts.diagnostic_daysの契約値が保持期限へ反映される。
test('autoRetentionWrites: diagnostic_days契約値で期限が変わる',async t=>{
  const db=setup(t);
  q(db,"INSERT INTO tenants VALUES('tenant-a')");
  q(db,"INSERT INTO installations VALUES('tenant-a','tenant-a-installation','production','Synthetic installation')");
  q(db,`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,
    administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,diagnostic_days,created_at,updated_at)
    VALUES('tenant-a','active','synthetic-consent','versions-only',?,?, 'a','m','n','i','s','r','b',0,30,?,?)`,NOW-1,NOW+30*DAY,NOW,NOW);
  const envA={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'realm-a',MCS_AUTO_ENABLED:'true'};
  q(db,'UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=? WHERE realm_id=1','realm-a',NOW);
  const sA={tenant:'tenant-a',installation:'tenant-a-installation',environment:'production'};
  const op=seedOp(db,{tenant:'tenant-a',phase:'verified',updated:NOW-8*DAY});seedHead(db,{tenant:'tenant-a',...op});
  await runRetention(envA,sA,repo(db,'tenant-a'));
  assert.ok(heads(db,'tenant-a').includes(op.operationId),'diagnostic_days=30なら8日前終端も保持');
  q(db,"UPDATE tenant_contracts SET diagnostic_days=1 WHERE tenant_id='tenant-a'");
  await runRetention(envA,sA,repo(db,'tenant-a'));
  assert.ok(!heads(db,'tenant-a').includes(op.operationId),'diagnostic_days=1なら8日前終端は削除');
});
