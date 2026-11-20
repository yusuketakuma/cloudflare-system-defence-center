import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// AT148: 旧4familyのslot占有mutation guardがmcs_auto_operations未解決枠を
// 拒否する経路(autoUnresolvedSlot)を網羅する列挙試験。
// CEN06の対象は各familyの proposal/admit/grant。結果受領・照合・参照経路
// (approve/preview/accept/poll/report/status/read/登録系)はdevice slotを
// 新たに占有しないため対象外とし、発行済みoperationの結果を塞がない。
const FAMILIES=[
  {family:'support_operations',file:'../fleet/support/operations.js',mutations:['proposeOperation','admitOperation','grantOperation']},
  {family:'support_restart_operations',file:'../fleet/support/restarts.js',mutations:['proposeRestart','admitRestart','grantRestart']},
  {family:'support_config_operations',file:'../fleet/support/configurations.js',mutations:['propose','admit','grant']},
  {family:'release_apply_operations',file:'../fleet/releases/apply.js',mutations:['propose','admit','grant']},
];
const source=file=>readFileSync(new URL(file,import.meta.url),'utf8');
// top-levelの async function を `^}` 終端まで切り出す(本repoの記述規約に依存)。
const fnSource=(src,name)=>{
  const m=new RegExp(`(?:export )?async function ${name}\\s*\\(`).exec(src);
  if(!m)return null;
  const rest=src.slice(m.index),end=rest.indexOf('\n}\n');
  return end<0?rest:rest.slice(0,end);
};

test('AT148: 旧4familyの proposal/admit/grant commit guard が autoUnresolvedSlot を含む',()=>{
  const missing=[];
  for(const {family,file,mutations} of FAMILIES){
    const src=source(file);
    for(const name of mutations){
      const body=fnSource(src,name);
      assert.ok(body,`${family}.${name} が見つからない`);
      // commit guard式の中で repo/scope 解決済みのhelperを呼ぶ形のみを認める
      if(!/await autoUnresolvedSlot\(repo,s,/.test(body))missing.push(`${family}.${name}`);
    }
  }
  assert.deepEqual(missing,[],`autoUnresolvedSlot 未配線のmutation guard: ${missing.join(', ')}`);
});

test('AT148: autoUnresolvedSlot は mcs_auto_operations の未解決phase/slotを拒否する',async()=>{
  const {AutoRepository}=await import('../fleet/releases/auto/repository.js');
  const {fleetDatabase}=await import('./support.js');
  const {readFileSync:rf}=await import('node:fs');
  const db=fleetDatabase();
  try{
    for(const m of ['0020_mcs_auto_foundation.sql','0021_mcs_auto_rollout.sql'])db.sqlite.exec(rf(new URL('../fleet/migrations/'+m,import.meta.url),'utf8'));
    const {autoUnresolvedSlot}=await import('../fleet/support/operations.js');
    const repo=new AutoRepository(db,()=>Date.now(),{tenant:'self'});
    const s={tenant:'self'};
    // auto表あり・op無し→許可
    let g=await autoUnresolvedSlot(repo,s,'dev-1');
    assert.equal(g.sql.includes('mcs_auto_operations'),true);
    assert.ok(await db.prepare('SELECT 1 WHERE '+g.sql).bind(...g.args).first());
    const seed=(phase,slot)=>db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
      installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
      VALUES('self','dev-1',?,'hermes-mcs','td','synthetic','st','self','realm-1',?,?,?,${slot},1,1,1,1)`)
      .run(crypto.randomUUID(),'a'.repeat(64),'b'.repeat(64),phase);
    const verdict=async()=>{const gg=await autoUnresolvedSlot(repo,s,'dev-1');return Boolean(await db.prepare('SELECT 1 WHERE '+gg.sql).bind(...gg.args).first());};
    // 未解決phase(slot_held=0)→拒否
    seed('started',0);assert.equal(await verdict(),false);
    // 終端phaseだがslot_held=1→拒否
    db.sqlite.prepare(`UPDATE mcs_auto_operations SET phase='verified',slot_held=1`).run();assert.equal(await verdict(),false);
    // 終端phase+slot解放→許可
    db.sqlite.prepare(`UPDATE mcs_auto_operations SET slot_held=0`).run();assert.equal(await verdict(),true);
    // 他deviceの未解決opは影響しない
    db.sqlite.prepare(`UPDATE mcs_auto_operations SET device_id='dev-2',phase='started',slot_held=1`).run();
    assert.equal(await verdict(),true);
  }finally{db.close();}
});

test('AT148: all()合成したcommit guardが未解決auto opを拒否する',async()=>{
  const {AutoRepository}=await import('../fleet/releases/auto/repository.js');
  const {fleetDatabase}=await import('./support.js');
  const {all,where}=await import('../fleet/support/config-state.js');
  const {readFileSync:rf}=await import('node:fs');
  const db=fleetDatabase();
  try{
    for(const m of ['0020_mcs_auto_foundation.sql','0021_mcs_auto_rollout.sql'])db.sqlite.exec(rf(new URL('../fleet/migrations/'+m,import.meta.url),'utf8'));
    const {autoUnresolvedSlot}=await import('../fleet/support/operations.js');
    const repo=new AutoRepository(db,()=>Date.now(),{tenant:'self'});
    const s={tenant:'self'};
    // admit/grant各所と同じ all(...guards...,await autoUnresolvedSlot(...)) 合成を再現
    const composed=async()=>all(where('1=1'),await autoUnresolvedSlot(repo,s,'dev-1'));
    const verdict=async()=>{const g=await composed();return Boolean(await db.prepare('SELECT 1 WHERE '+g.sql).bind(...g.args).first());};
    assert.equal(await verdict(),true);
    db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
      installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
      VALUES('self','dev-1',?,'hermes-mcs','td','synthetic','st','self','realm-1',?,?,'reported',1,1,1,1,1)`)
      .run(crypto.randomUUID(),'a'.repeat(64),'b'.repeat(64));
    assert.equal(await verdict(),false);
  }finally{db.close();}
});
