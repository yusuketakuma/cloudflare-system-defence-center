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

// AT148-r3: admitOperationのauto slotはfresh commitに限り適用し、
// commit済みadmitの冪等再送(prior経路)はauto未解決中でも記録済み
// responseをそのまま返す(reconciled監査を出さない)。
const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com',NOW0=1792663200000;
const b64=v=>Buffer.from(v).toString('base64url');
const supportSigning=crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']).then(async pair=>({
  privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),
  keys:[{kid:'synthetic-support-1',spki:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),purposes:['operation','execution-grant','consent-preview'],not_before:NOW0-DAY,expires_at:NOW0+10*DAY}],
}));

test('AT148-r3: auto未解決中のadmit冪等再送は記録済みresponseを返す',async()=>{
  const {NOW,KEY,fleetDatabase,fleetEnv,fleetRequest}=await import('./support.js');
  const {digest}=await import('../src/security.js');
  const {FleetRepository}=await import('../fleet/repository.js');
  const {encryptKey,bytes}=await import('../fleet/crypto.js');
  const {createSupportBroker,supportAdminMutation}=await import('../fleet/support/broker.js');
  const {SUPPORT_CONSENT,CAPABILITY_REVISION}=await import('../fleet/support/contracts.js');
  const db=fleetDatabase();db.clock=()=>NOW;
  try{
    for(const m of ['0020_mcs_auto_foundation.sql','0021_mcs_auto_rollout.sql'])db.sqlite.exec(readFileSync(new URL('../fleet/migrations/'+m,import.meta.url),'utf8'));
    const signing=await supportSigning;
    const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-support-realm',
      SUPPORT_SIGNING_KID:'synthetic-support-1',SUPPORT_PRIVATE_KEY:signing.privateKey,SUPPORT_PINNED_KEYS:JSON.stringify(signing.keys)};
    db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);
    db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,10000,100000)');
    const s={tenant:'self',installation:'self',environment:'synthetic'};
    const support={issuer:ISSUER,subject:'synthetic-owner',expiresAt:NOW+10*DAY,csrfExpiresAt:NOW+10*DAY};
    const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};
    db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,?,'synthetic','Synthetic','active',?)").run(identity.device_id,'self',NOW);
    db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES('self',?,?,1,'active',?,?,?,?,?)`)
      .run(identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
    db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,pending_expires_at,consent_revision,realm_epoch)
      VALUES('self',?,'self','synthetic','Synthetic',?,?,?,'active',?,?,?,?,'sdc-consent-v1',?)`)
      .run(crypto.randomUUID(),'f'.repeat(64),NOW,NOW+DAY,crypto.randomUUID(),identity.device_id,identity.key_id,NOW-1,env.REALM_EPOCH);
    const repo=new FleetRepository(db,()=>NOW,{tenant:'self',globalLimits:true}),broker=createSupportBroker(()=>NOW);
    const mutate=(path,body)=>supportAdminMutation('/admin/v1/support/'+path,body,env,s,repo,support,crypto.randomUUID(),NOW);
    const send=async(path,body)=>broker.fetch(await fleetRequest('/v2/support/'+path,body,identity,{now:NOW,host:'support.invalid'}),env);
    const caseId=crypto.randomUUID();
    await mutate('cases/open',{case_id:caseId,device_id:identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'});
    await mutate('cases/consent',{consent_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
    const preview=await send('cases/preview',{schema_version:'sdc.support.v1',preview_id:crypto.randomUUID(),case_id:caseId});
    assert.equal(preview.status,200,JSON.stringify(await preview.clone().json()));
    const pv=JSON.parse(Buffer.from((await preview.json()).preview.payload,'base64url').toString('utf8'));
    const accept={schema_version:'sdc.support.v1',accept_id:crypto.randomUUID(),preview_id:pv.preview_id,consent_binding_hash:pv.consent_binding_hash,local_consent_epoch:pv.local_consent_epoch,local_receipt_id:crypto.randomUUID()};
    assert.equal((await send('cases/accept',accept)).status,200);
    const operationId=crypto.randomUUID();
    const p=await mutate('operations/propose',{operation_id:operationId,case_id:caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'});
    await mutate('operations/approve',{operation_id:operationId,approval_id:crypto.randomUUID(),intent_hash:p.data.intent_hash});
    const payloadHash=db.sqlite.prepare('SELECT payload_hash FROM support_operations WHERE operation_id=?').get(operationId).payload_hash;
    await send('requests/poll',{schema_version:'sdc.support.v1',poll_id:crypto.randomUUID(),case_id:caseId,capability_revision:CAPABILITY_REVISION,local_consent_epoch:1});
    const admit={schema_version:'sdc.support.v1',admission_id:crypto.randomUUID(),operation_id:operationId,payload_hash:payloadHash,receipt_id:crypto.randomUUID(),local_consent_epoch:1,owner_generation:'f'.repeat(32)};
    const first=await send('operations/admit',admit);assert.equal(first.status,200,JSON.stringify(await first.clone().json()));
    const recorded=await first.json();
    // 同deviceに未解決auto operationを置く
    db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
      installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
      VALUES('self',?,?,'hermes-mcs','td','synthetic','st','self','realm-1',?,?,'started',1,1,1,1,1)`)
      .run(identity.device_id,crypto.randomUUID(),'a'.repeat(64),'b'.repeat(64));
    // 同一admit再送: auto未解決でも記録済みresponseを返し、reconciled監査を出さない
    const replay=await send('operations/admit',admit);assert.equal(replay.status,200,JSON.stringify(await replay.clone().json()));
    const strip=v=>{const {request_id,...rest}=v;return rest;};
    assert.deepEqual(strip(await replay.json()),strip(recorded));
    assert.equal(db.sqlite.prepare(`SELECT COUNT(*) c FROM audit_events WHERE action='SUPPORT_RECONCILED'`).get().c,0);
  }finally{db.close();}
});
