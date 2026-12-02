import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { HttpError } from '../src/security.js';
import { createConsole, configContent } from '../fleet/console.js';
import { readConfigConsole } from '../fleet/support/config-console.js';

const SUPPORT_FLAGS={SUPPORT_ENABLED:'true',SUPPORT_TRANSFER_ENABLED:'true',PROVISION_ENABLED:'true',DIAGNOSTICS_ENABLED:'true'};
const COUNTED=['support_cases','support_transfers','support_operations','support_restart_operations','support_config_operations'];
const uid=n=>`00000000-0000-4000-8000-${String(n).padStart(12,'0')}`;

// Records every statement the overview prepares; `states` substitutes synthetic GROUP BY state rows for one table without inserting full lifecycle records.
async function overview(t,flags={},states={}) {
  const db=fleetDatabase();t.after(()=>db.close());
  const env={...fleetEnv(db),...flags},jwt=await accessFixture(env),seen=[];
  const prepare=db.prepare.bind(db);
  db.prepare=sql=>{
    const table=COUNTED.find(name=>sql.includes(`FROM ${name} WHERE tenant_id=? AND installation_id=? AND environment=? GROUP BY 1`));
    const statement=prepare(sql),bind=statement.bind.bind(statement);
    statement.bind=(...args)=>{seen.push({sql,args,table});const bound=bind(...args);
      if(table&&states[table]){const all=bound.all.bind(bound);bound.all=async()=>{await all();return {results:states[table]};};}
      return bound;};
    return statement;
  };
  const r=await createConsole(()=>NOW,jwt.fetcher).fetch(new Request('https://console.invalid/',{headers:{'cf-access-jwt-assertion':jwt.jwt}}),env);
  assert.equal(r.status,200);return {html:await r.text(),seen};
}

test('UX overview with every optional flag off reads no optional table and hides their navigation',async t=>{
  const {html,seen}=await overview(t);
  for(const text of ['有効な端末','要確認の端末','登録待ち','本日の受付','通信の鮮度','監査の推移','システムの状態','受付量と上限','最近の監査','有効な機能','全体の状態','イベントの流れ','監査イベント（14日）'])assert.ok(html.includes(text),text);
  for(const text of ['開いている案件','支援操作（進行中）','診断バッチ受領','有効な初回設定','支援操作の状態'])assert.ok(!html.includes(text),text);
  assert.ok(!seen.some(s=>/support_|provision_heads|diagnostic_batches/.test(s.sql)),'no optional table is read');
  assert.ok(!html.includes('href="/support"')&&!html.includes('href="/web/observations"'));
  assert.match(html,/<a href="\/" aria-current="page"><svg class="ico"[^>]*>[\s\S]*?<\/svg>概要<\/a>/);
  assert.doesNotMatch(html,/style="|<img|data:/);
});

test('UX overview counts optional tables only under their flags and only for the current tenant',async t=>{
  const {html,seen}=await overview(t,SUPPORT_FLAGS);
  for(const text of ['開いている案件','支援操作（進行中）','支援操作（結果不明・失敗）','診断バッチ受領（7日）','有効な初回設定','R4a 診断','R4b 再起動','R4c-2 設定変更','R4c-1 資料転送'])assert.ok(html.includes(text),text);
  assert.ok(html.includes('href="/support"'));
  const counts=seen.filter(s=>s.table);
  assert.deepEqual([...new Set(counts.map(s=>s.table))].sort(),[...COUNTED].sort());
  // Tenant alone is not a scope: every count binds this tenant, installation and environment.
  for(const s of [...counts,...seen.filter(s=>/FROM (?:provision_heads|diagnostic_batches)/.test(s.sql))]){assert.match(s.sql,/tenant_id=\? AND installation_id=\? AND environment=\?/);assert.deepEqual(s.args.slice(0,3),['self','self','synthetic'],s.sql);}
  assert.match(counts.find(s=>s.table==='support_transfers').sql,/state='available' AND \(deny_reason!='none' OR content_expires_at<=\d+\)/);
  const transfers=await overview(t,{...SUPPORT_FLAGS,SUPPORT_TRANSFER_ENABLED:'false'});
  assert.ok(!transfers.seen.some(s=>s.table==='support_transfers'));assert.ok(!transfers.html.includes('R4c-1 資料転送'));
});

test('UX overview never counts unknown, unrestored, held or closed records as success',async t=>{
  // verified config is applied but not yet restored; 'held' is restored/expired/canceled with the slot still held (writer end unproven).
  const {html,seen}=await overview(t,SUPPORT_FLAGS,{support_config_operations:[{state:'restore_unknown',n:2},{state:'restore_conflict',n:1},{state:'verified',n:4},{state:'held',n:2},{state:'expired',n:3}],support_operations:[{state:'unknown',n:1}],
    support_transfers:[{state:'available',n:1},{state:'closed',n:2}]});
  assert.match(seen.find(s=>s.table==='support_config_operations').sql,/WHEN slot_held=1 AND state IN \('restored','expired','canceled'\) THEN 'held'/);
  assert.match(html,/支援操作（結果不明・失敗）<\/p><a href="\/support"><p class="kpi-value">4</);
  assert.match(html,/支援操作（進行中）<\/p><a href="\/support"><p class="kpi-value">6</);
  assert.ok(html.includes('支援操作 4 件'),'attention entry for unresolved operations');
  assert.match(html,/結果不明・失敗 <strong>3件<\/strong>/);
  assert.match(html,/進行中 <strong>6件<\/strong>/);
  assert.doesNotMatch(html,/完了 <strong>[1-9]/);
  assert.match(html,/取消・期限切れ・拒否 <strong>3件<\/strong>/);
  assert.match(html,/閲覧可能 <strong>1件<\/strong>/);assert.match(html,/取消・期限切れで閲覧不可 <strong>2件<\/strong>/);
});

// A fake D1 that answers the reader's operations query with one stored row and every guard probe with `allowed`.
function fakeRepo(row,allowed=true) {
  const seen=[];
  return {seen,db:{prepare:sql=>({bind:(...args)=>{seen.push({sql,args});return {
    all:async()=>({results:sql.includes('FROM support_config_operations o')?[row]:[]}),
    first:async()=>allowed?{permitted:1}:null,
  };}})}};
}
const S={tenant:'self',installation:'self',environment:'synthetic'},ENV={SUPPORT_ENABLED:'true',REALM_EPOCH:'synthetic-realm'};
const ADMIN={issuer:'https://synthetic.cloudflareaccess.com',subject:'synthetic-owner',expiresAt:NOW+3600000};
const STORED={operation_id:uid(4),config_profile_id:'support-poll',base_revision:7,changes:'[{"key":"poll_interval_seconds","from":60,"to":30}]',effect_expires_at:NOW-1,intent_hash:'a'.repeat(64),approval_hash:null,
  state:'restore_unknown',state_revision:5,slot_held:1,cleanup_requested:1,integrity_hold:1,report_id:null,outcome_hash:null,sequence:null,phase:null,report_state:null};

test('UX config reader keeps known metadata visible while registration is off and offers no excerpt',async()=>{
  const repo=fakeRepo(STORED),v=await readConfigConsole({case_id:uid(1),device_id:uid(2)},ENV,S,repo,ADMIN,NOW);
  assert.deepEqual(Object.keys(v).sort(),['excerpts','registered','view']);
  assert.equal(v.registered,false);assert.deepEqual(v.excerpts,[]);
  assert.deepEqual(v.view.operations[0].operation,{state:'restore_unknown',state_revision:5,slot_held:true,integrity_hold:true,cleanup_requested:true});
  assert.equal(v.view.operations[0].report,null);assert.deepEqual(v.view.operations[0].changes.map(c=>({...c})),[{key:'poll_interval_seconds',from:60,to:30}]);
  assert.ok(!repo.seen.some(s=>/support_transfers/.test(s.sql)),'no excerpt read while unregistered');
  assert.ok(repo.seen.filter(s=>s.sql.includes('FROM support_config_operations o')).every(s=>s.args[0]==='self'&&s.args.includes(uid(1))&&s.args.includes(uid(2))));
  const html=configContent(v,{case_id:uid(1),device_id:uid(2),state:'open',case_epoch:1,expires_at:NOW+1800000},{active:true,local_consent_epoch:1,expires_at:NOW+1800000},{admin:true,operate:true},'',NOW);
  for(const text of ['registered:false','復帰結果不明','自動解除しません','報告は未取得'])assert.ok(html.includes(text),text);
  assert.doesNotMatch(html,/data-configuration="(?:propose|approve)"/);
  // An invalid policy is treated as unregistered for display; the write handlers fail closed on their own.
  const invalid=await readConfigConsole({case_id:uid(1),device_id:uid(2)},{...ENV,SUPPORT_ENABLED:'true',SUPPORT_CONFIG_ENABLED:'true',SUPPORT_CONFIG_POLICY:'{}'},S,fakeRepo(STORED),ADMIN,NOW);
  assert.equal(invalid.registered,false);assert.deepEqual(invalid.excerpts,[]);
});

test('UX config reader re-checks current read authority and never hides a missing schema behind an empty success',async t=>{
  await assert.rejects(readConfigConsole({case_id:uid(1),device_id:uid(2)},ENV,S,fakeRepo(STORED,false),ADMIN,NOW),e=>e instanceof HttpError&&e.status===403);
  await assert.rejects(readConfigConsole({case_id:'x',device_id:uid(2)},ENV,S,fakeRepo(STORED),ADMIN,NOW),e=>e instanceof HttpError&&e.status===400);
  const db=fleetDatabase();t.after(()=>db.close());
  db.sqlite.exec('DROP TABLE support_config_reports;DROP TABLE support_config_integrity_holds;DROP TABLE support_config_operations');
  await assert.rejects(readConfigConsole({case_id:uid(1),device_id:uid(2)},ENV,S,{db},ADMIN,NOW),e=>!(e instanceof HttpError)&&/support_config/.test(e.message));
});

// Structurally valid synthetic policies: these helpers check shape and pins only, so no real key material is involved.
const DAY=86400000,REG={product:'hermes-mcs',config_profile_id:'support-poll',owner_id:'mcs.support-profile',owner_revision:1};
const CONFIG_ENV={...ENV,SUPPORT_CONFIG_ENABLED:'true',SUPPORT_TRANSFER_ENABLED:'true',AUDIENCE:'sdc:synthetic',SUPPORT_HOST:'support.invalid',CONSOLE_HOST:'console.invalid',
  SUPPORT_CONFIG_PINNED_KEYS:JSON.stringify([{kid:'synthetic-config-1',purposes:['config-operation'],spki:'AAAA',not_before:0,expires_at:NOW+DAY}]),SUPPORT_CONFIG_PRIVATE_KEY:'AAAA',SUPPORT_CONFIG_SIGNING_KID:'synthetic-config-1',
  SUPPORT_CONFIG_POLICY:JSON.stringify({schema_version:'sdc.support.config-policy.v1',policy_revision:1,registrations:[{...REG,owner_evidence_sha256:'a'.repeat(64)}],
    device_registrations:[{registration_id:uid(9),...REG,tenant:'self',installation:'self',device_id:uid(2),environment:'synthetic',realm_epoch:ENV.REALM_EPOCH,policy_epoch:1,device_epoch:1,claim_id:uid(7),key_id:uid(8),
      capability_revision:'sdc.support.config-capabilities.v1',device_evidence_sha256:'b'.repeat(64),not_before:0,expires_at:NOW+DAY}]}),
  SUPPORT_TRANSFER_POLICY:JSON.stringify({schema_version:'sdc.support.transfer-policy.v1',policy_revision:1,registrations:[{direction:'device_to_central',data_type:'config_excerpt',payload_schema:'sdc.support.config-excerpt.v1',generator_id:'mcs.support-profile',recipient_id:'csdc.support-case',max_bytes:16384}]}),
  SUPPORT_TRANSFER_PINNED_KEYS:'[{"kid":"synthetic-transfer-1"}]',SUPPORT_TRANSFER_PRIVATE_KEY:'AAAA',SUPPORT_TRANSFER_SIGNING_KID:'synthetic-transfer-1'};
const TRANSFER={transfer_id:uid(5),case_id:uid(1),binding:JSON.stringify({direction:'device_to_central',data_type:'config_excerpt',payload_schema:'sdc.support.config-excerpt.v1'}),object_key:'synthetic',object_version:'v1',sha256:'c'.repeat(64),size:10,put_attempt_id:uid(6),manifest_hash:'d'.repeat(64),content_expires_at:NOW+600000};
const EXCERPT=new TextEncoder().encode(JSON.stringify({schema_version:'sdc.support.config-excerpt.v1',case_id:uid(1),profile_id:'support-poll',base_revision:7,settings:{poll_interval_seconds:60}}));
function excerptRepo({binding={device_epoch:1,key_id:uid(8),claim_id:uid(7),policy_epoch:1},still=[{transfer_id:uid(5)}]}={}) {
  const seen=[];
  return {seen,db:{prepare:sql=>({bind:(...args)=>{seen.push({sql,args});return {
    all:async()=>({results:sql.includes('FROM devices d JOIN device_credentials k')?[binding]:sql.startsWith('SELECT * FROM support_transfers')?[TRANSFER]:sql.startsWith('SELECT transfer_id FROM support_transfers')?still:[]}),
    first:async()=>({permitted:1}),
  };}})}};
}
const read=(repo,readObject=async()=>EXCERPT)=>readConfigConsole({case_id:uid(1),device_id:uid(2)},CONFIG_ENV,S,repo,ADMIN,NOW,{readObject});

test('UX config reader offers a verified excerpt only while it is still open after the R2 read, and only for the current registration',async()=>{
  const ok=await read(excerptRepo());
  assert.equal(ok.registered,true);assert.deepEqual(ok.excerpts,[{excerpt_transfer_id:uid(5),config_profile_id:'support-poll',base_revision:7,from:60,expires_at:TRANSFER.content_expires_at}]);
  // Revoked, denied, expired or re-policied while R2 was read: the post-read recheck no longer returns it.
  const raced=excerptRepo({still:[]}),late=await read(raced);
  assert.deepEqual(late.excerpts,[]);
  const recheck=raced.seen.find(s=>s.sql.startsWith('SELECT transfer_id FROM support_transfers'));
  assert.match(recheck.sql,/state='available' AND deny_reason='none' AND content_expires_at>/);assert.match(recheck.sql,/policy_hash/);assert.equal(recheck.args.at(-1),JSON.stringify([uid(5)]));
  // An unverifiable object is not offered and triggers no recheck.
  const broken=excerptRepo(),none=await read(broken,async()=>{throw new HttpError(409,'SUPPORT_OBJECT_MISMATCH');});
  assert.deepEqual(none.excerpts,[]);assert.ok(!broken.seen.some(s=>s.sql.startsWith('SELECT transfer_id')));
  // A registration bound to an older claim/key/epoch is not the current registration.
  for(const binding of [{device_epoch:1,key_id:uid(8),claim_id:uid(70),policy_epoch:1},{device_epoch:2,key_id:uid(8),claim_id:uid(7),policy_epoch:1},{device_epoch:1,key_id:uid(80),claim_id:uid(7),policy_epoch:1}]) {
    const stale=await read(excerptRepo({binding}));assert.equal(stale.registered,false);assert.deepEqual(stale.excerpts,[]);
  }
});
