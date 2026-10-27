import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, fleetHeartbeat, accessFixture } from './support.js';
import { createIngest } from '../fleet/ingest.js';
import { createConsole } from '../fleet/console.js';
import { encryptKey, scope } from '../fleet/crypto.js';
import { digest } from '../src/security.js';
import { csrfToken } from '../fleet/access.js';
import { canonicalInventory, validateInventoryPage, cleanupInventory, inventoryView, INVENTORY_CONSENT } from '../fleet/inventory.js';
import { FleetRepository } from '../fleet/repository.js';
import { runRetention } from '../fleet/retention.js';

const item=(name='synthetic-public',version='1.0.0')=>({ecosystem:'PyPI',name,version,public:true});
function snapshot(extra={}) {return {schema_version:'sdc.inventory.v1',runtime:{mode:'hermes',python_version:'3.14.0'},packages:[item()],complete:true,coverage:'complete',fetched_at:NOW,source_revision:'a'.repeat(40),excluded_counts:{not_public:0,direct_source:0,invalid_metadata:0,metadata_error:0,conflicting_distribution:0},collection_failed:false,lock_complete:false,lock_discrepancies:[],...extra};}
async function page(s=snapshot(),extra={}) {const {schema_version,...meta}=s;return {...meta,schema_version:'sdc.inventory.page.v1',snapshot_id:crypto.randomUUID(),snapshot_hash:await digest(canonicalInventory(s)),page:1,page_count:1,...extra};}
async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());const env={...fleetEnv(db),INVENTORY_ENABLED:'true'};
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic','active',?)").run(identity.device_id,NOW);
  db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at) VALUES('self',?,?,1,'active',?,'synthetic-1',?,?)").run(identity.device_id,identity.key_id,await encryptKey(env,scope(env),identity.device_id,identity.key_id,KEY),await digest(KEY),NOW);
  db.sqlite.prepare("INSERT INTO inventory_policies VALUES('self',?,?,?,1,1)").run(identity.device_id,INVENTORY_CONSENT,JSON.stringify(['synthetic-public','second-public']));
  const ingest=createIngest(()=>NOW),jwt=await accessFixture(env),console=createConsole(()=>NOW,jwt.fetcher);
  const send=async(b,options={})=>ingest.fetch(await fleetRequest('/v2/inventory/pages',b,identity,options),env);
  return {db,env,identity,send,console,jwt};
}

test('R2 inventory confirms whole digest and immutable retransmission without changing heartbeat',async t=>{
  const x=await setup(t),b=await page();
  let r=await x.send(b);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));assert.equal((await r.json()).state,'complete');
  r=await x.send(b);assert.equal(r.status,200);assert.equal((await r.json()).code,'duplicate');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_snapshots').get().n,1);
  assert.equal(x.db.sqlite.prepare('SELECT highest_sequence FROM devices').get().highest_sequence,0);
  assert.equal((await x.send({...b,packages:[item('synthetic-public','2.0.0')]})).status,409);
});

test('R2 pages remain unavailable until the complete ordered snapshot matches hash',async t=>{
  const x=await setup(t),s=snapshot({packages:[item(),item('second-public')]}),a=await page(s,{packages:[item()],page_count:2}),b={...a,page:2,packages:[item('second-public')]};
  assert.equal((await x.send(b)).status,200);assert.equal(x.db.sqlite.prepare('SELECT state,snapshot FROM inventory_snapshots').get().snapshot,null);
  assert.equal((await (await x.send(a)).json()).state,'complete');
  assert.equal(JSON.parse(x.db.sqlite.prepare('SELECT snapshot FROM inventory_snapshots').get().snapshot).packages.length,2);
});

test('R2 invalid whole digest and duplicate package pages cannot become current',async t=>{
  const x=await setup(t),b=await page(snapshot(),{snapshot_hash:'0'.repeat(64)});
  assert.equal((await x.send(b)).status,409);assert.equal(x.db.sqlite.prepare('SELECT state FROM inventory_snapshots').get().state,'rejected');
  assert.equal(x.db.sqlite.prepare('SELECT snapshot FROM inventory_snapshots').get().snapshot,null);
  assert.equal((await x.send(b)).status,409);
});

test('R2 rejects unknown fields private packages unsafe versions and false complete assertions',async t=>{
  const x=await setup(t),b=await page();
  for(const body of [{...b,path:'/synthetic/private'},{...b,packages:[item('private-package')]},{...b,packages:[{...item(),direct_url:'file:///synthetic'}]},{...b,packages:[item('synthetic-public','https://invalid')]},{...b,runtime:{...b.runtime,path:'/synthetic'}},{...b,source_revision:null},{...b,excluded_counts:{...b.excluded_counts,not_public:1}},{...b,page_count:33},{...b,fetched_at:NOW+300001}])assert.equal((await x.send(body)).status,400);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_pages').get().n,0);
});

test('R2 current device permission and inventory policy are rechecked inside admission CAS',async t=>{
  const x=await setup(t),b=await page();
  x.db.beforeBatch=async()=>x.db.sqlite.exec('UPDATE inventory_policies SET enabled=0,epoch=epoch+1');
  assert.equal((await x.send(b)).status,409);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_pages').get().n,0);
});

test('R2 revocation after verification denies inventory and disabling the feature performs no write',async t=>{
  const x=await setup(t),b=await page();x.env.INVENTORY_ENABLED='false';assert.equal((await x.send(b)).status,403);
  x.env.INVENTORY_ENABLED='true';x.db.beforeBatch=async()=>x.db.sqlite.exec("UPDATE devices SET state='revoked',policy_epoch=policy_epoch+1");
  assert.equal((await x.send(b)).status,403);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_pages').get().n,0);
});

test('R2 revocation between staged pages and final digest confirmation leaves no usable snapshot',async t=>{
  const x=await setup(t),b=await page();
  x.db.afterCommit=async()=>x.db.sqlite.exec("UPDATE devices SET state='revoked',policy_epoch=policy_epoch+1");
  assert.equal((await x.send(b)).status,403);
  assert.equal(x.db.sqlite.prepare('SELECT state,snapshot FROM inventory_snapshots').get().state,'receiving');
  assert.equal(x.db.sqlite.prepare('SELECT state,snapshot FROM inventory_snapshots').get().snapshot,null);
});

test('R2 page budget exhaustion preserves heartbeat admission',async t=>{
  const x=await setup(t);
  for(let group=0;group<2;group++){
    const id=crypto.randomUUID();x.db.sqlite.prepare("INSERT INTO inventory_snapshots VALUES('self',?,?,?,32,'{}',?,?,1,'complete','{}')").run(x.identity.device_id,id,'b'.repeat(64),NOW,NOW);
    for(let i=1;i<=32;i++)x.db.sqlite.prepare("INSERT INTO inventory_pages VALUES('self',?,?,?,?,?)").run(x.identity.device_id,id,i,'b'.repeat(64),'{}');
  }
  assert.equal((await x.send(await page())).status,409);
  const ingest=createIngest(()=>NOW);
  assert.equal((await ingest.fetch(await fleetRequest('/v2/heartbeats',fleetHeartbeat(),x.identity),x.env)).status,200);
});

test('R2 duplicate request quota counts retries while preserving heartbeat admission',async t=>{
  const x=await setup(t),b=await page();assert.equal((await x.send(b)).status,200);assert.equal((await x.send(b)).status,200);
  const resource='inventory:'+x.identity.device_id;
  assert.equal(x.db.sqlite.prepare('SELECT count FROM admission_usage WHERE resource=?').get(resource).count,2);
  x.db.sqlite.prepare('UPDATE admission_usage SET count=256 WHERE resource=?').run(resource);
  assert.equal((await x.send(b)).status,409);
  assert.equal((await createIngest(()=>NOW).fetch(await fleetRequest('/v2/heartbeats',fleetHeartbeat(),x.identity),x.env)).status,200);
});

test('R2 expired receiving reservations do not permanently consume the admission slots',async t=>{
  const x=await setup(t);
  for(let i=0;i<4;i++)x.db.sqlite.prepare("INSERT INTO inventory_snapshots VALUES('self',?,?,?,2,'{}',?,?,1,'receiving',NULL)").run(x.identity.device_id,crypto.randomUUID(),'b'.repeat(64),NOW-86400001,NOW-86400001);
  assert.equal((await (await x.send(await page())).json()).state,'complete');
  await cleanupInventory(scope(x.env),new FleetRepository(x.db,()=>NOW));
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM inventory_snapshots WHERE state='receiving'").get().n,0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='INVENTORY_EXPIRED'").get().n,4);
});

test('R2 a new inventory cannot make the previous fixed finding a fresh assessment of its current version',async t=>{
  const x=await setup(t),a=await page();assert.equal((await x.send(a)).status,200);
  x.db.sqlite.prepare("INSERT INTO intelligence_status VALUES('self',?,'OSV',?,?,?,'synthetic-revision','fresh',?)").run(x.identity.device_id,NOW,NOW,'b'.repeat(64),a.snapshot_hash);
  x.db.sqlite.prepare("INSERT INTO vulnerability_findings(tenant_id,device_id,finding_id,finding,updated_at) VALUES('self',?,?,?,?)").run(x.identity.device_id,'synthetic',JSON.stringify({source:'OSV',source_id:'SYNTHETIC-1',version:'1.0.0',intel_health:'fresh',resolution:'fixed_verified'}),NOW);
  x.db.clock=()=>NOW+61000;
  const b=await page(snapshot({fetched_at:NOW+61000,packages:[item('synthetic-public','2.0.0')]}));assert.equal((await x.send(b)).status,200);
  const view=await inventoryView(scope(x.env),new FleetRepository(x.db,()=>NOW+61000),x.identity.device_id,NOW+61000);
  assert.equal(view.findings[0].applies_to_current_inventory,false);assert.equal(view.findings[0].intel_health,'partial');assert.equal(view.findings[0].resolution,'fixed_verified');
});

test('R2 a failed atomic save rolls back pages and a lost final ACK converges',async t=>{
  const x=await setup(t),b=await page();x.db.failSQL=/INSERT INTO inventory_pages/;
  assert.equal((await x.send(b)).status,503);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_snapshots').get().n,0);
  x.db.afterCommit=async()=>{throw new Error('SYNTHETIC_ACK_LOSS');};
  assert.equal((await x.send(b)).status,503);
  assert.equal((await (await x.send(b)).json()).state,'complete');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_pages').get().n,1);
});

test('R2 Console scopes access and escapes finding data while showing partial and stale separately',async t=>{
  const x=await setup(t),b=await page(snapshot({complete:false,coverage:'unknown',excluded_counts:{not_public:1,direct_source:0,invalid_metadata:0,metadata_error:0,conflicting_distribution:0}}));
  assert.equal((await x.send(b)).status,200);
  x.db.sqlite.prepare("INSERT INTO vulnerability_findings(tenant_id,device_id,finding_id,finding,updated_at) VALUES('self',?,?,?,?)").run(x.identity.device_id,'synthetic',JSON.stringify({source_id:'<script>untrusted</script>',aliases:['cve-2026-12345','<script>bad</script>'],package:{name:'synthetic-public'},version_match:'candidate',exposure:'unknown',intel_health:'partial',known_exploited:false,resolution:'open'}),NOW);
  const get=id=>x.console.fetch(new Request('https://console.invalid/devices/'+id+'/inventory',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env);
  let r=await get(x.identity.device_id);assert.equal(r.status,200);const html=await r.text();assert.ok(html.includes('&lt;script&gt;untrusted&lt;/script&gt;'));assert.ok(html.includes('partial'));assert.ok(html.includes('unknown'));assert.ok(!html.includes('<script>untrusted'));assert.ok(html.includes('CVE-2026-12345'));assert.ok(!html.includes('<script>bad</script>'));assert.ok(html.includes('不明（情報源: unavailable）'));assert.ok(!html.includes('当該カタログに記載なし'));
  x.db.sqlite.prepare("INSERT INTO intelligence_status VALUES('self',?,'KEV',?,?,?,'synthetic-revision','fresh',NULL)").run(x.identity.device_id,NOW,NOW,'b'.repeat(64));
  const update=known=>x.db.sqlite.prepare("UPDATE vulnerability_findings SET finding=? WHERE finding_id='synthetic'").run(JSON.stringify({source:'OSV',source_id:'cve-2026-99999',aliases:[],known_exploited:known,resolution:'open'}));
  update(true);let fresh=await(await get(x.identity.device_id)).text();assert.ok(fresh.includes('CVE-2026-99999'));assert.ok(fresh.includes('>あり</td>'));
  update(false);fresh=await(await get(x.identity.device_id)).text();assert.ok(fresh.includes('当該カタログに記載なし'));
  assert.equal((await get(crypto.randomUUID())).status,403);
  assert.equal((await x.console.fetch(new Request('https://console.invalid/devices/'+x.identity.device_id+'/inventory'),x.env)).status,401);
});

test('R2 policy changes require current owner JWT CSRF and exact public allowlist',async t=>{
  const x=await setup(t),identity={issuer:x.env.ACCESS_ISSUER,subject:'synthetic-owner'},csrf=await csrfToken(x.env,identity,NOW);
  const post=b=>x.console.fetch(new Request('https://console.invalid/admin/v1/inventory/policy',{method:'POST',headers:{'content-type':'application/json','cf-access-jwt-assertion':x.jwt.jwt,origin:'https://console.invalid'},body:JSON.stringify(b)}),x.env);
  const body={device_id:x.identity.device_id,consent_revision:INVENTORY_CONSENT,public_packages:['synthetic-public'],enabled:false};
  x.db.sqlite.prepare("INSERT INTO inventory_snapshots VALUES('self',?,?,?,2,'{}',?,?,1,'receiving',NULL)").run(x.identity.device_id,crypto.randomUUID(),'b'.repeat(64),NOW,NOW);
  assert.equal((await post(body)).status,403);assert.equal((await post({...body,csrf})).status,200);assert.equal(x.db.sqlite.prepare('SELECT enabled FROM inventory_policies').get().enabled,0);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM inventory_snapshots').get().state,'rejected');
  assert.equal((await post({...body,csrf,public_packages:['file:///synthetic']})).status,400);
});

test('R2 canonical JSON agrees with the fixed Python ASCII sorted vector',async()=>{
  const {readFileSync}=await import('node:fs');
  const v=JSON.parse(readFileSync(new URL('../contracts/fleet/inventory-vector.json',import.meta.url),'utf8'));
  assert.equal(canonicalInventory(v.snapshot),v.canonical);assert.equal(await digest(v.canonical),v.hash);
  const b=await page(v.snapshot);validateInventoryPage(b,['synthetic-public'],v.snapshot.fetched_at);
});

test('R2 inventory schema and runtime agree on canonical package and lock names',async()=>{
  const {readFileSync}=await import('node:fs');
  const schema=JSON.parse(readFileSync(new URL('../contracts/fleet/inventory.schema.json',import.meta.url),'utf8'));
  for(const field of ['packages','lock_discrepancies']) {
    const rule=new RegExp(schema.properties[field].items.properties.name.pattern);
    for(const [name,valid]of [['a',true],['synthetic-public',true],['a1-b2',true],['a'.repeat(200),true],['a--b',false],['-a',false],['a-',false],['A',false],['a_b',false],['a.b',false],['a'.repeat(201),false]]) {
      assert.equal(rule.test(name),valid,`${field}: ${name}`);
      const entry=field==='packages'?item(name):{ecosystem:'PyPI',name,installed_version:'1.0.0',locked_version:'2.0.0',kind:'version_mismatch'};
      const body=await page(snapshot({[field]:[entry]}));
      if(valid)validateInventoryPage(body,['synthetic-public',name],NOW);
      else assert.throws(()=>validateInventoryPage(body,['synthetic-public',name],NOW));
    }
  }
});

test('R3 public inventory rejects local and private version labels before storing either package or lock data',async t=>{
  const x=await setup(t),{readFileSync}=await import('node:fs');
  const vector=JSON.parse(readFileSync(new URL('../contracts/fleet/inventory-versions.json',import.meta.url),'utf8'));
  for(const value of vector.accepted)validateInventoryPage(await page(snapshot({packages:[item('synthetic-public',value)]})),['synthetic-public'],NOW);
  for(const value of vector.rejected) {
    const pkg=await page(snapshot({packages:[item('synthetic-public',value)]}));
    assert.throws(()=>validateInventoryPage(pkg,['synthetic-public'],NOW));
    assert.equal((await x.send(pkg)).status,400);
    const lock=await page(snapshot({lock_discrepancies:[{ecosystem:'PyPI',name:'synthetic-public',installed_version:'1.0.0',locked_version:value,kind:'version_mismatch'}]}));
    assert.equal((await x.send(lock)).status,400);
  }
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_pages').get().n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_snapshots').get().n,0);
});

test('R3 legacy private version labels cannot escape through inventory views or export projections',async t=>{
  const x=await setup(t),unsafe=snapshot({packages:[item('synthetic-public','1.0.0+SYNTHETIC_CUSTOMER_ID')]}),content=JSON.stringify(unsafe);
  x.db.sqlite.prepare("INSERT INTO inventory_snapshots VALUES('self',?,?,?,1,'{}',?,?,2,'complete',?)").run(x.identity.device_id,crypto.randomUUID(),'b'.repeat(64),NOW,NOW,content);
  x.db.sqlite.prepare("INSERT INTO vulnerability_findings(tenant_id,device_id,finding_id,finding,updated_at) VALUES('self',?,?,?,?)").run(x.identity.device_id,'synthetic',JSON.stringify({source:'OSV',source_id:'SYNTHETIC_PUBLIC',version:'1.0.0+SYNTHETIC_CUSTOMER_ID',resolution:'open',intel_health:'fresh'}),NOW);
  const value=await inventoryView(scope(x.env),new FleetRepository(x.db,()=>NOW),x.identity.device_id,NOW);
  assert.equal(value.snapshot,null);assert.equal(value.findings[0].version,null);assert.equal(value.findings[0].intel_health,'unavailable');
  assert.ok(!JSON.stringify(value).includes('SYNTHETIC_CUSTOMER_ID'));
  assert.equal(x.db.sqlite.prepare('SELECT snapshot FROM inventory_snapshots').get().snapshot,content);
});

test('R2 cleanup expires abandoned pages while retaining the latest snapshot beyond history retention',async t=>{
  const x=await setup(t),old=crypto.randomUUID(),pending=crypto.randomUUID(),past=NOW-31*86400000;
  const insert=(id,state)=>x.db.sqlite.prepare("INSERT INTO inventory_snapshots VALUES('self',?,?,?,1,'{}',?,?,1,?,?)").run(x.identity.device_id,id,'b'.repeat(64),past,past,state,state==='complete'?'{}':null);
  insert(old,'complete');insert(pending,'receiving');
  for(const id of [old,pending])x.db.sqlite.prepare("INSERT INTO inventory_pages VALUES('self',?,?,1,?,'{}')").run(x.identity.device_id,id,'b'.repeat(64));
  await cleanupInventory(scope(x.env),new FleetRepository(x.db,()=>NOW));
  await runRetention(x.env,scope(x.env),new FleetRepository(x.db,()=>NOW));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_snapshots').get().n,1);
  assert.equal(x.db.sqlite.prepare('SELECT snapshot_id FROM inventory_snapshots').get().snapshot_id,old);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM inventory_pages').get().n,1);
});
