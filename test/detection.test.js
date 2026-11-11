import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv, fleetHeartbeat } from './support.js';
import { FleetRepository } from '../fleet/repository.js';
import { scope } from '../fleet/crypto.js';
import { digest } from '../src/security.js';
import { canonicalInventory, INVENTORY_CONSENT } from '../fleet/inventory.js';
import { createDetection } from '../fleet/detection.js';
import { KEV_URL } from '../fleet/intelligence.js';

const COMMIT='a'.repeat(40);
const pkg=(name='synthetic-package',version='1.0.0')=>({ecosystem:'PyPI',name,version,public:true});
async function setup(t,{loaded=COMMIT}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),INVENTORY_ENABLED:'true',INTELLIGENCE_ENABLED:'true'},s=scope(env),repo=new FleetRepository(db,()=>now),device=crypto.randomUUID();
  const heartbeat=overrides=>{
    const value=fleetHeartbeat({installed:{mcs_commit:COMMIT,python_version:'3.14.0',macos_version:'26.0'},
      runtime:{mode:'standalone',mcs_process:'running',loaded_commit:loaded},...overrides});
    db.sqlite.prepare("UPDATE devices SET snapshot=?,last_observed_at=? WHERE device_id=?").run(JSON.stringify(value),now,device);
  };
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic device','active',?)").run(device,now);
  db.sqlite.prepare("INSERT INTO inventory_policies VALUES('self',?,?,?,1,1)").run(device,INVENTORY_CONSENT,JSON.stringify(['synthetic-package','second-package']));
  heartbeat();
  const snapshot=async(extra={})=>{
    const value={schema_version:'sdc.inventory.v1',runtime:{mode:'standalone',python_version:'3.14.0'},complete:true,coverage:'complete',fetched_at:now,
      source_revision:COMMIT,excluded_counts:{not_public:0,direct_source:0,invalid_metadata:0,metadata_error:0,conflicting_distribution:0},collection_failed:false,lock_complete:true,
      packages:[pkg()],lock_discrepancies:[],...extra};
    const hash=await digest(canonicalInventory(value)),id=crypto.randomUUID();
    db.sqlite.prepare("INSERT INTO inventory_snapshots VALUES('self',?,?,?,1,?,?,?,1,?,?)").run(device,id,hash,'{}',value.fetched_at,now,value.complete?'complete':'partial',JSON.stringify({...value,hash}));
    return {id,hash,value};
  };
  await snapshot();
  const findings=()=>db.sqlite.prepare('SELECT finding FROM vulnerability_findings WHERE device_id=? ORDER BY finding_id').all(device).map(r=>JSON.parse(r.finding));
  const statuses=()=>db.sqlite.prepare('SELECT * FROM intelligence_status WHERE device_id=? ORDER BY source').all(device);
  return {db,env,s,repo,device,snapshot,heartbeat,findings,statuses,time:()=>now,advance:ms=>{now+=ms;}};
}

test('R3 intelligence stops before external fetch when the global quota is missing or exhausted',async t=>{
  const x=await setup(t);x.repo.globalLimits=true;let calls=0;
  const detector=createDetection({clock:x.time,fetcher:async()=>{calls++;throw new Error('SYNTHETIC_FETCH_FORBIDDEN');}});
  await detector.refresh(x.env,x.s,x.repo);
  assert.equal(calls,0);assert.equal(x.statuses().length,0);
  x.db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,1,100)');
  x.db.sqlite.prepare('INSERT INTO global_admission_usage VALUES(?,1)').run(new Date(NOW).toISOString().slice(0,10));
  await detector.refresh(x.env,x.s,x.repo);
  assert.equal(calls,0);assert.equal(x.statuses().length,0);
});

test('R3 legacy inventory with private version labels never reaches external intelligence queries',async t=>{
  const x=await setup(t);x.advance(1000);await x.snapshot({packages:[pkg('synthetic-package','1.0.0+SYNTHETIC_CUSTOMER_ID')]});let calls=0;
  const detector=createDetection({clock:x.time,fetcher:async()=>{calls++;throw new Error('SYNTHETIC_FETCH_FORBIDDEN');}});
  const result=await detector.refresh(x.env,x.s,x.repo);
  assert.equal(calls,0);assert.equal(result.unavailable,1);assert.deepEqual(x.findings(),[]);
});

function fakeFeed(x,{onFetch=()=>{},affected=()=>true,failKEV=false}={}) {
  const calls=[];
  return {calls,fetcher:async(url,options)=>{
    const body=options.body?JSON.parse(options.body):null;calls.push({url,body});await onFetch(url,body);
    if(url===KEV_URL) {
      if(failKEV)return new Response('sensitive upstream diagnostic',{status:503});
      const day=new Date(x.time()).toISOString().slice(0,10);
      return Response.json({catalogVersion:'synthetic-1',dateReleased:new Date(x.time()).toISOString(),count:1,vulnerabilities:[{
        cveID:'CVE-2026-10001',vendorProject:'Synthetic',product:'Synthetic',vulnerabilityName:'Synthetic',dateAdded:day,dueDate:day,shortDescription:'Synthetic',requiredAction:'Synthetic',
      }]});
    }
    if(url.endsWith('/querybatch'))return Response.json({results:body.queries.map(q=>affected(q)?{vulns:[{id:q.package.name==='second-package'?'SYNTHETIC-2':'SYNTHETIC-1',modified:new Date(NOW-1000).toISOString()}]}:{})});
    if(url.includes('/vulns/')) {
      const id=url.split('/').at(-1),name=id==='SYNTHETIC-2'?'second-package':'synthetic-package';
      return Response.json({id,modified:new Date(NOW-1000).toISOString(),aliases:['CVE-2026-10001'],details:'<script>https://never-fetch.invalid</script>',
        affected:[{package:{ecosystem:'PyPI',name},versions:['1.0.0']}]});
    }
    throw new Error('SYNTHETIC_UNEXPECTED_FETCH');
  }};
}

test('R2 detection default switches deny every external fetch',async t=>{
  const x=await setup(t),feed=fakeFeed(x),detection=createDetection({fetcher:feed.fetcher,clock:x.time});
  for(const env of [{...x.env,INVENTORY_ENABLED:undefined},{...x.env,INTELLIGENCE_ENABLED:undefined},{...x.env,INTELLIGENCE_ENABLED:'false'}]) {
    assert.equal((await detection.refresh(env,x.s,x.repo)).code,'disabled');
  }
  assert.equal(feed.calls.length,0);assert.equal(x.statuses().length,0);
});

test('R2 detection stores fixed findings and independent source revisions from synthetic inventory',async t=>{
  const x=await setup(t),feed=fakeFeed(x),report=await createDetection({fetcher:feed.fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  assert.equal(report.refreshed,1);const [finding]=x.findings();assert.equal(finding.version_match,'affected');assert.equal(finding.known_exploited,true);
  assert.equal(finding.exposure,'unknown');assert.equal(finding.resolution,'open');assert.ok(!Object.hasOwn(finding,'details'));assert.ok(!Object.hasOwn(finding,'record'));
  assert.deepEqual(x.statuses().map(v=>v.health),['fresh','fresh']);assert.ok(x.statuses().every(v=>v.fetched_at===NOW));
  assert.ok(!JSON.stringify(finding).includes('never-fetch.invalid'));assert.equal(feed.calls.length,3);
});

test('R2 detection refreshes OSV on changed hash or six hours and KEV hourly',async t=>{
  const x=await setup(t),feed=fakeFeed(x),detection=createDetection({fetcher:feed.fetcher,clock:x.time});
  await detection.refresh(x.env,x.s,x.repo);await detection.refresh(x.env,x.s,x.repo);assert.equal(feed.calls.length,3);
  x.advance(3600001);await detection.refresh(x.env,x.s,x.repo);assert.equal(feed.calls.length,4);assert.equal(feed.calls.at(-1).url,KEV_URL);
  x.advance(1);await x.snapshot({packages:[pkg('synthetic-package','2.0.0')]});await detection.refresh(x.env,x.s,x.repo);
  assert.equal(feed.calls.filter(c=>c.url.endsWith('/querybatch')).length,2);assert.equal(feed.calls.filter(c=>c.url===KEV_URL).length,2);
  x.advance(21600001);await detection.refresh(x.env,x.s,x.repo);assert.equal(feed.calls.filter(c=>c.url.endsWith('/querybatch')).length,3);
});

test('R2 detection KEV failure retains prior known exploitation and last successful timestamp',async t=>{
  const x=await setup(t);await createDetection({fetcher:fakeFeed(x).fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  x.advance(3600001);const bad=fakeFeed(x,{failKEV:true});await createDetection({fetcher:bad.fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  assert.equal(x.findings()[0].known_exploited,true);assert.equal(x.findings()[0].kev_health,'unavailable');
  assert.equal(x.statuses().find(v=>v.source==='KEV').fetched_at,NOW);assert.ok(!JSON.stringify(x.findings()).includes('sensitive upstream'));
});

test('R2 detection partial inventory and complete advisory disappearance retain open finding',async t=>{
  const x=await setup(t);await createDetection({fetcher:fakeFeed(x).fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  x.advance(1);await x.snapshot({complete:false,coverage:'unknown',collection_failed:true,packages:[]});
  await createDetection({fetcher:fakeFeed(x,{affected:()=>false}).fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  assert.equal(x.findings()[0].resolution,'open');assert.equal(x.findings()[0].intel_health,'partial');
  x.advance(1);await x.snapshot();await createDetection({fetcher:fakeFeed(x,{affected:()=>false}).fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  assert.equal(x.findings()[0].resolution,'open');assert.equal(x.statuses().find(v=>v.source==='OSV').health,'partial');
});

test('R2 detection loaded current runtime is required before resolving a prior vulnerable version',async t=>{
  for(const loaded of [null,COMMIT]) {
    const x=await setup(t,{loaded});await createDetection({fetcher:fakeFeed(x).fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
    x.advance(1);await x.snapshot({packages:[pkg('synthetic-package','2.0.0'),pkg('second-package')]});
    const feed=fakeFeed(x,{affected:q=>q.package.name==='second-package'});await createDetection({fetcher:feed.fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
    const old=x.findings().find(f=>f.source_id==='SYNTHETIC-1');
    assert.equal(old.resolution,loaded?'fixed_verified':'open');
  }
});

test('R2 detection lock discrepancy is a separate finding and partial collection never resolves it',async t=>{
  const x=await setup(t);x.advance(1);await x.snapshot({lock_discrepancies:[{ecosystem:'PyPI',name:'synthetic-package',installed_version:'1.0.0',locked_version:'2.0.0',kind:'version_mismatch'}]});
  const detection=createDetection({fetcher:fakeFeed(x).fetcher,clock:x.time});await detection.refresh(x.env,x.s,x.repo);
  const lock=x.findings().find(f=>f.source==='INVENTORY');assert.equal(lock.resolution,'open');assert.equal(lock.exposure,'unknown');
  const stored=x.db.sqlite.prepare("SELECT finding_id FROM vulnerability_findings WHERE json_extract(finding,'$.source')='INVENTORY'").get();
  x.db.sqlite.prepare('UPDATE vulnerability_findings SET finding=? WHERE finding_id=?').run(JSON.stringify({...lock,resolution:'accepted_risk'}),stored.finding_id);
  x.advance(1);await x.snapshot({lock_discrepancies:[{ecosystem:'PyPI',name:'synthetic-package',installed_version:'1.0.0',locked_version:'2.0.0',kind:'version_mismatch'}]});
  await detection.refresh(x.env,x.s,x.repo);assert.equal(x.findings().find(f=>f.source==='INVENTORY').resolution,'accepted_risk');
  x.advance(1);await x.snapshot({complete:false,coverage:'unknown',lock_complete:false});await detection.refresh(x.env,x.s,x.repo);
  assert.equal(x.findings().find(f=>f.source==='INVENTORY').resolution,'accepted_risk');
});

test('R2 detection revocation and current public policy epoch win before persisted results',async t=>{
  for(const change of ['device','policy','snapshot']) {
    const x=await setup(t);let changed=false;
    const feed=fakeFeed(x,{onFetch:async()=>{if(changed)return;changed=true;
      if(change==='device')x.db.sqlite.prepare("UPDATE devices SET state='revoked',policy_epoch=policy_epoch+1 WHERE device_id=?").run(x.device);
      if(change==='policy')x.db.sqlite.prepare('UPDATE inventory_policies SET epoch=epoch+1 WHERE device_id=?').run(x.device);
      if(change==='snapshot'){x.advance(1);await x.snapshot({packages:[pkg('synthetic-package','2.0.0')]});}
    }});
    const report=await createDetection({fetcher:feed.fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
    assert.equal(report.conflicts,1);assert.equal(x.findings().length,0);assert.ok(x.statuses().every(v=>v.health==='partial'));
  }
});

test('R2 detection overlapping cron claims are exclusive without waiting on remote fetch',async t=>{
  const x=await setup(t);let unlock,started;
  const ready=new Promise(resolve=>{started=resolve;}),gate=new Promise(resolve=>{unlock=resolve;});
  const feed=fakeFeed(x,{onFetch:async url=>{if(url===KEV_URL){started();await gate;}}}),detection=createDetection({fetcher:feed.fetcher,clock:x.time});
  const first=detection.refresh(x.env,x.s,x.repo);await ready;
  const second=await detection.refresh(x.env,x.s,x.repo);assert.equal(second.processed,0);
  unlock();assert.equal((await first).refreshed,1);assert.equal(feed.calls.length,3);
});

test('R2 detection current inventory result supersedes an older in flight cron',async t=>{
  const x=await setup(t);let changed=false,newReport;
  const feed=fakeFeed(x,{onFetch:async url=>{if(changed||url!==KEV_URL)return;changed=true;x.advance(1);
    await x.snapshot({packages:[pkg('second-package')]});
    newReport=await createDetection({fetcher:fakeFeed(x).fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  }});
  const report=await createDetection({fetcher:feed.fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  assert.equal(newReport.refreshed,1);assert.equal(report.conflicts,1);assert.ok(x.findings().every(f=>f.source_id==='SYNTHETIC-2'));
});

test('R2 detection final storage failure rolls findings and source success back together',async t=>{
  const x=await setup(t);x.db.failSQL=/INSERT INTO vulnerability_findings/;
  const report=await createDetection({fetcher:fakeFeed(x).fetcher,clock:x.time}).refresh(x.env,x.s,x.repo);
  assert.equal(report.unavailable,1);assert.equal(report.code,'partial');assert.equal(x.findings().length,0);
  assert.ok(x.statuses().every(v=>v.health==='partial'&&v.fetched_at===null));
});

test('R2 detection disabled revoked and changed policy snapshots are not sent',async t=>{
  const x=await setup(t),feed=fakeFeed(x),detection=createDetection({fetcher:feed.fetcher,clock:x.time});
  x.db.sqlite.prepare('UPDATE inventory_policies SET enabled=0 WHERE device_id=?').run(x.device);await detection.refresh(x.env,x.s,x.repo);
  x.db.sqlite.prepare('UPDATE inventory_policies SET enabled=1,epoch=2 WHERE device_id=?').run(x.device);await detection.refresh(x.env,x.s,x.repo);
  x.db.sqlite.prepare("UPDATE devices SET state='suspended' WHERE device_id=?").run(x.device);await detection.refresh(x.env,x.s,x.repo);
  assert.equal(feed.calls.length,0);
});

test('R2 detection bounded due selection cannot starve a new device behind recently attempted devices',async t=>{
  const x=await setup(t);x.db.sqlite.exec('DROP INDEX one_active_device_per_installation'); // Synthetic future fleet; per-installation R1 limit remains unchanged.
  for(let index=0;index<11;index++) {
    const device=`00000000-0000-4000-8000-${String(index).padStart(12,'0')}`;
    x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) SELECT tenant_id,?,installation_id,environment,alias,state,created_at FROM devices WHERE device_id=?").run(device,x.device);
    x.db.sqlite.prepare("INSERT INTO inventory_policies SELECT tenant_id,?,consent_revision,public_packages,enabled,epoch FROM inventory_policies WHERE device_id=?").run(device,x.device);
    x.db.sqlite.prepare("INSERT INTO inventory_snapshots SELECT tenant_id,?,snapshot_id,snapshot_hash,page_count,metadata,fetched_at,received_at,policy_epoch,state,snapshot FROM inventory_snapshots WHERE device_id=?").run(device,x.device);
  }
  const feed=fakeFeed(x),detection=createDetection({fetcher:feed.fetcher,clock:x.time});
  assert.equal((await detection.refresh(x.env,x.s,x.repo)).processed,10);
  assert.equal((await detection.refresh(x.env,x.s,x.repo)).processed,2);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM intelligence_status WHERE source='OSV'").get().n,12);
});
