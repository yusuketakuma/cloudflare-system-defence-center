import { HttpError, exactFields, digest } from '../src/security.js';
import { uuid } from './crypto.js';

export const INVENTORY_CONSENT='sdc-public-inventory-v1';
const metadataFields=['runtime','complete','coverage','fetched_at','source_revision','excluded_counts','collection_failed','lock_complete'];
const pageFields=['schema_version','snapshot_id','snapshot_hash','page','page_count','packages','lock_discrepancies',...metadataFields];
const counts=['not_public','direct_source','invalid_metadata','metadata_error','conflicting_distribution'];
const check=(ok,code='INVALID_INVENTORY')=>{if(!ok)throw new HttpError(400,code);};
const integer=v=>Number.isSafeInteger(v)&&v>=0;
const name=v=>typeof v==='string'&&/^[a-z0-9](?:[a-z0-9-]{0,198}[a-z0-9])?$/.test(v)&&!v.includes('--');
const revision=v=>v===null||typeof v==='string'&&/^[0-9a-f]{40}$/.test(v);
export const publicPackageVersion=v=>typeof v==='string'&&v.length<=128&&/^(?:[0-9]{1,8}!)?[0-9]{1,8}(?:\.[0-9]{1,8}){0,7}(?:(?:a|b|rc)[0-9]{1,8})?(?:\.post[0-9]{1,8})?(?:\.dev[0-9]{1,8})?$(?![\s\S])/.test(v);
export function canonicalInventory(value) {
  if(Array.isArray(value))return '['+value.map(canonicalInventory).join(',')+']';
  if(value!==null&&typeof value==='object')return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonicalInventory(value[k])).join(',')+'}';
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
}
const metadata=b=>Object.fromEntries(metadataFields.map(k=>[k,b[k]]));
export function validateInventoryPage(b,allowed,now) {
  exactFields(b,pageFields);check(b.schema_version==='sdc.inventory.page.v1'&&uuid(b.snapshot_id)&&typeof b.snapshot_hash==='string'&&/^[0-9a-f]{64}$/.test(b.snapshot_hash));
  check(Number.isInteger(b.page_count)&&b.page_count>=1&&b.page_count<=32&&Number.isInteger(b.page)&&b.page>=1&&b.page<=b.page_count);
  exactFields(b.runtime,['mode','python_version']);check(['hermes','standalone','unknown'].includes(b.runtime.mode)&&(b.runtime.python_version===null||typeof b.runtime.python_version==='string'&&/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(b.runtime.python_version)));
  check(typeof b.complete==='boolean'&&typeof b.collection_failed==='boolean'&&typeof b.lock_complete==='boolean'&&['complete','unknown'].includes(b.coverage));
  check(integer(b.fetched_at)&&b.fetched_at<=now+300000&&b.fetched_at>=now-86400000&&revision(b.source_revision));
  exactFields(b.excluded_counts,counts);check(counts.every(k=>integer(b.excluded_counts[k])&&b.excluded_counts[k]<=10000));
  check(!b.complete||(b.coverage==='complete'&&!b.collection_failed&&b.runtime.mode!=='unknown'&&b.runtime.python_version!==null&&b.source_revision!==null&&counts.every(k=>b.excluded_counts[k]===0)));
  check(b.coverage!=='complete'||b.complete);
  check(Array.isArray(b.packages)&&Array.isArray(b.lock_discrepancies)&&b.packages.length+b.lock_discrepancies.length<=100);
  for(const p of b.packages){exactFields(p,['ecosystem','name','version','public']);check(p.ecosystem==='PyPI'&&p.public===true&&name(p.name)&&allowed.includes(p.name)&&publicPackageVersion(p.version),'PACKAGE_DENIED');}
  for(const p of b.lock_discrepancies){
    exactFields(p,['ecosystem','name','installed_version','locked_version','kind']);
    check(p.ecosystem==='PyPI'&&name(p.name)&&allowed.includes(p.name)&&[p.installed_version,p.locked_version].every(v=>v===null||publicPackageVersion(v))&&['missing','unlocked','version_mismatch'].includes(p.kind),'PACKAGE_DENIED');
  }
  return b;
}
export function validateInventoryPolicy(b) {
  exactFields(b,['device_id','consent_revision','public_packages','enabled']);
  check(uuid(b.device_id)&&b.consent_revision===INVENTORY_CONSENT&&typeof b.enabled==='boolean');
  check(Array.isArray(b.public_packages)&&b.public_packages.length>=1&&b.public_packages.length<=1000&&b.public_packages.every(name)&&new Set(b.public_packages).size===b.public_packages.length);
  return b;
}
export async function setInventoryPolicy(b,s,repo,admin,id,now) {
  validateInventoryPolicy(b);const packages=JSON.stringify([...b.public_packages].sort());
  await repo.commit(s.tenant,id,now,'saved',"EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND device_id=? AND environment=? AND state='active')",[s.tenant,b.device_id,s.environment],[
    [`INSERT INTO inventory_policies(tenant_id,device_id,consent_revision,public_packages,enabled,epoch) SELECT ?,?,?,?,?,1 WHERE $COMMIT
     ON CONFLICT(tenant_id,device_id) DO UPDATE SET consent_revision=excluded.consent_revision,public_packages=excluded.public_packages,enabled=excluded.enabled,epoch=epoch+1`,[s.tenant,b.device_id,b.consent_revision,packages,b.enabled?1:0]],
    ["UPDATE inventory_snapshots SET state='rejected',snapshot=NULL WHERE tenant_id=? AND device_id=? AND state='receiving' AND $COMMIT",[s.tenant,b.device_id]],
  ],{admin,audit:{action:b.enabled?'INVENTORY_ALLOWED':'INVENTORY_STOPPED',resource:b.device_id}});
  return {status:200,data:{code:'saved'}};
}
const policyGuard="EXISTS(SELECT 1 FROM inventory_policies WHERE tenant_id=? AND device_id=? AND enabled=1 AND epoch=? AND public_packages=?)";
export async function receiveInventory(b,env,s,repo,auth,id,now) {
  if(env.INVENTORY_ENABLED!=='true')throw new HttpError(403,'INVENTORY_DISABLED');
  const policy=await repo.one(s.tenant,'SELECT * FROM inventory_policies WHERE tenant_id=? AND device_id=?',[auth.device]);
  if(!policy?.enabled||policy.consent_revision!==INVENTORY_CONSENT)throw new HttpError(403,'INVENTORY_DENIED');
  validateInventoryPage(b,JSON.parse(policy.public_packages),now);
  auth.allowed="d.state='active' AND c.status='active'";
  const m=canonicalInventory(metadata(b));
  const previous=await repo.one(s.tenant,'SELECT * FROM inventory_snapshots WHERE tenant_id=? AND device_id=? AND snapshot_id=?',[auth.device,b.snapshot_id]);
  const page=await repo.one(s.tenant,'SELECT body_hash FROM inventory_pages WHERE tenant_id=? AND device_id=? AND snapshot_id=? AND page=?',[auth.device,b.snapshot_id,b.page]);
  if(previous&&(previous.snapshot_hash!==b.snapshot_hash||previous.metadata!==m||previous.page_count!==b.page_count||previous.policy_epoch!==policy.epoch)||page&&page.body_hash!==auth.bodyHash)throw new HttpError(409,'INVENTORY_CONFLICT');
  if(previous?.state==='rejected')throw new HttpError(409,'INVENTORY_REJECTED');
  // Reserve 16KiB per unique page; this budget cannot consume heartbeat admission.
  const pageBudget="(SELECT COUNT(*) FROM inventory_pages p JOIN inventory_snapshots v ON p.tenant_id=v.tenant_id AND p.device_id=v.device_id AND p.snapshot_id=v.snapshot_id WHERE p.tenant_id=? AND p.device_id=? AND v.received_at>=CAST(strftime('%s',date($NOW/1000,'unixepoch')) AS INTEGER)*1000)<64";
  const requestResource='inventory:'+auth.device;
  const guard=policyGuard+` AND NOT EXISTS(SELECT 1 FROM inventory_snapshots WHERE tenant_id=? AND device_id=? AND snapshot_id=? AND (snapshot_hash!=? OR metadata!=? OR page_count!=? OR policy_epoch!=? OR state='rejected'))
    AND NOT EXISTS(SELECT 1 FROM inventory_pages WHERE tenant_id=? AND device_id=? AND snapshot_id=? AND page=? AND body_hash!=?)
    AND (EXISTS(SELECT 1 FROM inventory_pages WHERE tenant_id=? AND device_id=? AND snapshot_id=? AND page=?) OR ${pageBudget})
    AND COALESCE((SELECT count FROM admission_usage WHERE tenant_id=? AND resource=? AND bucket=date($NOW/1000,'unixepoch')),0)<256
    AND (EXISTS(SELECT 1 FROM inventory_snapshots WHERE tenant_id=? AND device_id=? AND snapshot_id=?) OR
      ((SELECT COUNT(*) FROM inventory_snapshots WHERE tenant_id=? AND device_id=? AND received_at>$NOW-60000)=0 AND
       (SELECT COUNT(*) FROM inventory_snapshots WHERE tenant_id=? AND device_id=? AND state='receiving' AND policy_epoch=? AND received_at>$NOW-86400000)<4))`;
  await repo.commit(s.tenant,id,now,'stored',guard,[s.tenant,auth.device,policy.epoch,policy.public_packages,s.tenant,auth.device,b.snapshot_id,b.snapshot_hash,m,b.page_count,policy.epoch,s.tenant,auth.device,b.snapshot_id,b.page,auth.bodyHash,s.tenant,auth.device,b.snapshot_id,b.page,s.tenant,auth.device,s.tenant,requestResource,s.tenant,auth.device,b.snapshot_id,s.tenant,auth.device,s.tenant,auth.device,policy.epoch],[
    [`INSERT INTO inventory_snapshots(tenant_id,device_id,snapshot_id,snapshot_hash,page_count,metadata,fetched_at,received_at,policy_epoch,state) SELECT ?,?,?,?,?,?,?,$TIME,?,'receiving' WHERE $COMMIT ON CONFLICT DO NOTHING`,[s.tenant,auth.device,b.snapshot_id,b.snapshot_hash,b.page_count,m,b.fetched_at,policy.epoch]],
    [`INSERT INTO inventory_pages(tenant_id,device_id,snapshot_id,page,body_hash,content) SELECT ?,?,?,?,?,? WHERE $COMMIT ON CONFLICT DO NOTHING`,[s.tenant,auth.device,b.snapshot_id,b.page,auth.bodyHash,JSON.stringify({packages:b.packages,lock_discrepancies:b.lock_discrepancies})]],
    ["INSERT INTO admission_usage(tenant_id,resource,bucket,count) SELECT ?,?,date($TIME/1000,'unixepoch'),1 WHERE $COMMIT ON CONFLICT(tenant_id,resource,bucket) DO UPDATE SET count=count+1",[s.tenant,requestResource]],
  ],{auth,globalOnly:true});
  const row=await repo.one(s.tenant,'SELECT state FROM inventory_snapshots WHERE tenant_id=? AND device_id=? AND snapshot_id=?',[auth.device,b.snapshot_id]);
  if(row.state!=='receiving')return {code:'duplicate',snapshot_id:b.snapshot_id,state:row.state};
  const pages=await repo.rows(s.tenant,'SELECT content FROM inventory_pages WHERE tenant_id=? AND device_id=? AND snapshot_id=? ORDER BY page',[auth.device,b.snapshot_id]);
  if(pages.length!==b.page_count)return {code:'stored',snapshot_id:b.snapshot_id,state:'receiving'};
  const contents=pages.map(p=>JSON.parse(p.content));
  const snapshot={schema_version:'sdc.inventory.v1',...metadata(b),packages:contents.flatMap(p=>p.packages),lock_discrepancies:contents.flatMap(p=>p.lock_discrepancies)};
  const unique=new Set(snapshot.packages.map(p=>p.ecosystem+':'+p.name)).size===snapshot.packages.length;
  const valid=unique&&(!snapshot.complete||snapshot.packages.length>0)&&await digest(canonicalInventory(snapshot))===b.snapshot_hash;
  const state=valid?(snapshot.complete?'complete':'partial'):'rejected';
  const finalId=crypto.randomUUID();
  await repo.commit(s.tenant,finalId,repo.now(),state,policyGuard,[s.tenant,auth.device,policy.epoch,policy.public_packages],[
    ["UPDATE inventory_snapshots SET state=?,snapshot=? WHERE tenant_id=? AND device_id=? AND snapshot_id=? AND state='receiving' AND $COMMIT",[state,valid?JSON.stringify({...snapshot,hash:b.snapshot_hash}):null,s.tenant,auth.device,b.snapshot_id]],
  ],{auth,audit:{action:valid?'INVENTORY_RECEIVED':'INVENTORY_REJECTED',resource:b.snapshot_id}});
  if(!valid)throw new HttpError(409,'INVENTORY_DIGEST_MISMATCH');
  return {code:'accepted',snapshot_id:b.snapshot_id,state};
}
export async function inventoryView(s,repo,device,now) {
  const row=await repo.one(s.tenant,"SELECT snapshot_id,snapshot_hash,snapshot,fetched_at,state FROM inventory_snapshots WHERE tenant_id=? AND device_id=? AND state IN ('complete','partial') ORDER BY fetched_at DESC,received_at DESC,snapshot_id DESC LIMIT 1",[device]);
  const sources=await repo.rows(s.tenant,'SELECT source,fetched_at,health,hash,source_revision,inventory_hash FROM intelligence_status WHERE tenant_id=? AND device_id=?',[device]);
  const findings=await repo.rows(s.tenant,'SELECT finding FROM vulnerability_findings WHERE tenant_id=? AND device_id=? ORDER BY finding_id LIMIT 1000',[device]);
  let snapshot=row?{...JSON.parse(row.snapshot),snapshot_id:row.snapshot_id,health:now-row.fetched_at>86400000?'stale':row.state==='complete'?'fresh':'partial'}:null;
  if(snapshot&&(!Array.isArray(snapshot.packages)||!Array.isArray(snapshot.lock_discrepancies)||
    snapshot.packages.some(p=>!publicPackageVersion(p.version))||snapshot.lock_discrepancies.some(p=>![p.installed_version,p.locked_version].every(v=>v===null||publicPackageVersion(v)))))snapshot=null;
  const views=sources.map(r=>({...r,health:r.fetched_at===null?r.health:now-r.fetched_at>86400000?'stale':r.health}));
  const osv=views.find(r=>r.source==='OSV'),kev=views.find(r=>r.source==='KEV');
  return {snapshot,sources:views,findings:findings.map(r=>{const f=JSON.parse(r.finding);
    let invalidVersion=false;
    for(const key of ['version','installed_version','locked_version'])if(f[key]!==undefined&&f[key]!==null&&!publicPackageVersion(f[key])){f[key]=null;invalidVersion=true;}
    f.applies_to_current_inventory=!!snapshot&&(f.source==='INVENTORY'?f.source_hash===snapshot.hash:osv?.inventory_hash===snapshot.hash);
    if(f.source==='INVENTORY')f.intel_health=!snapshot?'unavailable':snapshot.health==='stale'?'stale':f.applies_to_current_inventory&&snapshot.complete?f.intel_health:'partial';
    else if(!snapshot||!osv)f.intel_health='unavailable';
    else if(snapshot.health==='stale'||osv.health==='stale')f.intel_health='stale';
    else if(snapshot.health!=='fresh'||osv.health!=='fresh')f.intel_health=osv.health==='unavailable'?'unavailable':'partial';
    else if(!f.applies_to_current_inventory)f.intel_health='partial';
    if(invalidVersion)f.intel_health='unavailable';
    f.kev_health=kev?.health??'unavailable';return f;
  })};
}
export async function cleanupInventory(s,repo,{guard=null}={}) {
  repo.tenant(s.tenant);
  if(!guard) {
    if(s.tenant!=='self')throw new HttpError(403,'SCOPE_DENIED');
    guard={sql:'EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=0 AND realm_epoch IS NULL)',args:[]};
  }
  const scope=`EXISTS(SELECT 1 FROM devices d WHERE d.tenant_id=inventory_snapshots.tenant_id AND d.device_id=inventory_snapshots.device_id AND d.installation_id=? AND d.environment=?)`;
  const expired=`state='receiving' AND received_at<=$TIME-86400000 AND ${scope}`;
  // Accepted history belongs to runRetention, which keeps both latest partial and last complete proofs.
  return repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'inventory_cleaned',guard.sql,guard.args,[
    [`INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,result,created_at)
      SELECT tenant_id,lower(hex(randomblob(16))),'system','expiry','INVENTORY_EXPIRED',snapshot_id,'rejected',$TIME FROM inventory_snapshots WHERE tenant_id=? AND ${expired} AND $COMMIT`,[s.tenant,s.installation,s.environment]],
    [`UPDATE inventory_snapshots SET state='rejected',snapshot=NULL WHERE tenant_id=? AND ${expired} AND $COMMIT`,[s.tenant,s.installation,s.environment]],
    [`DELETE FROM inventory_pages WHERE tenant_id=? AND EXISTS(SELECT 1 FROM inventory_snapshots v JOIN devices d ON d.tenant_id=v.tenant_id AND d.device_id=v.device_id
      WHERE v.tenant_id=inventory_pages.tenant_id AND v.device_id=inventory_pages.device_id AND v.snapshot_id=inventory_pages.snapshot_id
      AND d.installation_id=? AND d.environment=? AND v.state='rejected' AND v.received_at<=$TIME-86400000) AND $COMMIT`,[s.tenant,s.installation,s.environment]],
  ]);
}
