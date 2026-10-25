import { digest } from '../src/security.js';
import { INVENTORY_CONSENT, publicPackageVersion } from './inventory.js';
import { createIntelligenceClient, assessAdvisory, intelligenceHealth, normalizeAliases, reconcileFindings } from './intelligence.js';
import { tenantRealmGuard } from './tenancy.js';

const PERIOD = { OSV: 21600000, KEV: 3600000 };
const findingFields = ['source','source_id','source_revision','source_hash','aliases','withdrawn','package','version','commit','version_match','exposure','intel_health','kev_health','known_exploited','resolution','kind','installed_version','locked_version'];
const latest = `(SELECT snapshot_id FROM inventory_snapshots WHERE tenant_id=p.tenant_id AND device_id=p.device_id AND state IN ('complete','partial') AND policy_epoch=p.epoch ORDER BY fetched_at DESC,received_at DESC,snapshot_id DESC LIMIT 1)`;
const enabled = env => env.INVENTORY_ENABLED === 'true' && env.INTELLIGENCE_ENABLED === 'true';
const findingKey = f => JSON.stringify([f.source,f.source_id,f.package?.ecosystem,f.package?.name,f.version??null,f.commit??null]);
const project = finding => Object.fromEntries(findingFields.filter(k => Object.hasOwn(finding,k)).map(k => [k,finding[k]]));

function statusGuard(source, status) {
  if (!status) return { sql: 'NOT EXISTS(SELECT 1 FROM intelligence_status WHERE tenant_id=? AND device_id=? AND source=?)', values: [source] };
  return { sql: `EXISTS(SELECT 1 FROM intelligence_status WHERE tenant_id=? AND device_id=? AND source=? AND attempted_at=?
    AND fetched_at IS ? AND hash IS ? AND source_revision IS ? AND health=? AND inventory_hash IS ?)`,
    values: [source,status.attempted_at,status.fetched_at,status.hash,status.source_revision,status.health,status.inventory_hash] };
}

function currentGuard(s, row, statuses,env) {
  const realm=tenantRealmGuard(env,s);
  let sql = `(${realm.sql}) AND EXISTS(SELECT 1 FROM inventory_policies p JOIN devices d ON d.tenant_id=p.tenant_id AND d.device_id=p.device_id
    JOIN inventory_snapshots i ON i.tenant_id=p.tenant_id AND i.device_id=p.device_id AND i.snapshot_id=${latest}
    WHERE p.tenant_id=? AND p.device_id=? AND p.enabled=1 AND p.consent_revision=? AND p.epoch=? AND p.public_packages=?
    AND d.state='active' AND d.policy_epoch=? AND d.environment=? AND d.installation_id=? AND d.snapshot IS ? AND d.last_observed_at IS ?
    AND i.snapshot_id=? AND i.snapshot_hash=? AND i.policy_epoch=p.epoch)`;
  const args = [...realm.args,s.tenant,row.device_id,INVENTORY_CONSENT,row.epoch,row.public_packages,row.policy_epoch,s.environment,s.installation,row.heartbeat,row.last_observed_at,row.snapshot_id,row.snapshot_hash];
  for (const source of ['OSV','KEV']) {
    const condition = statusGuard(source,statuses[source]); sql += ` AND ${condition.sql}`;
    args.push(s.tenant,row.device_id,...condition.values);
  }
  return { sql,args };
}

function runtimeVerified(row, inventory, now) {
  let heartbeat;
  try { heartbeat = JSON.parse(row.heartbeat); } catch { return false; }
  return inventory.complete === true && !!inventory.source_revision && heartbeat?.runtime?.loaded_commit === inventory.source_revision &&
    heartbeat.runtime.mode === inventory.runtime?.mode && heartbeat.runtime.mode !== 'unknown' && heartbeat.runtime.mcs_process === 'running' &&
    heartbeat.installed?.python_version === inventory.runtime?.python_version && heartbeat.clock_status === 'ok' &&
    Number.isFinite(row.last_observed_at) && row.last_observed_at <= now + 300000 && now - row.last_observed_at <= 900000;
}

function lockFindings(inventory, previous, verified, now) {
  const fresh = intelligenceHealth(inventory,now) === 'fresh', incoming = inventory.lock_discrepancies.map(item => ({
    source:'INVENTORY',source_id:`LOCK_${item.kind.toUpperCase()}:${item.name}`,source_revision:inventory.source_revision,source_hash:inventory.hash,
    aliases:[],withdrawn:null,package:{ecosystem:item.ecosystem,name:item.name},version:item.installed_version,commit:null,
    version_match:'unknown',exposure:'unknown',intel_health:fresh?'fresh':'partial',kev_health:'unavailable',known_exploited:null,resolution:'open',
    kind:item.kind,installed_version:item.installed_version,locked_version:item.locked_version,
  }));
  for(const item of incoming) {
    const old=previous.find(f=>findingKey(f)===findingKey(item));
    if(['accepted_risk','mitigated'].includes(old?.resolution))item.resolution=old.resolution;
  }
  const keys = new Set(incoming.map(findingKey));
  for (const old of previous.filter(f => f.source === 'INVENTORY')) if (!keys.has(findingKey(old))) incoming.push({ ...old,
    ...(inventory.complete && inventory.lock_complete && fresh && verified && old.resolution === 'open' ? { resolution:'fixed_verified' } : {}),
    ...(!inventory.complete || !inventory.lock_complete || !fresh ? { intel_health:'partial' } : {}),
  });
  return incoming;
}

async function queryInventory(client, inventory, clock) {
  const results=[],hashes=[]; let complete=inventory.packages.length>0;
  for (let offset=0;offset<inventory.packages.length;offset+=100) {
    const response=await client.queryOSV(inventory.packages.slice(offset,offset+100).map(p=>({public:true,package:{ecosystem:p.ecosystem,name:p.name},version:p.version})));
    complete &&= response.complete; results.push(...response.results); if(response.hash)hashes.push(response.hash);
  }
  const hash=hashes.length?await digest(JSON.stringify(hashes)):null;
  return {source:'OSV',complete,health:complete?'fresh':hash?'partial':'unavailable',fetched_at:clock(),hash,source_revision:hash?`sha256:${hash}`:null,results};
}

export function createDetection({fetcher=fetch,clock=()=>Date.now()}={}) {
  const client=createIntelligenceClient({fetcher,clock});
  return { async refresh(env,s,repo) {
    const report={code:'complete',processed:0,refreshed:0,conflicts:0,unavailable:0};
    if(!enabled(env))return {...report,code:'disabled'};
    try {
      const realm=tenantRealmGuard(env,s);
      if(!await repo.db.prepare('SELECT 1 AS permitted WHERE '+realm.sql).bind(...realm.args).first())return {...report,code:'quarantined'};
    } catch { return {...report,code:'quarantined'}; }
    let rows;
    try {
      // Only due devices enter the bounded batch; oldest attempts give new devices a turn.
      rows=await repo.rows(s.tenant,`SELECT p.*,d.policy_epoch,d.snapshot AS heartbeat,d.last_observed_at,i.snapshot_id,i.snapshot_hash,i.snapshot
        FROM inventory_policies p JOIN devices d ON d.tenant_id=p.tenant_id AND d.device_id=p.device_id
        JOIN inventory_snapshots i ON i.tenant_id=p.tenant_id AND i.device_id=p.device_id AND i.snapshot_id=${latest}
        WHERE p.tenant_id=? AND p.enabled=1 AND p.consent_revision=? AND d.state='active' AND d.environment=? AND d.installation_id=? AND i.policy_epoch=p.epoch
        AND (NOT EXISTS(SELECT 1 FROM intelligence_status x WHERE x.tenant_id=p.tenant_id AND x.device_id=p.device_id AND x.source='OSV' AND x.inventory_hash=i.snapshot_hash AND x.attempted_at>?)
          OR NOT EXISTS(SELECT 1 FROM intelligence_status x WHERE x.tenant_id=p.tenant_id AND x.device_id=p.device_id AND x.source='KEV' AND x.attempted_at>?))
        ORDER BY COALESCE((SELECT MIN(attempted_at) FROM intelligence_status x WHERE x.tenant_id=p.tenant_id AND x.device_id=p.device_id),0),p.device_id LIMIT 10`,
      [INVENTORY_CONSENT,s.environment,s.installation,clock()-PERIOD.OSV,clock()-PERIOD.KEV]);
    } catch { return {...report,code:'storage_unavailable',unavailable:1}; }
    let kevPromise;
    for(const row of rows) {
      report.processed++;
      try {
        const statuses=Object.fromEntries((await repo.rows(s.tenant,'SELECT * FROM intelligence_status WHERE tenant_id=? AND device_id=?',[row.device_id])).map(status=>[status.source,status]));
        const now=clock(), due=Object.fromEntries(['OSV','KEV'].map(source=>[source,!statuses[source]||now-statuses[source].attempted_at>=PERIOD[source]||source==='OSV'&&statuses[source].inventory_hash!==row.snapshot_hash]));
        if(!due.OSV&&!due.KEV)continue;
        const claimed={...statuses},writes=[];
        for(const source of ['OSV','KEV'])if(due[source]) {
          const old=statuses[source],stamp=Math.max(now,(old?.attempted_at??0)+1);
          claimed[source]={attempted_at:stamp,fetched_at:old?.fetched_at??null,hash:old?.hash??null,source_revision:old?.source_revision??null,health:'partial',inventory_hash:row.snapshot_hash};
          writes.push([`INSERT INTO intelligence_status(tenant_id,device_id,source,attempted_at,fetched_at,hash,source_revision,health,inventory_hash)
            SELECT ?,?,?,?,?,?,?,'partial',? WHERE $COMMIT ON CONFLICT(tenant_id,device_id,source) DO UPDATE SET attempted_at=excluded.attempted_at,health=excluded.health,inventory_hash=excluded.inventory_hash`,
          [s.tenant,row.device_id,source,stamp,claimed[source].fetched_at,claimed[source].hash,claimed[source].source_revision,row.snapshot_hash]]);
        }
        let guard=currentGuard(s,row,statuses,env);
        await repo.commit(s.tenant,crypto.randomUUID(),now,'claimed',guard.sql,guard.args,writes,{globalOnly:true});
        const inventory=JSON.parse(row.snapshot), allowed=JSON.parse(row.public_packages);
        if(!Array.isArray(allowed)||!Array.isArray(inventory.packages)||!Array.isArray(inventory.lock_discrepancies)||
          inventory.packages.some(p=>p.public!==true||!allowed.includes(p.name)||!publicPackageVersion(p.version))||
          inventory.lock_discrepancies.some(p=>!allowed.includes(p.name)||![p.installed_version,p.locked_version].every(v=>v===null||publicPackageVersion(v)))) { report.unavailable++;continue; }
        const oldFindings=(await repo.rows(s.tenant,'SELECT finding FROM vulnerability_findings WHERE tenant_id=? AND device_id=?',[row.device_id])).map(f=>JSON.parse(f.finding));
        const kev=due.KEV?await(kevPromise??=client.fetchKEV()):null;
        const osv=due.OSV?await queryInventory(client,inventory,clock):null;
        const previousOSV=oldFindings.filter(f=>f.source==='OSV'),verified=runtimeVerified(row,inventory,clock());
        let findings=oldFindings;
        if(osv) {
          const incoming=osv.results.flatMap(result=>result.advisories.map(advisory=>{
            const item=assessAdvisory(result.query,advisory,kev,clock());
            if(!result.complete)item.intel_health='partial';
            if(!kev?.complete) {
              const prior=previousOSV.find(f=>f.source_id===item.source_id);
              item.known_exploited=prior?.known_exploited??null;
              item.kev_health=kev?kev.health:intelligenceHealth(statuses.KEV?{...statuses.KEV,complete:statuses.KEV.health==='fresh'}:null,clock());
            }
            return item;
          }));
          const result=reconcileFindings(previousOSV,incoming,{inventory,osv,now:clock(),runtimeVerified:verified});
          findings=[...result.findings,...lockFindings(inventory,oldFindings,verified,clock())];
          if(!result.complete&&osv.complete&&previousOSV.some(f=>f.resolution==='open')&&incoming.length===0)osv.health='partial';
        }
        if(kev) {
          findings=findings.map(f=>f.source!=='OSV'?f:{...f,kev_health:kev.health,...(kev.complete?{
            known_exploited:kev.vulnerabilities.some(v=>normalizeAliases(f.source_id,f.aliases).includes(v.cveID)),
          }:{})});
        }
        if(!enabled(env)) { report.conflicts++;continue; }
        const finalWrites=[];
        for(const [source,response]of [['OSV',osv],['KEV',kev]])if(response) {
          const old=statuses[source];
          finalWrites.push([`UPDATE intelligence_status SET fetched_at=?,hash=?,source_revision=?,health=?,inventory_hash=? WHERE tenant_id=? AND device_id=? AND source=? AND $COMMIT`,
            [response.complete?response.fetched_at:old?.fetched_at??null,response.hash??old?.hash??null,response.source_revision??old?.source_revision??null,response.health,row.snapshot_hash,s.tenant,row.device_id,source]]);
        }
        const projected=findings.map(project);
        for(let offset=0;offset<projected.length;offset+=100) {
          const chunk=await Promise.all(projected.slice(offset,offset+100).map(async finding=>({id:await digest(findingKey(finding)),finding:JSON.stringify(finding),resolved:['fixed_verified','accepted_risk','withdrawn'].includes(finding.resolution)})));
          finalWrites.push([`INSERT INTO vulnerability_findings(tenant_id,device_id,finding_id,finding,updated_at,resolved_at)
            SELECT ?,?,json_extract(value,'$.id'),json_extract(value,'$.finding'),$TIME,CASE WHEN json_extract(value,'$.resolved')=1 THEN $TIME ELSE NULL END FROM json_each(?) WHERE $COMMIT
            ON CONFLICT(tenant_id,device_id,finding_id) DO UPDATE SET finding=excluded.finding,updated_at=excluded.updated_at,resolved_at=CASE WHEN excluded.resolved_at IS NULL THEN NULL ELSE COALESCE(vulnerability_findings.resolved_at,excluded.resolved_at) END`,[s.tenant,row.device_id,JSON.stringify(chunk)]]);
        }
        guard=currentGuard(s,row,claimed,env);
        await repo.commit(s.tenant,crypto.randomUUID(),clock(),'refreshed',guard.sql,guard.args,finalWrites);
        report.refreshed++;
        if(osv?.health==='unavailable'||kev?.health==='unavailable')report.unavailable++;
      } catch(error) { if(error?.status===409)report.conflicts++;else report.unavailable++; }
    }
    return {...report,code:report.unavailable||report.conflicts?'partial':'complete'};
  } };
}
