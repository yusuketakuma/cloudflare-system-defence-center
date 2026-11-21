import { digest, strictJSON } from '../src/security.js';

// KEV finding → 修復rollout案: openかつknown_exploitedのfindingをpackage単位で
// 束ね、影響端末集合と固定版候補をConsoleへ提示する。自動実行はせず、
// 個別のpreview→action承認(既存CAS)を経るoperator判断材料に留める。
export async function kevRemediationProposals(repo,s,{maxDevices=200,limit=50,guard=null}={}) {
  // guard: 呼び出し側の権限スコープ(devices alias d の SQL断片)。未指定はtenant全体(operator scope)。
  const rows=(await repo.db.prepare(`SELECT f.device_id,f.finding_id,f.finding FROM vulnerability_findings f
    JOIN devices d ON d.tenant_id=f.tenant_id AND d.device_id=f.device_id
    WHERE f.tenant_id=? AND f.resolved_at IS NULL${guard?` AND (${guard.sql})`:''} ORDER BY f.device_id,f.finding_id LIMIT 5000`).bind(s.tenant,...(guard?.args??[])).all()).results;
  const groups=new Map();
  for(const row of rows) {
    let f;try {f=strictJSON(row.finding);}catch {continue;}
    if(f.known_exploited!==true||f.resolution!=='open'||typeof f.package?.name!=='string')continue;
    const eco=typeof f.package.ecosystem==='string'?f.package.ecosystem:'';
    const key=`${eco}|${f.package.name}`;
    const g=groups.get(key)??{ecosystem:eco,name:f.package.name,devices:new Map(),findings:new Set(),targets:new Set()};
    if(!g.devices.has(row.device_id))g.devices.set(row.device_id,{installed_version:f.installed_version??f.version??null,locked_version:f.locked_version??null});
    g.findings.add(row.finding_id);
    if(typeof f.locked_version==='string')g.targets.add(f.locked_version);
    groups.set(key,g);
  }
  const proposals=[];
  for(const g of groups.values()) {
    const devices=[...g.devices].map(([device_id,v])=>({device_id,...v})).slice(0,maxDevices);
    proposals.push({proposal_id:await digest(`${s.tenant}|${g.ecosystem}|${g.name}`),ecosystem:g.ecosystem,name:g.name,
      affected_count:g.devices.size,affected_devices:devices,devices_truncated:g.devices.size>devices.length,
      finding_ids:[...g.findings],suggested_target:[...g.targets].sort().at(-1)??null});
  }
  proposals.sort((a,b)=>b.affected_count-a.affected_count||a.name.localeCompare(b.name));
  return proposals.slice(0,limit);
}
