import { digest } from '../src/security.js';

// Integrity sweep: 固定hash列をLIMIT付きで再検証し、不一致を監査イベントとして
// 検出経路へ流す。D1上のbytes(静的に固定されたartifact)が対象。
export async function integritySweep(repo,tenant,now,{limit=25}={}) {
  const result={code:'integrity_sweep',checked:0,mismatch:0,skipped:true};
  if(!await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='mcs_auto_publication_assets'").first())return result;
  result.skipped=false;
  const rows=(await repo.db.prepare(`SELECT publication_id,asset_name,object_sha256,size,bytes
    FROM mcs_auto_publication_assets ORDER BY publication_id,asset_name LIMIT ?`).bind(limit).all()).results;
  const mismatches=[];
  for(const row of rows) {
    result.checked++;
    const bytes=row.bytes instanceof Uint8Array?row.bytes:row.bytes instanceof ArrayBuffer?new Uint8Array(row.bytes):new TextEncoder().encode(String(row.bytes));
    const actual=await digest(bytes);
    if(actual!==row.object_sha256||bytes.byteLength!==row.size)
      mismatches.push([`${row.publication_id}/${row.asset_name}`,row.object_sha256,actual]);
  }
  result.mismatch=mismatches.length;
  if(mismatches.length) {
    // 物理削除せず検出のみ: 詳細は監査へ(証跡) + 呼び出し側がscheduler失敗として記録。
    const ins=repo.db.prepare(`INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at)
      VALUES(?,?,'system','integrity_sweep','INTEGRITY_MISMATCH',?,NULL,'failed',?)`);
    for(const [label] of mismatches.slice(0,50))await ins.bind(tenant,crypto.randomUUID(),label,now).run();
  }
  return result;
}
