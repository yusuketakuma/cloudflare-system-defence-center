import { HttpError, digest, exactFields, strictJSON } from '../src/security.js';
import { signatureCodec } from './support/signature-codec.js';
import { canonical } from './support/contracts.js';

const NOW='(unixepoch()*1000)';

// 監査hash chain: entry_hash = sha256(prev_head | canonical(row)) を後追いで
// 付与する。INSERT本体は既存commit経路を変えず、sweepがCASで埋める。
const canonicalRow=row=>[row.tenant_id,row.rid,row.audit_id,row.actor_kind,row.actor_id,row.action,row.resource_id,row.epoch??'',row.result,row.created_at].join('|');

export async function auditChainSweep(repo,tenant,now,{limit=256}={}) {
  if(!await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='audit_chain_state'").first())return {linked:0,skipped:true};
  const head=await repo.db.prepare('SELECT last_seq,head_hash,last_rowid FROM audit_chain_state WHERE tenant_id=?').bind(tenant).first();
  const rows=(await repo.db.prepare(`SELECT rowid AS rid,* FROM audit_events WHERE tenant_id=? AND entry_hash IS NULL AND rowid>? ORDER BY rowid LIMIT ?`)
    .bind(tenant,head?.last_rowid??0,limit).all()).results;
  if(!rows.length)return {linked:0,head:head?.head_hash??null,seq:head?.last_seq??0};
  let seq=head?.last_seq??0,prev=head?.head_hash??'';
  const updates=[];
  for(const row of rows) {prev=await digest(prev+'|'+canonicalRow(row));seq++;updates.push([prev,row.rid]);}
  // 複数writerが同時に走ると鎖が分岐するため、head一致をCAS条件にする。
  const guard=head
    ?'EXISTS(SELECT 1 FROM audit_chain_state WHERE tenant_id=? AND last_rowid=? AND head_hash IS ?)'
    :'NOT EXISTS(SELECT 1 FROM audit_chain_state WHERE tenant_id=?)';
  const guardArgs=head?[tenant,head.last_rowid,head.head_hash]:[tenant];
  const writes=[
    [`INSERT INTO audit_chain_state(tenant_id,last_seq,head_hash,last_rowid,updated_at) SELECT ?,?,?,?,$TIME
      WHERE $COMMIT ON CONFLICT(tenant_id) DO UPDATE SET last_seq=excluded.last_seq,head_hash=excluded.head_hash,last_rowid=excluded.last_rowid,updated_at=$TIME`,
      [tenant,seq,prev,rows.at(-1).rid]],
  ];
  for(const [hash,rid] of updates)
    writes.push([`UPDATE audit_events SET entry_hash=? WHERE tenant_id=? AND rowid=? AND entry_hash IS NULL AND $COMMIT`,[hash,tenant,rid]]);
  try {
    await repo.commit(tenant,crypto.randomUUID(),now,'audit_chained',guard,guardArgs,writes);
  } catch(error) {
    if(error instanceof HttpError&&error.code==='STATE_CONFLICT')return {linked:0,head:head?.head_hash??null,seq:seq- updates.length,conflict:true};
    throw error;
  }
  return {linked:rows.length,head:prev,seq};
}

// 署名digest: 現在のchain headをPS256 envelopeで固定し、保持削除後も
// 「この時点の監査系列がこのhashだった」を独立検証できるようにする。
const codec=signatureCodec({purposes:['audit-digest'],
  typed:async(purpose,payload)=>{
    exactFields(payload,['schema_version','tenant','seq','head_hash','issued_at','expires_at']);
    if(payload.schema_version!=='sdc.audit-digest.v1'||!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(payload.tenant)
      ||!Number.isSafeInteger(payload.seq)||payload.seq<1||!/^[0-9a-f]{64}$/.test(payload.head_hash)
      ||!Number.isSafeInteger(payload.issued_at)||!Number.isSafeInteger(payload.expires_at)||payload.expires_at<=payload.issued_at)throw new HttpError(401,'SUPPORT_SIGNATURE_INVALID');
    return payload;
  },
  expectedFields:()=>{}});

export function auditSigning(env) {
  const pins=env.AUDIT_DIGEST_PINNED_KEYS,privateKey=env.AUDIT_DIGEST_PRIVATE_KEY,kid=env.AUDIT_DIGEST_SIGNING_KID;
  if(typeof pins!=='string'||typeof privateKey!=='string'||typeof kid!=='string')return null;
  let keys;try {keys=strictJSON(pins);}catch {return null;}
  return {kid,privateKey,keys};
}

export async function auditDigestSweep(repo,env,tenant,now,{signing=auditSigning(env)}={}) {
  if(!signing||!await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='audit_digests'").first())return null;
  const head=await repo.db.prepare('SELECT last_seq,head_hash FROM audit_chain_state WHERE tenant_id=?').bind(tenant).first();
  if(!head?.head_hash)return null;
  const digestId=await digest(`${tenant}|${head.head_hash}`);
  if(await repo.db.prepare('SELECT 1 AS present FROM audit_digests WHERE tenant_id=? AND digest_id=?').bind(tenant,digestId).first())return {digest_id:digestId,skipped:true};
  const payload={schema_version:'sdc.audit-digest.v1',tenant,seq:head.last_seq,head_hash:head.head_hash,issued_at:now,expires_at:now+366*86400000};
  const envelope=await codec.sign(payload,{purpose:'audit-digest',kid:signing.kid,privateKey:signing.privateKey,keys:signing.keys,now});
  const guard='EXISTS(SELECT 1 FROM audit_chain_state WHERE tenant_id=? AND head_hash=? AND last_seq=?)';
  try {
    await repo.commit(tenant,crypto.randomUUID(),now,'audit_digest_issued',guard,[tenant,head.head_hash,head.last_seq],[
      [`INSERT INTO audit_digests(tenant_id,digest_id,seq,head_hash,payload,signature,created_at) SELECT ?,?,?,?,?,?,$TIME WHERE $COMMIT`,
        [tenant,digestId,head.last_seq,head.head_hash,JSON.stringify(payload),JSON.stringify(envelope)]],
    ]);
    return {digest_id:digestId,head:head.head_hash};
  } catch(error) {
    if(error instanceof HttpError&&error.code==='STATE_CONFLICT')return {digest_id:digestId,conflict:true};
    throw error;
  }
}

// /audit view 用の検証: chain head・直近digest・未連鎖行数を読む(書き込みなし)。
export async function auditIntegrityView(repo,tenant) {
  const head=await repo.db.prepare('SELECT * FROM audit_chain_state WHERE tenant_id=?').bind(tenant).first();
  const pending=(await repo.db.prepare('SELECT COUNT(*) AS c FROM audit_events WHERE tenant_id=? AND entry_hash IS NULL').bind(tenant).first()).c;
  const latest=await repo.db.prepare('SELECT digest_id,seq,head_hash,payload,signature,created_at FROM audit_digests WHERE tenant_id=? ORDER BY seq DESC,digest_id DESC LIMIT 1').bind(tenant).first();
  return {chain:head?{seq:head.last_seq,head_hash:head.head_hash,updated_at:head.updated_at}:null,pending_unlinked:pending,latest_digest:latest};
}
