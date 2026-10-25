import { HttpError, strictJSON } from '../../src/security.js';
import { canonical } from './contracts.js';
import { all, where, packed, permitted, one, rows, realmGuard, transferDescriptor } from './transfer-state.js';
import { verifyObject, deleteObject, listPrefix, transferObjectPrefix } from './transfer-store.js';

const NOW='(unixepoch()*1000)';
const identity=row=>where('EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND revision=? AND binding=?)',row.tenant_id,row.transfer_id,row.revision,row.binding);
const pendingPuts=`NOT EXISTS(SELECT 1 FROM support_transfer_io i WHERE i.tenant_id=support_transfers.tenant_id
  AND i.transfer_id=support_transfers.transfer_id AND i.kind='put' AND i.state IN ('intent','unknown'))`;
const noReceiver=`NOT EXISTS(SELECT 1 FROM support_transfer_attempts a WHERE a.tenant_id=support_transfers.tenant_id
  AND a.transfer_id=support_transfers.transfer_id AND a.receive_state='active')`;

/** Lifecycle batches deny new work and fence only receivers that have never recorded a PUT intent. */
export function transferRetentionWrites(s,{mode='expire'}={}) {
  if(!['expire','stop','destroy'].includes(mode))throw new HttpError(400,'SUPPORT_INVALID_TRANSFER_CONTRACT');
  const expired=`content_expires_at<=$TIME OR (state!='available' AND (expires_at<=$TIME
    OR (signed_request IS NOT NULL AND json_extract(signed_request,'$.expires_at')<=$TIME)
    OR EXISTS(SELECT 1 FROM support_cases c WHERE c.tenant_id=support_transfers.tenant_id AND c.case_id=support_transfers.case_id AND c.expires_at<=$TIME)))`;
  const changed=`NOT EXISTS(SELECT 1 FROM support_transfer_authority a WHERE a.singleton=1
      AND a.realm_epoch=json_extract(support_transfers.binding,'$.realm_epoch')
      AND a.policy_revision=json_extract(support_transfers.binding,'$.policy_revision') AND a.policy_hash=json_extract(support_transfers.binding,'$.policy_hash'))
    OR NOT EXISTS(SELECT 1 FROM realm_settings r WHERE r.realm_id=1 AND r.initialized=1 AND r.quarantine=0 AND r.realm_epoch=json_extract(support_transfers.binding,'$.realm_epoch'))
    OR (state!='available' AND NOT EXISTS(SELECT 1 FROM support_cases c WHERE c.tenant_id=support_transfers.tenant_id AND c.case_id=support_transfers.case_id
      AND c.state='open' AND c.case_epoch=json_extract(support_transfers.binding,'$.case_epoch')
      AND c.device_epoch=json_extract(support_transfers.binding,'$.device_epoch') AND c.policy_epoch=json_extract(support_transfers.binding,'$.policy_epoch'))) `;
  const denied=mode==='expire'?`(${expired}) OR (${changed})`:'1=1';
  return [
    [`UPDATE support_transfers SET deny_reason=${mode==='expire'?`CASE WHEN ${expired} THEN 'expired' ELSE 'revoked' END`:"'revoked'"},
      content_source=NULL,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND state!='deleted' AND deny_reason='none' AND (${denied}) AND $COMMIT`,[s.tenant]],
    ['UPDATE support_transfers SET content_source=NULL,revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND deny_reason!=\'none\' AND content_source IS NOT NULL AND $COMMIT',[s.tenant]],
    [`UPDATE support_transfer_attempts SET receive_state='stopped',updated_at=$TIME WHERE tenant_id=? AND receive_state='active' AND put_started_at IS NULL
      AND (receive_expires_at<=$TIME OR EXISTS(SELECT 1 FROM support_transfers t WHERE t.tenant_id=support_transfer_attempts.tenant_id AND t.transfer_id=support_transfer_attempts.transfer_id AND t.deny_reason!='none'))
      AND NOT EXISTS(SELECT 1 FROM support_transfer_io i WHERE i.tenant_id=support_transfer_attempts.tenant_id AND i.attempt_id=support_transfer_attempts.attempt_id AND i.kind='put') AND $COMMIT`,[s.tenant]],
    [`DELETE FROM support_transfer_slots WHERE tenant_id=? AND EXISTS(SELECT 1 FROM support_transfer_attempts a
      WHERE a.tenant_id=support_transfer_slots.tenant_id AND a.transfer_id=support_transfer_slots.transfer_id AND a.attempt_id=support_transfer_slots.attempt_id
      AND a.receive_state='stopped' AND a.put_started_at IS NULL AND NOT EXISTS(SELECT 1 FROM support_transfer_io i WHERE i.tenant_id=a.tenant_id AND i.attempt_id=a.attempt_id AND i.kind='put')) AND $COMMIT`,[s.tenant]],
    [`UPDATE support_transfers SET active_attempt_id=NULL,state=CASE WHEN state='receiving' THEN 'prepared' ELSE state END,revision=revision+1,updated_at=$TIME
      WHERE tenant_id=? AND active_attempt_id IS NOT NULL AND EXISTS(SELECT 1 FROM support_transfer_attempts a WHERE a.tenant_id=support_transfers.tenant_id
      AND a.transfer_id=support_transfers.transfer_id AND a.attempt_id=support_transfers.active_attempt_id AND a.receive_state='stopped' AND a.put_started_at IS NULL)
      AND NOT EXISTS(SELECT 1 FROM support_transfer_slots sl WHERE sl.tenant_id=support_transfers.tenant_id AND sl.transfer_id=support_transfers.transfer_id AND sl.attempt_id=support_transfers.active_attempt_id) AND $COMMIT`,[s.tenant]],
  ];
}

// Maintenance admission is separate from heartbeat and content quotas. Every batch still checks the external realm.
async function commit(env,s,repo,code,guard,writes,resource=s.tenant) {
  const g=packed(all(realmGuard(env),guard));
  await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),code,g.sql,g.args,writes,{audit:{action:'SUPPORT_TRANSFER_'+code,resource}});
}
const current=(repo,s,id)=>one(repo,'SELECT * FROM support_transfers WHERE tenant_id=? AND transfer_id=?',[s.tenant,id]);
const update=(s,row,sets,args=[])=>[`UPDATE support_transfers SET ${sets},revision=revision+1,updated_at=$TIME WHERE tenant_id=? AND transfer_id=? AND $COMMIT`,[...args,s.tenant,row.transfer_id]];

async function note(env,s,repo,row,code) {
  await commit(env,s,repo,code,identity(row),[update(s,row,"state=CASE WHEN state='available' THEN state ELSE 'reconciling' END,last_checked_at=$TIME")],row.transfer_id);
}
async function touch(env,s,repo,row,{io=false}={}) {
  await commit(env,s,repo,io?'GC_INSPECT':'GC_CHECK',identity(row),[update(s,row,`${io?'cleanup_started_at=COALESCE(cleanup_started_at,$TIME),':''}last_checked_at=$TIME`)],row.transfer_id);
  return current(repo,s,row.transfer_id);
}
const writersSettled=row=>where(`EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND deny_reason!='none' AND state!='deleted'
  AND ${pendingPuts} AND ${noReceiver} AND (put_attempt_id IS NULL OR EXISTS(SELECT 1 FROM support_transfer_io i
    WHERE i.tenant_id=support_transfers.tenant_id AND i.transfer_id=support_transfers.transfer_id AND i.io_id=support_transfers.put_attempt_id AND i.kind='put' AND i.state IN ('stored','exists','not_sent'))))`,row.tenant_id,row.transfer_id);

/** An exact object proves this PUT committed; an absent GET never resolves an unknown writer. */
async function settlePut(env,s,repo,row,io,proof) {
  if(proof.state!=='match')return row;
  if(row.object_version!==null&&row.object_version!==proof.version||io.object_version!==null&&io.object_version!==proof.version) {
    await note(env,s,repo,row,'GC_VERSION_CONFLICT');return null;
  }
  const unresolved=['intent','unknown'].includes(io.state),guard=all(identity(row),where(`EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=? AND io_id=? AND transfer_id=? AND kind='put' AND state=?)`,s.tenant,io.io_id,row.transfer_id,io.state));
  const writes=[update(s,row,"object_version=COALESCE(object_version,?),state=CASE WHEN state='available' THEN state ELSE 'reconciling' END,last_checked_at=$TIME",[proof.version])];
  if(unresolved)writes.unshift([`UPDATE support_transfer_io SET state='stored',object_version=?,code='PUT_OBJECT_MATCH',ended_at=$TIME WHERE tenant_id=? AND io_id=? AND state IN ('intent','unknown') AND $COMMIT`,[proof.version,s.tenant,io.io_id]]);
  // The attempt identity is immutable; a later owner uses a different attempt and cannot lose its slot here.
  writes.push([`DELETE FROM support_transfer_slots WHERE tenant_id=? AND device_id=? AND transfer_id=? AND attempt_id=?
    AND EXISTS(SELECT 1 FROM support_transfer_attempts a WHERE a.tenant_id=? AND a.transfer_id=? AND a.attempt_id=? AND a.owner_token=? )
    AND EXISTS(SELECT 1 FROM support_transfer_io i WHERE i.tenant_id=? AND i.io_id=? AND i.state IN ('stored','exists')) AND $COMMIT`,
  [s.tenant,row.device_id,row.transfer_id,io.attempt_id,s.tenant,row.transfer_id,io.attempt_id,io.owner_token,s.tenant,io.io_id]]);
  writes.push([`UPDATE support_transfers SET active_attempt_id=NULL WHERE tenant_id=? AND transfer_id=? AND active_attempt_id=? AND $COMMIT`,[s.tenant,row.transfer_id,io.attempt_id]]);
  await commit(env,s,repo,'PUT_RECONCILED',guard,writes,row.transfer_id);
  return current(repo,s,row.transfer_id);
}

async function cleanup(env,s,repo,row,io,proof) {
  const settled=writersSettled(row);
  if(!await permitted(repo,all(realmGuard(env),identity(row),settled)))return;
  if(row.object_key===null) {
    await commit(env,s,repo,'GC_EMPTY',all(identity(row),settled),[update(s,row,"state='deleted',content_source=NULL,active_attempt_id=NULL,last_checked_at=$TIME")],row.transfer_id);return;
  }
  if(!io) {
    // No PUT intent can ever be dispatched after denial. Do not delete a foreign object at this reserved key.
    if(proof.state==='absent_now')await commit(env,s,repo,'GC_NEVER_STORED',all(identity(row),settled,where('NOT EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=? AND transfer_id=? AND kind=\'put\')',s.tenant,row.transfer_id)),
      [update(s,row,"state='deleted',content_source=NULL,active_attempt_id=NULL,last_checked_at=$TIME")],row.transfer_id);
    else await note(env,s,repo,row,proof.state==='unknown'?'GC_OBJECT_UNKNOWN':'GC_UNOWNED_OBJECT');
    return;
  }
  if(proof.state==='mismatch') {await note(env,s,repo,row,'GC_OBJECT_MISMATCH');return;}
  if(proof.state==='unknown') {await note(env,s,repo,row,'GC_OBJECT_UNKNOWN');return;}
  if(proof.state==='match'&&row.object_version!==proof.version) {await note(env,s,repo,row,'GC_VERSION_CONFLICT');return;}
  const deletion=crypto.randomUUID();
  await commit(env,s,repo,'DELETE_INTENT',all(identity(row),settled),[
    ['INSERT INTO support_transfer_io(tenant_id,io_id,transfer_id,attempt_id,kind,state,created_at) SELECT ?,?,?,NULL,\'delete\',\'intent\',$TIME WHERE $COMMIT',[s.tenant,deletion,row.transfer_id]],
    update(s,row,"state='reconciling',cleanup_started_at=COALESCE(cleanup_started_at,$TIME),last_checked_at=$TIME"),
  ],row.transfer_id);
  const result=await deleteObject(env.SUPPORT_ARTIFACTS,row.object_key);
  row=await current(repo,s,row.transfer_id);
  await commit(env,s,repo,result.state==='delete_returned'?'DELETE_RETURNED':'DELETE_UNKNOWN',all(identity(row),settled,where('EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=? AND io_id=? AND kind=\'delete\' AND state=\'intent\')',s.tenant,deletion)),[
    ['UPDATE support_transfer_io SET state=?,code=?,ended_at=$TIME WHERE tenant_id=? AND io_id=? AND state=\'intent\' AND $COMMIT',[result.state,result.state==='delete_returned'?'DELETE_RETURNED':'DELETE_UNKNOWN',s.tenant,deletion]],
    update(s,row,'last_checked_at=$TIME'),
  ],row.transfer_id);
  if(result.state!=='delete_returned')return;
  const absence=await verifyObject(env.SUPPORT_ARTIFACTS,row.object_key,transferDescriptor(row));
  row=await current(repo,s,row.transfer_id);
  // An old unknown DELETE cannot recreate bytes. All PUTs are terminal and this key is permanently closed to new PUTs.
  if(absence.state==='absent_now')await commit(env,s,repo,'GC_DELETED',all(identity(row),settled,where('EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=? AND io_id=? AND kind=\'delete\' AND state=\'delete_returned\')',s.tenant,deletion)),
    [update(s,row,"state='deleted',content_source=NULL,active_attempt_id=NULL,last_checked_at=$TIME")],row.transfer_id);
  else await note(env,s,repo,row,absence.state==='mismatch'?'GC_OBJECT_MISMATCH':'GC_DELETE_UNCONFIRMED');
}

async function reconcileRow(env,s,repo,row) {
  row=await touch(env,s,repo,row);
  let io=await one(repo,`SELECT i.*,a.owner_token FROM support_transfer_io i JOIN support_transfer_attempts a
    ON a.tenant_id=i.tenant_id AND a.attempt_id=i.attempt_id AND a.transfer_id=i.transfer_id WHERE i.tenant_id=? AND i.transfer_id=? AND i.kind='put'`,[s.tenant,row.transfer_id]);
  if(row.object_key===null){if(row.deny_reason!=='none')await cleanup(env,s,repo,row,io,null);return;}
  if(row.deny_reason==='none'&&(!io||!['intent','unknown'].includes(io.state)))return;
  if(row.sha256===null||row.size===null||row.manifest_hash===null) {await note(env,s,repo,row,'GC_MANIFEST_INVALID');return;}
  row=await touch(env,s,repo,row,{io:true});
  const descriptor=transferDescriptor({...row,put_attempt_id:row.put_attempt_id??row.transfer_id});
  const proof=await verifyObject(env.SUPPORT_ARTIFACTS,row.object_key,descriptor);
  if(io?.state==='not_sent'&&proof.state!=='absent_now') {await note(env,s,repo,row,'GC_NOT_SENT_OBJECT');return;}
  if(io&&proof.state==='match') {
    row=await settlePut(env,s,repo,row,io,proof);if(!row)return;
    io=await one(repo,'SELECT * FROM support_transfer_io WHERE tenant_id=? AND io_id=?',[s.tenant,io.io_id]);
  } else if(io&&['intent','unknown'].includes(io.state)) {
    await note(env,s,repo,row,proof.state==='mismatch'?'GC_PUT_MISMATCH':'GC_PUT_UNRESOLVED');return;
  }
  if(row.deny_reason!=='none')await cleanup(env,s,repo,row,io,proof);
}

const cursorGuard=c=>where(`EXISTS(SELECT 1 FROM support_transfer_gc_cursors WHERE prefix=? AND realm_epoch=? AND cursor IS ? AND seen_cursors=? AND complete=? AND updated_at=?)`,c.prefix,c.realm_epoch,c.cursor,c.seen_cursors,c.complete,c.updated_at);
async function cursorNote(env,s,repo,c,code) {
  await commit(env,s,repo,code,cursorGuard(c),[['UPDATE support_transfer_gc_cursors SET updated_at=$TIME WHERE prefix=? AND $COMMIT',[c.prefix]]]);
}
async function scanPrefixes(env,s,repo) {
  // The self system owner maintains this bucket-wide cursor; per-tenant workers never claim another tenant's keys.
  if(s.tenant!=='self')return;
  const epochs=await rows(repo,`SELECT epoch FROM (
    SELECT json_extract(binding,'$.realm_epoch') AS epoch,created_at FROM support_transfers
    UNION ALL SELECT expected_epoch AS epoch,created_at FROM realm_restore_receipts
    UNION ALL SELECT new_epoch AS epoch,created_at FROM realm_restore_receipts) old
    WHERE NOT EXISTS(SELECT 1 FROM support_transfer_gc_cursors c WHERE c.realm_epoch=old.epoch)
    GROUP BY epoch ORDER BY MIN(created_at),epoch LIMIT 4`);
  for(const epoch of new Set([env.REALM_EPOCH,...epochs.map(r=>r.epoch)])) {
    const prefix=await transferObjectPrefix(epoch);
    await commit(env,s,repo,'GC_PREFIX',where('NOT EXISTS(SELECT 1 FROM support_transfer_gc_cursors WHERE prefix=?)',prefix),[
      ["INSERT INTO support_transfer_gc_cursors(prefix,realm_epoch,updated_at) SELECT ?,?,$TIME WHERE $COMMIT",[prefix,epoch]],
    ]).catch(error=>{if(!(error instanceof HttpError&&error.status===409))throw error;});
  }
  const cursors=await rows(repo,`SELECT * FROM support_transfer_gc_cursors WHERE complete=0 OR updated_at<=${NOW}-60000 ORDER BY updated_at,prefix LIMIT 2`);
  for(const c of cursors) {
    try {
      const seen=strictJSON(c.seen_cursors);
      if(!Array.isArray(seen)||seen.some(x=>typeof x!=='string')||new Set(seen).size!==seen.length||seen.length>=256) {await cursorNote(env,s,repo,c,'GC_CURSOR_MANUAL');continue;}
      const page=await listPrefix(env.SUPPORT_ARTIFACTS,c.prefix,c.complete?null:c.cursor);
      if(page.state!=='listed'){await cursorNote(env,s,repo,c,'GC_LIST_UNKNOWN');continue;}
      const history=c.complete?[]:seen,cycle=page.truncated&&history.includes(page.cursor);
      const nextSeen=page.truncated?[...history,page.cursor]:[];
      // A duplicate cursor persists the manual hold; an invalid/foreign page never advances this cursor.
      await commit(env,s,repo,cycle?'GC_CURSOR_CYCLE':'GC_LISTED',cursorGuard(c),[
        [`INSERT INTO support_transfer_orphans(object_key,realm_epoch,first_seen_at,last_checked_at)
          SELECT j.value,?,$TIME,$TIME FROM json_each(?) j WHERE $COMMIT AND NOT EXISTS(SELECT 1 FROM support_transfers t WHERE t.object_key=j.value AND t.state!='deleted')
          ON CONFLICT(object_key) DO UPDATE SET last_checked_at=excluded.last_checked_at WHERE support_transfer_orphans.realm_epoch=excluded.realm_epoch`,[c.realm_epoch,canonical(page.keys)]],
        ['UPDATE support_transfer_gc_cursors SET cursor=?,seen_cursors=?,complete=?,updated_at=$TIME WHERE prefix=? AND $COMMIT',[page.cursor,canonical(nextSeen),Number(!page.truncated),c.prefix]],
      ]);
    } catch(error) {if(!(error instanceof HttpError&&error.status===409))throw error;}
  }
}

/** Only system maintenance calls this entry point. R2 I/O is never admitted through a restored row's old permission. */
export async function reconcileTransfers(env,s,repo) {
  // Disabling new transfers never cancels cleanup of already reserved objects.
  if(!env.SUPPORT_ARTIFACTS)return {code:'transfer_cleanup_disabled',checked:0};
  repo.tenant(s.tenant);
  if(typeof s.installation!=='string'||typeof s.environment!=='string'||s.environment!==env.ENVIRONMENT)throw new HttpError(403,'SCOPE_DENIED');
  if(!await permitted(repo,realmGuard(env)))throw new HttpError(403,'SCOPE_DENIED');
  await commit(env,s,repo,'GC_RETENTION',where('1=1'),transferRetentionWrites(s,{mode:'expire'}));
  const work=await rows(repo,`SELECT * FROM support_transfers WHERE tenant_id=? AND installation_id=? AND environment=? AND state!='deleted'
    AND (state!='available' OR deny_reason!='none' OR content_expires_at<=${NOW}) ORDER BY COALESCE(last_checked_at,created_at),transfer_id LIMIT 20`,[s.tenant,s.installation,s.environment]);
  for(const row of work) {
    try {await reconcileRow(env,s,repo,row);}catch(error) {
      if(error instanceof HttpError&&error.status===409)continue;
      if(error instanceof HttpError&&error.code==='SUPPORT_INVALID_OBJECT') {
        const fresh=await current(repo,s,row.transfer_id);await note(env,s,repo,fresh,'GC_MANIFEST_INVALID');continue;
      }
      throw error;
    }
  }
  await scanPrefixes(env,s,repo);
  return {code:'transfer_cleanup_checked',checked:work.length};
}
