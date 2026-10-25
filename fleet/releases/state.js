import { strictJSON } from '../../src/security.js';
import { CLOCK, where, all } from '../diagnostics/shared.js';
import { RELEASE_EXPECTED_FIELDS } from './contracts.js';

// R5a central storage: verified copies only. Device T/R/H/I/F/J stay in the product owner's journal.
const S=RELEASE_EXPECTED_FIELDS,cols=S.join(','),eq=(alias='')=>S.map(k=>`${alias}${k}=?`).join(' AND ');
const args=scope=>S.map(k=>scope[k]);

export async function readCurrent(db,scope) {
  const row=await db.prepare(`SELECT c.root_version,c.trust_digest,c.metadata_epoch,v.trust FROM release_trust_current c JOIN release_trust_versions v
    ON v.product=c.product AND v.trust_domain=c.trust_domain AND v.environment=c.environment AND v.stream_id=c.stream_id AND v.root_version=c.root_version
    WHERE ${eq('c.')}`).bind(...args(scope)).first();
  return row&&{root_version:row.root_version,trust_digest:row.trust_digest,metadata_epoch:row.metadata_epoch,trust:strictJSON(row.trust)};
}
export const readVersion=(db,scope,version)=>db.prepare(`SELECT root_version,trust_digest,proof FROM release_trust_versions WHERE ${eq()} AND root_version=?`).bind(...args(scope),version).first();
export const readBinding=(db,scope,seq)=>db.prepare(`SELECT release_id FROM release_bindings WHERE ${eq()} AND code_seq=?`).bind(...args(scope),seq).first();
export const readAttestation=(db,manifest,trust)=>db.prepare('SELECT manifest_digest FROM release_attestations WHERE manifest_digest=? AND trust_digest=?').bind(manifest,trust).first();
export async function summary(db,scope) {
  const bindings=await db.prepare(`SELECT code_seq,release_id,metadata_epoch,created_at FROM release_bindings WHERE ${eq()} ORDER BY code_seq DESC LIMIT 10`).bind(...args(scope)).all();
  const count=await db.prepare(`SELECT COUNT(*) AS n FROM release_bindings WHERE ${eq()}`).bind(...args(scope)).first();
  return {binding_count:count.n,bindings:bindings.results};
}

/** The head the caller read, or its absence: the CAS that every adopt, replay and device read commits against. */
export const currentIs=(scope,head)=>head
  ?where(`EXISTS(SELECT 1 FROM release_trust_current WHERE ${eq()} AND root_version=? AND trust_digest=?)`,...args(scope),head.root_version,head.trust_digest)
  :where(`NOT EXISTS(SELECT 1 FROM release_trust_current WHERE ${eq()})`,...args(scope));
// $NOW is whole seconds (up to 999 ms behind real time), so a deadline needs one extra second of margin.
export const freshUntil=(expires,notBefore,skew)=>where(`${CLOCK}+1000<=? AND ?<=${CLOCK}+?`,expires,notBefore,skew);

/** Each verified step as one INSERT then one +1 head move, in chain order, inside the caller's batch. */
export function trustSteps(scope,steps,current) {
  const writes=[];let head=current;
  for(const s of steps) {
    const t=s.value;
    writes.push([`INSERT INTO release_trust_versions(${cols},root_version,trust_digest,previous_trust_digest,metadata_epoch,not_before,expires_at,trust,proof,created_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,$TIME WHERE $COMMIT`,[...args(scope),t.root_version,s.digest,t.previous_trust_digest,t.metadata_epoch,t.not_before,t.expires_at,s.trust,s.proof]]);
    writes.push(head
      ?[`UPDATE release_trust_current SET root_version=?,trust_digest=?,metadata_epoch=?,updated_at=$TIME WHERE ${eq()} AND root_version=? AND $COMMIT`,[t.root_version,s.digest,t.metadata_epoch,...args(scope),head.root_version]]
      :[`INSERT INTO release_trust_current(${cols},root_version,trust_digest,metadata_epoch,updated_at) SELECT ?,?,?,?,?,?,?,$TIME WHERE $COMMIT`,[...args(scope),t.root_version,s.digest,t.metadata_epoch]]);
    head={root_version:t.root_version,trust_digest:s.digest};
  }
  return writes;
}
export function attestationWrites(scope,a) {
  return [
    [`INSERT INTO release_bindings(${cols},code_seq,release_id,metadata_epoch,created_at) SELECT ?,?,?,?,?,?,?,$TIME WHERE $COMMIT
      AND NOT EXISTS(SELECT 1 FROM release_bindings WHERE ${eq()} AND code_seq=?)`,[...args(scope),a.code_seq,a.release_id,a.metadata_epoch,...args(scope),a.code_seq]],
    [`INSERT INTO release_attestations(manifest_digest,trust_digest,${cols},code_seq,release_id,metadata_epoch,signer_kid,issued_at,not_before,expires_at,signer_not_before,signer_expires_at,attestation,created_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,$TIME WHERE $COMMIT AND NOT EXISTS(SELECT 1 FROM release_attestations WHERE manifest_digest=? AND trust_digest=?)`,
      [a.manifest_digest,a.trust_digest,...args(scope),a.code_seq,a.release_id,a.metadata_epoch,a.signer_kid,a.issued_at,a.not_before,a.expires_at,a.signer_not_before,a.signer_expires_at,a.attestation,a.manifest_digest,a.trust_digest]],
  ];
}
export const bindingFree=(scope,seq,release)=>where(`NOT EXISTS(SELECT 1 FROM release_bindings WHERE ${eq()} AND code_seq=? AND release_id!=?)`,...args(scope),seq,release);

/**
 * The one attestation a device receives now: verified under the current Trust digest, fresh, its signer in window;
 * highest code_seq, then latest issued_at, then lowest manifest_digest. A later-Trust re-verification is required after any Trust change.
 */
function selection(scope,trustDigest,skew) {
  // An attestation may outlive its Trust; nothing is served once the current Trust itself is out of window.
  return where(`SELECT manifest_digest FROM release_attestations WHERE ${eq()} AND trust_digest=? AND ${CLOCK}+1000<=expires_at AND ${CLOCK}+1000<=signer_expires_at
    AND not_before<=${CLOCK}+? AND signer_not_before<=${CLOCK}
    AND EXISTS(SELECT 1 FROM release_trust_versions v WHERE v.trust_digest=? AND ${CLOCK}+1000<=v.expires_at AND v.not_before<=${CLOCK}+?)
    ORDER BY code_seq DESC,issued_at DESC,manifest_digest ASC LIMIT 1`,...args(scope),trustDigest,skew,trustDigest,skew);
}
export async function selectCurrent(db,scope,head,skew) {
  const s=selection(scope,head.trust_digest,skew);
  const row=await db.prepare(`SELECT a.manifest_digest,a.attestation FROM release_attestations a WHERE a.manifest_digest=(${s.sql}) AND a.trust_digest=?`).bind(...s.args,head.trust_digest).first();
  return row&&{manifest_digest:row.manifest_digest,attestation:strictJSON(row.attestation)};
}
export function selectionIs(scope,head,skew,manifest) {
  const s=selection(scope,head.trust_digest,skew);
  return all(currentIs(scope,head),where(`(${s.sql}) IS ?`,...s.args,manifest));
}
