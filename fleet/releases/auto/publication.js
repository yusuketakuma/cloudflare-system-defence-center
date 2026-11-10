import { HttpError } from '../../../src/security.js';
import { hashAutoV3, parseAutoInput, canonicalAuto } from './contracts.js';
import { derivedUuid } from './consent.js';
import { autoAttemptId } from './repository.js';

// CEN09/TX-PUBLISH前半: BuildRequestをimmutable publication予約へ固定する。
// stream行のcode_seq/highest_reservedを同じcommit guard内で採番し、同tagの再利用を拒否する。
// stream識別(trust_domain/environment/stream_id)はrequestに無く中央配備設定が正本。
export const PUBLICATION_LEASE_MS = 24 * 3600 * 1000;
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };

const publication = (repo, id) => repo.db.prepare('SELECT * FROM mcs_auto_publications WHERE publication_id=?').bind(id).first();
const streamRow = (repo, stream) => repo.db.prepare(
  `SELECT * FROM mcs_auto_streams WHERE product=? AND trust_domain=? AND environment=? AND stream_id=?`)
  .bind(stream.product, stream.trust_domain, stream.environment, stream.stream_id).first();

function reservation(request, pub, now) {
  return { schema_version: 'mcs.publication-reservation.v3', publication_id: pub.publication_id,
    request_id: request.request_id, code_seq: pub.code_seq, revision: 1,
    fencing_token: pub.fencing_token, issued_at: pub.created_at, expires_at: pub.lease_expires_at };
}

/** POST /v3/mcs/publications/reserve: 同tag/sourceの一意予約と中央code_seq採番。 */
export async function reservePublication(body, { repo, now, stream: streamCfg, publisherIdentity }) {
  const request = parseAutoInput(body, { definition: 'BuildRequest' });
  // SEM: upstream_run_id/attemptは両方存在または両方null(schemaでは表せない契約条件)。
  check((request.upstream_run_id === null) === (request.upstream_run_attempt === null), 400, 'CONTRACT_INVALID');
  check(streamCfg && ['product', 'trust_domain', 'environment', 'stream_id'].every(k => typeof streamCfg[k] === 'string' && streamCfg[k].length > 0),
    500, 'STREAM_CONFIG');
  const requestHash = await hashAutoV3('publication-request', request);
  const requestRaw = canonicalAuto(request, { definition: 'BuildRequest' });
  const publicationId = await derivedUuid('publication-id', { request_hash: requestHash });
  const requestIdCol = await derivedUuid('publication-request-id', request);
  const prior = await publication(repo, publicationId);
  if (prior) {
    check(prior.request_hash === requestHash, 409, 'PUBLICATION_CONFLICT');
    return reservation(request, prior, now);
  }
  const existing = await repo.db.prepare('SELECT publication_id FROM mcs_auto_publications WHERE repo_id=? AND tag=?')
    .bind(request.source.repository_id, request.source.tag).first();
  check(!existing, 409, 'PUBLICATION_CONFLICT');
  const stream = await streamRow(repo, streamCfg);
  const codeSeq = stream ? stream.next_code_seq : 1;
  const fencing = stream ? stream.highest_reserved + 1 : 1;
  const lease = now + PUBLICATION_LEASE_MS;
  const writes = stream
    ? [[`UPDATE mcs_auto_streams SET next_code_seq=next_code_seq+1,highest_reserved=highest_reserved+1,revision=revision+1,updated_at=$NOW
         WHERE product=? AND trust_domain=? AND environment=? AND stream_id=? AND next_code_seq=? AND highest_reserved=? AND $COMMIT`,
        [streamCfg.product, streamCfg.trust_domain, streamCfg.environment, streamCfg.stream_id, stream.next_code_seq, stream.highest_reserved]],
       [`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
          request_id,request_hash,request_raw,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
          core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
          SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'reserved',1,?,?,?,?,?,NULL,?,?,? WHERE $COMMIT`,
        [publicationId, streamCfg.product, streamCfg.trust_domain, streamCfg.environment, streamCfg.stream_id,
          request.source.repository_id, request.source.tag, request.source.tag_oid, request.source.commit,
          requestIdCol, requestHash, requestRaw, request.publisher_policy_sha256, publisherIdentity, request.acceptance_sha256,
          fencing, codeSeq, requestHash, requestHash, requestHash, lease, now, now]]]
    : [[`INSERT INTO mcs_auto_streams(product,trust_domain,environment,stream_id,next_code_seq,highest_reserved,revision,updated_at)
          SELECT ?,?,?,?,2,1,1,$NOW WHERE $COMMIT AND NOT EXISTS(SELECT 1 FROM mcs_auto_streams WHERE product=? AND trust_domain=? AND environment=? AND stream_id=?)`,
        [streamCfg.product, streamCfg.trust_domain, streamCfg.environment, streamCfg.stream_id,
          streamCfg.product, streamCfg.trust_domain, streamCfg.environment, streamCfg.stream_id]],
       [`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
          request_id,request_hash,request_raw,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
          core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
          SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'reserved',1,1,1,?,?,?,NULL,?,?,? WHERE $COMMIT`,
        [publicationId, streamCfg.product, streamCfg.trust_domain, streamCfg.environment, streamCfg.stream_id,
          request.source.repository_id, request.source.tag, request.source.tag_oid, request.source.commit,
          requestIdCol, requestHash, requestRaw, request.publisher_policy_sha256, publisherIdentity, request.acceptance_sha256,
          requestHash, requestHash, requestHash, lease, now, now]]];
  const streamGuard = stream
    ? `EXISTS(SELECT 1 FROM mcs_auto_streams WHERE product=? AND trust_domain=? AND environment=? AND stream_id=? AND next_code_seq=? AND highest_reserved=?)`
    : `NOT EXISTS(SELECT 1 FROM mcs_auto_streams WHERE product=? AND trust_domain=? AND environment=? AND stream_id=?)`;
  const streamArgs = stream
    ? [streamCfg.product, streamCfg.trust_domain, streamCfg.environment, streamCfg.stream_id, stream.next_code_seq, stream.highest_reserved]
    : [streamCfg.product, streamCfg.trust_domain, streamCfg.environment, streamCfg.stream_id];
  const guard = `${streamGuard}
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_publications WHERE repo_id=? AND tag=?)
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_publications WHERE publication_id=?)`;
  const guardArgs = [...streamArgs, request.source.repository_id, request.source.tag, publicationId];
  try {
    await repo.commit('self', autoAttemptId(), now, 'publication_reserve', guard, guardArgs, writes, {});
  } catch (error) {
    const done = await publication(repo, publicationId);
    if (done && done.request_hash === requestHash) return reservation(request, done, now);
    throw error;
  }
  return reservation(request, { ...await publication(repo, publicationId) }, now);
}
