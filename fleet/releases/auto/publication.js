import { HttpError, digest, strictJSON, exactFields } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { AUTO_LIMITS, hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { derivedUuid } from './consent.js';
import { AutoRepository, autoAttemptId } from './repository.js';
import { policyPermitted, policyAuth } from './admin.js';
import { githubVerifierConfig, createGithubVerifier } from './github-verify.js';
import { signAutoPayload } from './signatures.js';
import { validateReleaseCore, hashReleaseCore } from '../contracts.js';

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
export async function reservePublication(body, { repo, now, stream: streamCfg, publisherIdentity, publisherRepo }) {
  const request = parseAutoInput(body, { definition: 'BuildRequest' });
  // SEM02: sourceのrepo/owner IDはOIDC検証済みpublisherの登録値と一致必須。
  check(publisherRepo && typeof publisherRepo.repository_id === 'string'
    && typeof publisherRepo.owner_id === 'string', 503, 'PUBLISHER_CONFIG');
  check(String(request.source.repository_id) === publisherRepo.repository_id
    && String(request.source.repository_owner_id) === publisherRepo.owner_id, 403, 'SOURCE_REPO_MISMATCH');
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
    check(prior.publisher_identity === publisherIdentity, 403, 'SCOPE_DENIED');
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
    if (done && done.request_hash === requestHash) {
      check(done.publisher_identity === publisherIdentity, 403, 'SCOPE_DENIED');
      return reservation(request, done, now);
    }
    throw error;
  }
  return reservation(request, { ...await publication(repo, publicationId) }, now);
}

// 固定asset名(MCS spec §5と一致)。candidate_assetsはbundle/説明画像だけ、
// 4metadata名は中央が認証済み材料から生成して固定する。任意sign APIではない。
export const RESERVED_ASSETS = Object.freeze({
  core: 'release-core.json', attestation: 'release-attestation.initial.json',
  compatibility: 'compatibility.json', acceptance: 'release-acceptance.json',
});
export const BUNDLE_ASSET = 'hermes-mcs.bundle';
const IMAGE_MEDIA = new Set(['image/png', 'image/svg+xml']);

const sha256Bytes = async bytes => digest(bytes);

// publisher専用面のwire上限(api-contract max_request_bytes=131072)。
// 端末transportのAUTO_LIMITS.input_bytes(16KiB)は広げず、finalizeだけが使う。
const PUBLISHER_REQUEST_BYTES = 131072;
const encoder = new TextEncoder();
function parsePublisherInput(raw, definition) {
  let v = raw;
  if (typeof v === 'string' || v instanceof Uint8Array) {
    const size = typeof v === 'string' ? encoder.encode(v).length : v.byteLength;
    check(Number.isSafeInteger(size) && size > 0 && size <= PUBLISHER_REQUEST_BYTES, 400, 'CONTRACT_INVALID');
    let text;
    try {
      text = typeof v === 'string' ? v : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(v);
      v = strictJSON(text, AUTO_LIMITS.depth);
    } catch { throw new HttpError(400, 'CONTRACT_INVALID'); }
  }
  return validateAutoValue(v, { definition });
}

/** POST /v3/mcs/publications/finalize: core検査→compatibility署名→asset集合固定→PublishPlan署名。 */
export async function finalizePublication(body, { repo, now, signing, publisherIdentity,
  resolveAcceptance, resolveAttestation, releasePolicy }) {
  const request = parsePublisherInput(body, 'PublicationFinalizeRequest');
  check(request.expected_revision >= 1 && request.fencing_token >= 1, 400, 'CONTRACT_INVALID');
  const pub = await publication(repo, request.publication_id);
  check(pub, 404, 'PUBLICATION_NOT_FOUND');
  check(pub.publisher_identity === publisherIdentity, 403, 'SCOPE_DENIED');
  // 同一requestのretryは保存済みenvelopeをそのまま返す。異bytesは409で新規finalizeを拒否する。
  const finalizeHash = await hashAutoV3('publication-finalize-request', request);
  if (pub.finalize_request_hash !== null) {
    check(pub.finalize_request_hash === finalizeHash, 409, 'PUBLICATION_CONFLICT');
    check(typeof pub.finalize_response_raw === 'string', 409, 'PUBLICATION_STATE');
    return validateAutoValue(strictJSON(pub.finalize_response_raw, AUTO_LIMITS.depth), { definition: 'SignedEnvelope' });
  }
  check(pub.phase === 'reserved', 409, 'PUBLICATION_PHASE');
  check(pub.revision === request.expected_revision && pub.fencing_token === request.fencing_token, 409, 'STATE_CONFLICT');
  check(pub.lease_expires_at > now, 409, 'LEASE_EXPIRED');
  check(typeof pub.request_raw === 'string', 409, 'PUBLICATION_STATE');
  const buildRequest = validateAutoValue(JSON.parse(pub.request_raw), { definition: 'BuildRequest' });
  // v1 core: 既存validatorでscope/artifact/lock/profile/schemaを検査。trust署名はattestation経路が担う。
  let core;
  try { core = JSON.parse(request.release_core_json); } catch { throw new HttpError(400, 'CONTRACT_INVALID'); }
  const expected = { product: pub.product, trust_domain: pub.trust_domain, environment: pub.environment, stream_id: pub.stream_id };
  validateReleaseCore(core, { expected, policy: releasePolicy });
  check(core.code_seq === pub.code_seq && core.commit === pub.source_commit, 409, 'CORE_MISMATCH');
  const releaseId = await hashReleaseCore(core);
  const release = { release_id: releaseId, code_seq: pub.code_seq, source_commit: pub.source_commit,
    artifact_sha256: core.artifact.sha256, artifact_size: core.artifact.size };
  validateAutoValue(release, { definition: 'ReleaseRef' });
  // compatibility: scope/targetをpublicationへ束縛し、payloadごとに専用purposeで署名する。
  // schema既に1..4件・禁止flag全false・allowed_class固定を保証する。profileは重複不可(1profile=1envelope)。
  // SEM09: code-only-compatibleはschema/profile/config/data/controlがbase→targetで不変の主張。
  // 各baseの対応hashがpayload/profileの値と一致することを中央で再照合する。
  const compatEnvelopes = [];
  const profileShas = new Set();
  for (const compat of request.compatibility_payloads) {
    check(sameAutoScope(compat.scope, expected), 409, 'COMPATIBILITY_SCOPE');
    check(canonical(compat.target) === canonical(release), 409, 'COMPATIBILITY_TARGET');
    check(compat.target_schema === core.schema.target, 409, 'COMPATIBILITY_TARGET');
    check(!profileShas.has(compat.profile.profile_sha256), 409, 'COMPATIBILITY_DUPLICATE');
    profileShas.add(compat.profile.profile_sha256);
    check(compat.bases.every(b => b.base_schema === compat.target_schema
      && b.base_profile_sha256 === compat.profile.profile_sha256
      && b.config_contract_sha256 === compat.config_contract_sha256
      && b.data_contract_sha256 === compat.data_contract_sha256
      && b.control_closure_sha256 === compat.profile.control_closure_sha256), 409, 'COMPATIBILITY_BASE');
    compatEnvelopes.push(await signAutoPayload(compat, { purpose: 'mcs-auto-compatibility-v3', ...signing, now }));
  }
  // candidate_assets: bundleちょうど1件(core.artifactへdigest/size束縛)と説明画像だけ。
  // reserved名との衝突と未verify objectを拒否する。
  const candidates = request.candidate_assets;
  const reservedNames = new Set(Object.values(RESERVED_ASSETS));
  let bundleFound = false;
  for (const a of candidates) {
    const isBundle = a.name === BUNDLE_ASSET;
    check(!reservedNames.has(a.name) && (isBundle ? a.media_type === 'application/octet-stream'
      : IMAGE_MEDIA.has(a.media_type)), 400, 'ASSET_INVALID');
    if (isBundle) {
      check(a.sha256 === core.artifact.sha256 && a.size === core.artifact.size, 409, 'ASSET_MISMATCH');
      bundleFound = true;
    }
    const obj = await repo.db.prepare(`SELECT status,retention_class,size FROM mcs_auto_objects
      WHERE publication_id=? AND object_sha256=?`).bind(pub.publication_id, a.sha256).first();
    check(obj && obj.status === 'ready' && obj.retention_class === 'release' && obj.size === a.size, 409, 'ASSET_NOT_READY');
  }
  check(bundleFound, 400, 'ASSET_MISSING');
  // 4metadata: 中央が認証済み材料から生成。acceptance/attestationは注入resolver経由
  // (registry/collector・restricted signerは別C4項目。未配線は503でfail-closed)。
  check(typeof resolveAcceptance === 'function' && typeof resolveAttestation === 'function',
    503, 'PUBLICATION_MATERIALS_UNAVAILABLE');
  const acceptanceRaw = await resolveAcceptance(buildRequest.acceptance_id);
  check(acceptanceRaw !== null && acceptanceRaw !== undefined, 503, 'PUBLICATION_MATERIALS_UNAVAILABLE');
  const acceptance = validateAutoValue(acceptanceRaw, { definition: 'ReleaseAcceptance' });
  check(acceptance.acceptance_id === buildRequest.acceptance_id
    && canonical(acceptance.source) === canonical(buildRequest.source)
    && await hashAutoV3('release-acceptance', acceptance) === pub.acceptance_sha256, 409, 'ACCEPTANCE_MISMATCH');
  const attestationBytes = await resolveAttestation({ pub, core, release });
  check(attestationBytes instanceof Uint8Array || typeof attestationBytes === 'string', 503, 'PUBLICATION_MATERIALS_UNAVAILABLE');
  const attestationAssetBytes = typeof attestationBytes === 'string' ? encoder.encode(attestationBytes) : attestationBytes;
  // 4metadata assetは全てJSON。.json契約のためUTF-8往復可能なbytesだけを受け付け、
  // canonical textをD1へ保存する(planのsha256照合とpublish jobのbytes取得に必要)。
  let attestationText;
  try { attestationText = new TextDecoder('utf-8', { fatal: true }).decode(attestationAssetBytes); }
  catch { throw new HttpError(400, 'ASSET_INVALID'); }
  const metadataText = [
    [RESERVED_ASSETS.core, canonical(core)],
    [RESERVED_ASSETS.attestation, attestationText],
    [RESERVED_ASSETS.compatibility, canonical(compatEnvelopes)],
    [RESERVED_ASSETS.acceptance, canonicalAuto(acceptance, { definition: 'ReleaseAcceptance' })],
  ];
  const metadata = [], assetWrites = [];
  for (const [name, text] of metadataText) {
    const bytes = encoder.encode(text);
    check(bytes.byteLength >= 1 && bytes.byteLength <= 1048576, 400, 'ASSET_INVALID');
    const sha = await sha256Bytes(bytes);
    metadata.push({ name, sha256: sha, size: bytes.byteLength, media_type: 'application/json' });
    assetWrites.push([`INSERT INTO mcs_auto_publication_assets(publication_id,asset_name,object_sha256,size,bytes)
      SELECT ?,?,?,?,? WHERE $COMMIT`, [pub.publication_id, name, sha, bytes.byteLength, text]]);
  }
  const assets = [...candidates, ...metadata].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  check(new Set(assets.map(a => a.name)).size === assets.length, 409, 'ASSET_DUPLICATE');
  const assetSetSha = await hashAutoV3('asset-set', assets);
  const plan = validateAutoValue({
    schema_version: 'mcs.publish-plan.v3', publication_id: pub.publication_id, request: buildRequest,
    release, profile_sha256s: [...profileShas].sort(), assets, asset_set_sha256: assetSetSha,
    github_release_id: pub.github_release_id, revision: pub.revision + 1, fencing_token: pub.fencing_token,
    phase: 'packaged', issued_at: now, expires_at: pub.lease_expires_at,
  }, { definition: 'PublishPlan' });
  const envelope = await signAutoPayload(plan, { purpose: 'mcs-publication-plan-v3', ...signing, now });
  // CEN07: sign後に現在状態をguardで再検証するCAS。負けたら署名bytesは破棄する。
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_publications WHERE publication_id=? AND phase='reserved'
      AND revision=? AND fencing_token=? AND lease_expires_at>? AND finalize_request_hash IS NULL)`;
  const guardArgs = [pub.publication_id, pub.revision, pub.fencing_token, now];
  const responseRaw = canonical(envelope);
  await repo.commit('self', autoAttemptId(), now, 'publication_finalize', guard, guardArgs, [
    [`UPDATE mcs_auto_publications SET phase='packaged',revision=revision+1,core_digest=?,target_digest=?,asset_set_sha256=?,
       finalize_request_hash=?,finalize_response_raw=?,updated_at=$NOW
      WHERE publication_id=? AND phase='reserved' AND revision=? AND fencing_token=? AND lease_expires_at>?
        AND finalize_request_hash IS NULL AND $COMMIT`,
      [releaseId, core.artifact.sha256, assetSetSha, finalizeHash, responseRaw,
        pub.publication_id, pub.revision, pub.fencing_token, now]],
    ...assetWrites], {});
  return envelope;
}

function sameAutoScope(a, b) {
  return a.product === b.product && a.environment === b.environment
    && a.trust_domain === b.trust_domain && a.stream_id === b.stream_id;
}

const REGISTER_ASSETS = Object.freeze([...Object.values(RESERVED_ASSETS), BUNDLE_ASSET]);

function base64Encode(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 32768)
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
  return btoa(binary);
}

/**
 * POST /v3/mcs/publications/assets/read: publisher復旧/転送用に、finalizeで
 * 中央生成したmetadata asset bytesをplanのsha256/sizeへ束縛して返す。
 * candidate bytesはpublisher自身が既に持ち、ここでは公開計画済みassetだけを返す。
 */
export async function readPublicationAsset(body, { repo, now, publisherIdentity }) {
  const request = parsePublisherInput(body, 'PublicationAssetReadRequest');
  const pub = await publication(repo, request.publication_id);
  check(pub, 404, 'PUBLICATION_NOT_FOUND');
  check(publisherIdentity && pub.publisher_identity === publisherIdentity, 403, 'SCOPE_DENIED');
  check(pub.revision === request.expected_revision && pub.fencing_token === request.fencing_token
    && (pub.phase === 'packaged' || pub.phase === 'registered'), 409, 'PUBLICATION_CAS');
  const row = await repo.db.prepare(`SELECT bytes,size,object_sha256 FROM mcs_auto_publication_assets
    WHERE publication_id=? AND asset_name=?`).bind(pub.publication_id, request.asset_name).first();
  check(row, 404, 'ASSET_NOT_FOUND');
  const bytes = typeof row.bytes === 'string' ? encoder.encode(row.bytes)
    : row.bytes instanceof Uint8Array ? row.bytes
      : row.bytes instanceof ArrayBuffer ? new Uint8Array(row.bytes) : null;
  check(bytes && bytes.length === row.size && row.size === request.size
    && row.object_sha256 === request.sha256, 409, 'ASSET_MISMATCH');
  check(await digest(bytes) === request.sha256, 409, 'ASSET_CORRUPT');
  return validateAutoValue({
    schema_version: 'mcs.publication-asset.v3', request_id: request.request_id,
    publication_id: pub.publication_id, asset_name: request.asset_name,
    sha256: request.sha256, size: request.size, content_base64: base64Encode(bytes), served_at: now,
  }, { definition: 'PublicationAsset' });
}

/**
 * POST /v3/mcs/publications/register: 公開済みGitHub releaseを中央が再照合して
 * PublicationRecordを不変登録する。callerのverificationは契約検査+束縛照合に
 * 使い、Release/asset実在性はverifyRelease seam(GitHub API)が独立に確認する。
 * verifyRelease未構成は503 fail-closed。冪等: 同一request hashの再送は保存済み
 * recordを返し、異なるregister要求は409。
 */
export async function registerPublication(body, { repo, now, verifyRelease, verifierPins,
  oidcRun, oidcAttempt, publisherIdentity }) {
  const request = parsePublisherInput(body, 'PublicationRegisterRequest');
  const verification = validateAutoValue(request.verification, { definition: 'GithubVerification' });
  check(verification.publication_id === request.publication_id, 400, 'CONTRACT_INVALID');
  const pub = await publication(repo, request.publication_id);
  check(pub, 404, 'PUBLICATION_NOT_FOUND');
  const registerHash = await hashAutoV3('publication-register', request);
  if (pub.phase === 'registered') {
    const prior = await repo.db.prepare(
      'SELECT record_raw,record_sha256,register_request_hash FROM mcs_auto_publication_records WHERE publication_id=?')
      .bind(pub.publication_id).first();
    check(prior && prior.register_request_hash === registerHash, 409, 'PUBLICATION_CONFLICT');
    const record = JSON.parse(prior.record_raw);
    check(await hashAutoV3('publication-record', record) === prior.record_sha256, 500, 'PUBLICATION_INCONSISTENT');
    return { ...record, replayed: true };
  }
  check(pub.phase === 'packaged', 409, 'PUBLICATION_PHASE');
  // reserveを行ったpublisher identityのみがregisterできる(fencing_token共有を越えた束縛)。
  check(publisherIdentity && pub.publisher_identity === publisherIdentity, 403, 'SCOPE_DENIED');
  check(pub.revision === request.expected_revision && pub.fencing_token === request.fencing_token
    && pub.lease_expires_at > now, 409, 'PUBLICATION_CAS');
  // 検証者closure/toolchainは配備pinと一致必須。未設定はfail-closed。
  check(verifierPins && typeof verifierPins.closure_sha256 === 'string'
    && typeof verifierPins.toolchain_sha256 === 'string', 503, 'VERIFIER_UNAVAILABLE');
  check(verification.verifier_closure_sha256 === verifierPins.closure_sha256
    && verification.toolchain_sha256 === verifierPins.toolchain_sha256, 403, 'VERIFIER_DENIED');
  // 同一workflow run/attemptがreserve→finalize→registerを通したことをOIDC claimで束縛。
  check(typeof oidcRun === 'number' && oidcRun === verification.publisher_run_id
    && typeof oidcAttempt === 'number' && oidcAttempt === verification.publisher_run_attempt,
    403, 'PUBLISHER_RUN_MISMATCH');
  // BuildRequestのupstream runはtag CIのrunで、publisher OIDC runとは別のrunを指せる。
  // 上流側の正当性はacceptanceのjob証拠とsource照合が担い、ここでは現在のpublisher runだけを束縛する。
  check(verification.observed_at <= now + 60000 && verification.observed_at >= now - PUBLICATION_LEASE_MS,
    422, 'VERIFICATION_STALE');
  // sourceは署名済みacceptanceのSourceRefと完全一致を要求(所有者/snapshot含む)。
  const acceptanceRow = await repo.db.prepare(
    'SELECT acceptance_raw FROM mcs_auto_acceptances WHERE acceptance_sha256=?').bind(pub.acceptance_sha256).first();
  check(acceptanceRow, 503, 'PUBLICATION_MATERIALS_UNAVAILABLE');
  const acceptance = JSON.parse(acceptanceRow.acceptance_raw);
  check(canonical(verification.source) === canonical(acceptance.source)
    && verification.source.repository_id === pub.repo_id
    && verification.source.tag === pub.tag && verification.source.tag_oid === pub.tag_oid
    && verification.source.commit === pub.source_commit, 422, 'SOURCE_MISMATCH');
  // finalize済みPublishPlan envelopeからReleaseRefとasset正本を復元する。
  // envelope.payloadはcanonical JSONのbase64url(signatures.jsのenvelope規則)。
  check(typeof pub.finalize_response_raw === 'string', 409, 'PUBLICATION_PHASE');
  let plan;
  try {
    const envelope = JSON.parse(pub.finalize_response_raw);
    const bytes = Uint8Array.from(atob(envelope.payload.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
    plan = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch { throw new HttpError(500, 'PUBLICATION_INCONSISTENT'); }
  check(plan && plan.publication_id === pub.publication_id && plan.release
    && plan.release.source_commit === pub.source_commit
    && plan.release.code_seq === pub.code_seq
    && Array.isArray(plan.assets), 500, 'PUBLICATION_INCONSISTENT');
  // asset申告は必須の中央生成4metadata+bundleを含み、説明画像を含むplan公開集合の
  // exact申告である。各sha256/sizeはplan正本と一致必須(名称一致だけでは差し替えassetを排除できない)。
  const names = verification.assets.map(a => a.name);
  check(new Set(names).size === names.length && names.length === plan.assets.length
    && REGISTER_ASSETS.every(n => names.includes(n)),
    422, 'ASSET_SET_MISMATCH');
  const planAsset = new Map(plan.assets.map(a => [a.name, a]));
  for (const a of verification.assets) {
    const expected = planAsset.get(a.name);
    check(expected && expected.sha256 === a.sha256 && expected.size === a.size, 422, 'ASSET_MISMATCH');
  }
  // GitHub原証拠hashもcaller申告値をそのまま採用しない。plan/observation検証を
  // 通過した公開asset集合・release id/tag/commit/observed_atから決定的に再構成し、
  // publisher側の証拠hash導出(json sorted keys+compact separators)と照合する。
  const evidence = { github_release_id: verification.github_release_id,
    tag: verification.source.tag, commit: verification.source.commit,
    assets: verification.assets.map(({ asset_id, name, size, sha256 }) => ({ asset_id, name, size, sha256 })),
    observed_at: verification.observed_at };
  check(await digest(canonical(evidence)) === verification.release_attestation_evidence_sha256,
    422, 'GITHUB_EVIDENCE_MISMATCH');
  check(typeof verifyRelease === 'function', 503, 'GITHUB_VERIFY_UNAVAILABLE');
  const observed = await verifyRelease({ pub, verification });
  check(observed && Number.isSafeInteger(observed.observed_at), 503, 'GITHUB_VERIFY_UNAVAILABLE');
  const proofSha = await hashAutoV3('github-release-proof', { verification, observed: observed.facts });
  const record = validateAutoValue({
    schema_version: 'mcs.publication-record.v3', publication_id: pub.publication_id,
    source: verification.source, release: plan.release, github_release_id: verification.github_release_id,
    assets: verification.assets.map(({ asset_id, name, size, sha256 }) => ({ asset_id, name, size, sha256 })),
    github_release_proof_sha256: proofSha, acceptance_sha256: pub.acceptance_sha256,
    asset_set_sha256: pub.asset_set_sha256, immutable: true, registered_at: now,
    last_github_observed_at: observed.observed_at, suspended: false,
  }, { definition: 'PublicationRecord' });
  const recordSha = await hashAutoV3('publication-record', record);
  const recordRaw = canonical(record);
  const taken = await repo.db.prepare(
    'SELECT publication_id FROM mcs_auto_publication_records WHERE repo_id=? AND github_release_id=?')
    .bind(pub.repo_id, verification.github_release_id).first();
  check(!taken, 409, 'PUBLICATION_CONFLICT');
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_publications WHERE publication_id=? AND phase='packaged'
      AND revision=? AND fencing_token=? AND lease_expires_at>? AND github_release_id IS NULL)`;
  const guardArgs = [pub.publication_id, pub.revision, pub.fencing_token, now];
  try {
    await repo.commit('self', autoAttemptId(), now, 'publication_register', guard, guardArgs, [
      [`INSERT INTO mcs_auto_publication_records(publication_id,repo_id,github_release_id,record_raw,record_sha256,registered_at,suspend_epoch,register_request_hash)
        SELECT ?,?,?,?,?,?,0,? WHERE $COMMIT`,
        [pub.publication_id, pub.repo_id, verification.github_release_id, recordRaw, recordSha, now, registerHash]],
      [`UPDATE mcs_auto_publications SET phase='registered',github_release_id=?,revision=revision+1,updated_at=$NOW
        WHERE publication_id=? AND phase='packaged' AND revision=? AND fencing_token=? AND lease_expires_at>? AND github_release_id IS NULL AND $COMMIT`,
        [verification.github_release_id, pub.publication_id, pub.revision, pub.fencing_token, now]]]);
  } catch (error) {
    const done = await publication(repo, pub.publication_id);
    if (done && done.phase === 'registered') {
      const prior = await repo.db.prepare(
        'SELECT record_raw,record_sha256,register_request_hash FROM mcs_auto_publication_records WHERE publication_id=?')
        .bind(pub.publication_id).first();
      if (prior && prior.register_request_hash === registerHash) {
        const stored = JSON.parse(prior.record_raw);
        if (await hashAutoV3('publication-record', stored) === prior.record_sha256)
          return { ...stored, replayed: true };
      }
    }
    throw error;
  }
  return { ...record, replayed: false };
}

// ---- SEM08/AT019: PublicationRecord.suspendedのCAS遷移と登録後GitHub再照合 ----
// suspendedはrecord_rawのflag反転+suspend_epoch更新(suspend毎+1、resume据置で
// 何回目の停止かを識別)をrecord_sha256再計算と同一commitで行うCAS。
// 既に目的状態ならreplayとして現recordを返し、commit負け時も同じ判定で収束する。
const pubRecordRow = (repo, publicationId) => repo.db.prepare(
  'SELECT * FROM mcs_auto_publication_records WHERE publication_id=?').bind(publicationId).first();

async function transitionSuspended(repo, { publicationId, suspend, now, code, audit, admin: adminAuth = null, requestId = null }) {
  const row = await pubRecordRow(repo, publicationId);
  check(row, 404, 'PUBLICATION_NOT_FOUND');
  const record = JSON.parse(row.record_raw);
  if (record.suspended === suspend) return { record, suspend_epoch: row.suspend_epoch, replayed: true };
  const next = { ...record, suspended: suspend };
  validateAutoValue(next, { definition: 'PublicationRecord' });
  const nextSha = await hashAutoV3('publication-record', next);
  const nextEpoch = suspend ? row.suspend_epoch + 1 : row.suspend_epoch;
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_publication_records WHERE publication_id=?
    AND suspend_epoch=? AND json_extract(record_raw,'$.suspended')=?)`;
  const guardArgs = [publicationId, row.suspend_epoch, suspend ? 0 : 1];
  const writes = [[`UPDATE mcs_auto_publication_records SET record_raw=?,record_sha256=?,suspend_epoch=?
    WHERE publication_id=? AND suspend_epoch=? AND json_extract(record_raw,'$.suspended')=? AND $COMMIT`,
    [canonical(next), nextSha, nextEpoch, publicationId, row.suspend_epoch, suspend ? 0 : 1]]];
  try {
    await repo.commit('self', requestId ?? autoAttemptId(), now, code, guard, guardArgs, writes,
      { ...(adminAuth ? { admin: adminAuth } : {}), audit: { action: audit, resource: publicationId } });
  } catch (error) {
    // requestId指定時はrequest_commitsがaction_id冪等の正本。同一idの再送は
    // 保存済みresultと照合してreplay、別actionへの流用は409で拒否する。
    if (requestId) {
      const done = await repo.db.prepare(
        'SELECT result FROM request_commits WHERE tenant_id=? AND request_id=?').bind('self', requestId).first();
      if (done) {
        check(done.result === code, 409, 'ACTION_CONFLICT');
        const again = await pubRecordRow(repo, publicationId);
        return { record: JSON.parse(again.record_raw), suspend_epoch: again.suspend_epoch, replayed: true };
      }
    }
    const again = await pubRecordRow(repo, publicationId);
    if (again && JSON.parse(again.record_raw).suspended === suspend)
      return { record: JSON.parse(again.record_raw), suspend_epoch: again.suspend_epoch, replayed: true };
    throw error;
  }
  return { record: next, suspend_epoch: nextEpoch, replayed: false };
}

/**
 * POST /admin/v3/mcs/publications/<id>/suspend|resume: operator_owner+
 * release.rollout.manage grant(policyPermitted系)でsuspendedを遷移する。
 * action_idは監査相関子。状態遷移自体がCAS冪等で、同一遷移のretryは
 * 現状態をreplayedで返す。wire契約は未定義のためbodyは{action_id}のみ受理する。
 */
export async function publicationAdminAction(body, { repo, s, admin, now, env, publicationId, action }) {
  check(s.tenant === 'self', 403, 'SCOPE_DENIED');
  check(await policyPermitted(repo, admin, env, now), 403, 'SCOPE_DENIED');
  check(action === 'suspend' || action === 'resume', 400, 'CONTRACT_INVALID');
  check(publicationId && typeof publicationId === 'string', 400, 'CONTRACT_INVALID');
  exactFields(body, ['action_id']);
  check(typeof body.action_id === 'string' && body.action_id.length >= 1 && body.action_id.length <= 64,
    400, 'CONTRACT_INVALID');
  // action_idはpublication単位のrequest_idへ写像し、request_commitsで冪等化する。
  // 同一action_idの別action(suspend↔resume)流用は保存済みresult不一致で409になる。
  const requestId = await derivedUuid('publication-admin-action', { action_id: body.action_id, publication_id: publicationId });
  const result = await transitionSuspended(repo, { publicationId, suspend: action === 'suspend', now,
    code: action === 'suspend' ? 'publication_suspended' : 'publication_resumed',
    audit: action === 'suspend' ? 'MCS_AUTO_PUBLICATION_SUSPEND' : 'MCS_AUTO_PUBLICATION_RESUME',
    admin: policyAuth(s, admin, env, now), requestId });
  return { publication_id: publicationId, action, suspended: result.record.suspended,
    suspend_epoch: result.suspend_epoch, accepted_at: now, replayed: result.replayed };
}

const RECONCILE_BATCH = 25;

/**
 * AT019/SEM08: 登録後のGitHub再照合。suspended=falseのregistered publicationを
 * last_github_observed_at昇順(最古観測から)でbounded batch処理する。
 * 成功時は観測時刻とproof hashを最新へ更新して巡回順を進める。
 * 404/422(消失・draft化・immutable解除・prerelease化・asset差異)はfail-closedで
 * auto-suspendし、503系の一時障害はsuspendせず次回走査へ送る。
 * MCS_PUBLICATION_ENABLED OFFまたはGitHub client未設定ではno-op。
 */
export async function reconcilePublications(env, { fetcher = fetch, now = Date.now(), limit = RECONCILE_BATCH } = {}) {
  if (env.MCS_PUBLICATION_ENABLED !== 'true' || env.SUPPORT_ENABLED !== 'true' || env.RELEASE_ENABLED !== 'true')
    return { code: 'disabled' };
  const gh = githubVerifierConfig(env);
  if (!gh) return { code: 'unconfigured' };
  const repo = new AutoRepository(env.FLEET_DB, () => now, { tenant: 'self', globalLimits: true });
  const verifyRelease = createGithubVerifier(gh, { fetcher, now: () => now });
  const rows = (await repo.db.prepare(
    `SELECT r.publication_id,r.record_raw,r.record_sha256,r.suspend_epoch,p.tag,p.tag_oid,p.source_commit
     FROM mcs_auto_publication_records r JOIN mcs_auto_publications p ON p.publication_id=r.publication_id
     WHERE p.phase='registered' AND json_extract(r.record_raw,'$.suspended')=0
     ORDER BY json_extract(r.record_raw,'$.last_github_observed_at') ASC, r.publication_id ASC LIMIT ?`)
    .bind(limit).all()).results;
  const summary = { checked: 0, refreshed: 0, suspended: 0, unavailable: 0, errors: 0 };
  for (const row of rows) {
    summary.checked++;
    const record = JSON.parse(row.record_raw);
    const pub = { tag: row.tag, tag_oid: row.tag_oid, source_commit: row.source_commit };
    const verification = { github_release_id: record.github_release_id, assets: record.assets };
    let observed;
    try {
      observed = await verifyRelease({ pub, verification });
    } catch (error) {
      if (error instanceof HttpError && (error.status === 404 || error.status === 422)) {
        try {
          await transitionSuspended(repo, { publicationId: row.publication_id, suspend: true, now,
            code: 'auto_suspend_' + String(error.code ?? 'unknown').toLowerCase(),
            audit: 'MCS_AUTO_PUBLICATION_AUTO_SUSPEND' });
          summary.suspended++;
        } catch { summary.errors++; }
      } else summary.unavailable++;
      continue;
    }
    try {
      const next = { ...record, last_github_observed_at: observed.observed_at,
        github_release_proof_sha256: await hashAutoV3('github-release-proof', { verification, observed: observed.facts }) };
      validateAutoValue(next, { definition: 'PublicationRecord' });
      const nextSha = await hashAutoV3('publication-record', next);
      await repo.commit('self', autoAttemptId(), now, 'publication_reverify',
        `EXISTS(SELECT 1 FROM mcs_auto_publication_records WHERE publication_id=? AND record_sha256=?
          AND suspend_epoch=? AND json_extract(record_raw,'$.suspended')=0)`,
        [row.publication_id, row.record_sha256, row.suspend_epoch],
        [[`UPDATE mcs_auto_publication_records SET record_raw=?,record_sha256=? WHERE publication_id=? AND $COMMIT`,
          [canonical(next), nextSha, row.publication_id]]],
        { audit: { action: 'MCS_AUTO_PUBLICATION_REVERIFY', resource: row.publication_id } });
      summary.refreshed++;
    } catch { summary.errors++; }
  }
  return summary;
}
