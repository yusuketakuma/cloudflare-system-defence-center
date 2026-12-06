import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW } from './support.js';
import { digest } from '../src/security.js';
import { canonical } from '../fleet/support/contracts.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { finalizePublication, reservePublication, registerPublication, PUBLICATION_LEASE_MS, RESERVED_ASSETS, BUNDLE_ASSET } from '../fleet/releases/auto/publication.js';
import { hashAutoV3 } from '../fleet/releases/auto/contracts.js';
import { hashReleaseCore, RELEASE_POLICY_CEILINGS } from '../fleet/releases/contracts.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const STREAM = { product: 'hermes-mcs', trust_domain: 'td', environment: 'synthetic', stream_id: 'st' };
const OPTS = { now: NOW, stream: STREAM, publisherIdentity: 'publisher-test',
  publisherRepo: { repository_id: '1429562320', owner_id: '7' } };

function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql', '0025_mcs_auto_publication_request.sql', '0027_mcs_auto_publication_finalize.sql', '0032_mcs_auto_acceptances.sql', '0033_mcs_auto_publication_register.sql']) db.sqlite.exec(sql(m));
  return { db, repo: new AutoRepository(db, () => NOW, { tenant: 'self' }) };
}

function buildRequest(over = {}) {
  return {
    schema_version: 'mcs.build-request.v3', request_id: H,
    source: { repository_id: 1429562320, repository_owner_id: 7, tag: 'v3.1.0',
      tag_oid: 'c'.repeat(40), commit: 'd'.repeat(40), main_snapshot_sha: 'e'.repeat(40) },
    acceptance_id: crypto.randomUUID(), acceptance_sha256: H,
    upstream_run_id: null, upstream_run_attempt: null,
    publisher_source_commit: 'f'.repeat(40), publisher_policy_sha256: H,
    created_at: NOW, ...over,
  };
}

test('reserve: stream未作成→code_seq=1/fencing=1で予約、同一requestは冪等replay', async t => {
  const x = setup(t);
  const req = buildRequest();
  const r1 = await reservePublication(req, { repo: x.repo, ...OPTS });
  assert.equal(r1.schema_version, 'mcs.publication-reservation.v3');
  assert.equal(r1.code_seq, 1); assert.equal(r1.fencing_token, 1); assert.equal(r1.revision, 1);
  assert.equal(r1.issued_at, NOW); assert.equal(r1.expires_at, NOW + PUBLICATION_LEASE_MS);
  const r2 = await reservePublication(req, { repo: x.repo, ...OPTS });
  assert.deepEqual(r2, r1);
  await assert.rejects(reservePublication(req, { repo: x.repo, ...OPTS, publisherIdentity: 'other-publisher' }),
    e => e.status === 403);
  const pub = x.db.sqlite.prepare('SELECT * FROM mcs_auto_publications').get();
  assert.equal(pub.phase, 'reserved'); assert.equal(pub.request_hash.length, 64);
  assert.equal(x.db.sqlite.prepare('SELECT next_code_seq,highest_reserved FROM mcs_auto_streams').get().next_code_seq, 2);
});

test('reserve: 既存stream→seq/fencing増分、同tag別requestは409、upstream run両nullのみ許可', async t => {
  const x = setup(t);
  const r1 = await reservePublication(buildRequest(), { repo: x.repo, ...OPTS });
  const req2 = buildRequest({ request_id: 'b'.repeat(64),
    source: { repository_id: 1429562320, repository_owner_id: 7, tag: 'v3.2.0',
      tag_oid: '1'.repeat(40), commit: '2'.repeat(40), main_snapshot_sha: '3'.repeat(40) } });
  const r2 = await reservePublication(req2, { repo: x.repo, ...OPTS });
  assert.equal(r2.code_seq, 2); assert.equal(r2.fencing_token, 2); assert.notEqual(r2.publication_id, r1.publication_id);
  // 同tag・別request → UNIQUE(repo_id,tag)で拒否
  const req3 = buildRequest({ request_id: 'c'.repeat(64) });
  await assert.rejects(reservePublication(req3, { repo: x.repo, ...OPTS }), e => e.status === 409);
  // upstream_run_idだけ指定は契約違反
  const req4 = buildRequest({ request_id: 'd'.repeat(64), upstream_run_id: 5,
    source: { ...req2.source, tag: 'v3.3.0' } });
  await assert.rejects(reservePublication(req4, { repo: x.repo, ...OPTS }), e => e.status === 400);
  // SEM02: source repo/ownerがpublisher登録値と違えば403(未予約で終わる)
  const req5 = buildRequest({ request_id: 'e'.repeat(64),
    source: { ...req2.source, repository_id: 999, tag: 'v3.4.0' } });
  await assert.rejects(reservePublication(req5, { repo: x.repo, ...OPTS }), e => e.status === 403);
  await assert.rejects(reservePublication(req5, { repo: x.repo, ...OPTS, publisherRepo: undefined }), e => e.status === 503);
});

// ---- finalize (C4後半) ----
const b64u = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const decodePayload = env => JSON.parse(Buffer.from(env.payload.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - env.payload.length % 4) % 4), 'base64').toString('utf8'));

async function signing() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const kid = await digest(spki);
  return { kid, privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey),
    pins: [{ kid, purposes: ['mcs-auto-compatibility-v3', 'mcs-publication-plan-v3'], spki: b64u(spki), not_before: 0, expires_at: 4102444800000 }] };
}

const CORE = {
  schema_version: 'sdc.release.core.v1',
  product: 'hermes-mcs', trust_domain: 'td', environment: 'synthetic', stream_id: 'st',
  code_seq: 1, commit: 'd'.repeat(40),
  artifact: { format: 'git-bundle-v2', object_format: 'sha1', sha256: '9'.repeat(64), size: 5000 },
  lock_sha256: '0'.repeat(64),
  platforms: [{ os: 'macos', cpu: 'arm64', python: [3, 14] }],
  minimum_updater: [3, 13, 0],
  schema: { accepts_installed: [1, 2], target: 2, migration: 'none', rollback_requires_db_restore: false },
  apply: { quiesce_required: true, restart_required: true },
  recovery: { code_rollback: 'previous_release', db_recovery: 'separate_approval' },
};
const RELEASE_POLICY = { download_origin: 'https://releases.example.com', ...RELEASE_POLICY_CEILINGS };
const CFG = '1'.repeat(64), DAT = '2'.repeat(64), CTL = '3'.repeat(64), PROF = '4'.repeat(64);
const PROFILE = { profile_id: 'auto-mini', profile_sha256: PROF, runtime_mode: 'standalone', os: 'macos', cpu: 'arm64', python: [3, 14], control_closure_sha256: CTL };

const LANES = ['lint-test', 'hygiene', 'standalone-sdk', 'incident-gates', 'macos', 'hermes-integration'];
function acceptanceFixture(req) {
  return { schema_version: 'mcs.release-acceptance.v3', acceptance_id: req.acceptance_id, source: req.source,
    mode: 'full_run', policy_sha256: H,
    lanes: LANES.map(lane => ({ lane, source_commit: req.source.commit, environment_digest: H, suite_digest: H,
      evidence_sha256: H, measured_result: 'success', coverage: 'executed', reused_from_commit: null,
      impact_review_sha256: null, resolution_evidence_sha256: null, job_ref: null, unexecuted_reason: null })),
    release_checks_digest: H, unresolved_product_failures: [], accepted: true, accepted_at: NOW, approved_actor: 'release-operator' };
}

function compatPayload(release, over = {}) {
  return { schema_version: 'mcs.compatibility.v3',
    scope: { product: 'hermes-mcs', environment: 'synthetic', trust_domain: 'td', stream_id: 'st' },
    target: release, profile: PROFILE,
    bases: [{ base_release_id: '6'.repeat(64), base_commit: '7'.repeat(40), base_schema: 2,
      base_profile_sha256: PROF, config_contract_sha256: CFG, data_contract_sha256: DAT, control_closure_sha256: CTL }],
    target_schema: 2, allowed_class: 'code-only-compatible',
    config_contract_sha256: CFG, data_contract_sha256: DAT, classification_evidence_sha256: '8'.repeat(64),
    db_migration: false, runtime_change: false, configuration_change: false, authorization_expansion: false,
    issued_at: NOW, ...over };
}

function seedObject(x, publicationId, sha, size, { status = 'ready', retention = 'release' } = {}) {
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_objects(publication_id,object_sha256,manifest_raw,manifest_sha256,size,status,revision,evidence_sha256,retention_class)
    VALUES(?,?,?,?,?,?,?,?,?)`)
    .run(publicationId, sha, '{"chunks":[]}', H, size, status, 1, null, retention);
}

async function finalizeFixture(t) {
  const x = setup(t);
  const core = CORE;
  const releaseId = await hashReleaseCore(core);
  const release = { release_id: releaseId, code_seq: core.code_seq, source_commit: core.commit,
    artifact_sha256: core.artifact.sha256, artifact_size: core.artifact.size };
  const accId = crypto.randomUUID();
  const acceptance = acceptanceFixture(buildRequest({ acceptance_id: accId }));
  const req = buildRequest({ acceptance_id: accId, acceptance_sha256: await hashAutoV3('release-acceptance', acceptance) });
  const reservation = await reservePublication(req, { repo: x.repo, ...OPTS });
  seedObject(x, reservation.publication_id, core.artifact.sha256, core.artifact.size);
  const finalizeReq = { schema_version: 'mcs.publication-finalize-request.v3', publication_id: reservation.publication_id,
    expected_revision: reservation.revision, fencing_token: reservation.fencing_token,
    release_core_json: JSON.stringify(core), compatibility_payloads: [compatPayload(release)],
    candidate_assets: [{ name: BUNDLE_ASSET, sha256: core.artifact.sha256, size: core.artifact.size, media_type: 'application/octet-stream' }] };
  const opts = { repo: x.repo, now: NOW, signing: await signing(), publisherIdentity: 'publisher-test',
    resolveAcceptance: async id => id === accId ? acceptance : null,
    resolveAttestation: async () => new TextEncoder().encode('{"schema_version":"sdc.release.attestation.v1","note":"synthetic"}'),
    releasePolicy: RELEASE_POLICY };
  return { x, core, release, acceptance, req, reservation, finalizeReq, opts, accId };
}

test('finalize: asset集合を固定し署名PublishPlanを返す。replayは同一envelope、異requestは409', async t => {
  const f = await finalizeFixture(t);
  const env = await finalizePublication(f.finalizeReq, f.opts);
  assert.equal(env.purpose, 'mcs-publication-plan-v3'); assert.equal(env.alg, 'PS256');
  const plan = decodePayload(env);
  assert.equal(plan.schema_version, 'mcs.publish-plan.v3');
  assert.equal(plan.phase, 'packaged'); assert.equal(plan.revision, 2);
  assert.equal(plan.fencing_token, f.reservation.fencing_token);
  assert.deepEqual(plan.profile_sha256s, [PROF]);
  assert.deepEqual(plan.assets.map(a => a.name).sort(),
    [BUNDLE_ASSET, 'compatibility.json', 'release-acceptance.json', 'release-attestation.initial.json', 'release-core.json'].sort());
  const pub = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_publications').get();
  assert.equal(pub.phase, 'packaged'); assert.equal(pub.revision, 2);
  assert.equal(pub.core_digest, await hashReleaseCore(f.core));
  assert.equal(pub.target_digest, f.core.artifact.sha256);
  assert.equal(pub.asset_set_sha256, plan.asset_set_sha256);
  assert.equal(pub.finalize_request_hash.length, 64);
  assert.ok(pub.finalize_response_raw.length > 0);
  const assets = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_publication_assets ORDER BY asset_name').all();
  assert.equal(assets.length, 4);
  for (const a of assets) {
    const spec = plan.assets.find(x => x.name === a.asset_name);
    assert.equal(a.object_sha256, spec.sha256); assert.equal(a.size, spec.size);
  }
  const compatAsset = JSON.parse(assets.find(a => a.asset_name === 'compatibility.json').bytes);
  assert.equal(compatAsset.length, 1); assert.equal(compatAsset[0].purpose, 'mcs-auto-compatibility-v3');
  const replay = await finalizePublication(f.finalizeReq, f.opts);
  assert.deepEqual({ ...replay }, env); // strictJSON経由のnull-prototypeを通常objectへ写してbyte一致を確認
  const other = { ...f.finalizeReq, candidate_assets: [...f.finalizeReq.candidate_assets,
    { name: 'notes.png', sha256: 'b'.repeat(64), size: 10, media_type: 'image/png' }] };
  await assert.rejects(finalizePublication(other, f.opts), e => e.status === 409 && e.code === 'PUBLICATION_CONFLICT');
});

test('finalize: core/compatibility/asset/acceptanceの束縛違反を拒否', async t => {
  { // coreのscope不一致はv1 validatorが拒否
    const f = await finalizeFixture(t);
    const bad = { ...f.finalizeReq, release_core_json: JSON.stringify({ ...f.core, trust_domain: 'other' }) };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 400);
  }
  { // code_seq不一致はpublicationとの束縛違反
    const f = await finalizeFixture(t);
    const bad = { ...f.finalizeReq, release_core_json: JSON.stringify({ ...f.core, code_seq: 9 }) };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 409 && e.code === 'CORE_MISMATCH');
  }
  { // compatibilityのscope不一致
    const f = await finalizeFixture(t);
    const compat = compatPayload(f.release, { scope: { product: 'hermes-mcs', environment: 'synthetic', trust_domain: 'other', stream_id: 'st' } });
    const bad = { ...f.finalizeReq, compatibility_payloads: [compat] };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 409 && e.code === 'COMPATIBILITY_SCOPE');
  }
  { // compatibilityのtarget不一致
    const f = await finalizeFixture(t);
    const compat = compatPayload({ ...f.release, code_seq: 99 });
    const bad = { ...f.finalizeReq, compatibility_payloads: [compat] };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 409 && e.code === 'COMPATIBILITY_TARGET');
  }
  { // SEM09: baseのcontract hash不一致はcode-only主張の破綻
    const f = await finalizeFixture(t);
    const compat = compatPayload(f.release);
    compat.bases[0].config_contract_sha256 = 'b'.repeat(64);
    const bad = { ...f.finalizeReq, compatibility_payloads: [compat] };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 409 && e.code === 'COMPATIBILITY_BASE');
  }
  { // 同一profileの重複envelopeは拒否
    const f = await finalizeFixture(t);
    const compat2 = compatPayload(f.release, { classification_evidence_sha256: 'c'.repeat(64) });
    const bad = { ...f.finalizeReq, compatibility_payloads: [f.finalizeReq.compatibility_payloads[0], compat2] };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 409 && e.code === 'COMPATIBILITY_DUPLICATE');
  }
  { // bundle欠落は拒否
    const f = await finalizeFixture(t);
    const img = { name: 'notes.png', sha256: 'b'.repeat(64), size: 10, media_type: 'image/png' };
    seedObject(f.x, f.reservation.publication_id, img.sha256, img.size);
    const bad = { ...f.finalizeReq, candidate_assets: [img] };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 400 && e.code === 'ASSET_MISSING');
  }
  { // bundleのdigest不一致はcore.artifactとの束縛違反
    const f = await finalizeFixture(t);
    const bad = { ...f.finalizeReq, candidate_assets: [{ name: BUNDLE_ASSET, sha256: 'b'.repeat(64), size: f.core.artifact.size, media_type: 'application/octet-stream' }] };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 409 && e.code === 'ASSET_MISMATCH');
  }
  { // reserved metadata名をcandidateへ混ぜるのは拒否
    const f = await finalizeFixture(t);
    const bad = { ...f.finalizeReq, candidate_assets: [...f.finalizeReq.candidate_assets,
      { name: RESERVED_ASSETS.core, sha256: 'b'.repeat(64), size: 10, media_type: 'application/json' }] };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 400 && e.code === 'ASSET_INVALID');
  }
  { // 未verify objectは拒否
    const f = await finalizeFixture(t);
    const img = { name: 'notes.png', sha256: 'b'.repeat(64), size: 10, media_type: 'image/png' };
    const bad = { ...f.finalizeReq, candidate_assets: [...f.finalizeReq.candidate_assets, img] };
    await assert.rejects(finalizePublication(bad, f.opts), e => e.status === 409 && e.code === 'ASSET_NOT_READY');
  }
  { // acceptanceがreservationのhash/id/sourceへ束縛されない場合は拒否
    const f = await finalizeFixture(t);
    const opts = { ...f.opts, resolveAcceptance: async () => ({ ...f.acceptance, approved_actor: 'other-actor' }) };
    await assert.rejects(finalizePublication(f.finalizeReq, opts), e => e.status === 409 && e.code === 'ACCEPTANCE_MISMATCH');
  }
  { // materials resolver未配線はfail-closed
    const f = await finalizeFixture(t);
    const opts = { ...f.opts, resolveAcceptance: undefined };
    await assert.rejects(finalizePublication(f.finalizeReq, opts), e => e.status === 503 && e.code === 'PUBLICATION_MATERIALS_UNAVAILABLE');
  }
});

test('finalize: publisher/revision/fencing/lease/stateをCASで拒否', async t => {
  const f = await finalizeFixture(t);
  await assert.rejects(finalizePublication(f.finalizeReq, { ...f.opts, publisherIdentity: 'other-publisher' }),
    e => e.status === 403 && e.code === 'SCOPE_DENIED');
  await assert.rejects(finalizePublication({ ...f.finalizeReq, expected_revision: 99 }, f.opts),
    e => e.status === 409 && e.code === 'STATE_CONFLICT');
  await assert.rejects(finalizePublication({ ...f.finalizeReq, fencing_token: 99 }, f.opts),
    e => e.status === 409 && e.code === 'STATE_CONFLICT');
  await assert.rejects(finalizePublication(f.finalizeReq, { ...f.opts, now: NOW + PUBLICATION_LEASE_MS + 1 }),
    e => e.status === 409 && e.code === 'LEASE_EXPIRED');
  await assert.rejects(finalizePublication({ ...f.finalizeReq, publication_id: crypto.randomUUID() }, f.opts),
    e => e.status === 404 && e.code === 'PUBLICATION_NOT_FOUND');
  // finalize成功後はphase=packaged。異requestの再finalizeはhash照合で409
  await finalizePublication(f.finalizeReq, f.opts);
  const other = { ...f.finalizeReq, release_core_json: JSON.stringify({ ...f.core, lock_sha256: 'e'.repeat(64) }) };
  await assert.rejects(finalizePublication(other, f.opts), e => e.status === 409 && e.code === 'PUBLICATION_CONFLICT');
});

// ---- register (C4 register_publication) ----
const VCLS = '5'.repeat(64), VTOOL = '6'.repeat(64);
const VERIFIED = { observed_at: NOW, facts: { github_release_id: 777001, tag_name: 'v3.1.0',
  target_commitish: 'd'.repeat(40), assets: [] } };

async function registerFixture(t) {
  const f = await finalizeFixture(t);
  await finalizePublication(f.finalizeReq, f.opts);
  const accSha = await hashAutoV3('release-acceptance', f.acceptance);
  f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_acceptances(acceptance_id,acceptance_sha256,source_commit,tag,request_id,acceptance_raw,envelope_raw,actor_ref,created_at)
    VALUES(?,?,?,?,?,?,?,?,?)`)
    .run(f.accId, accSha, f.req.source.commit, f.req.source.tag, crypto.randomUUID(),
      JSON.stringify(f.acceptance), '{}', H, NOW);
  const pub = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_publications').get();
  const plan = decodePayload(JSON.parse(pub.finalize_response_raw));
  const verification = {
    schema_version: 'mcs.github-verification.v3', publication_id: pub.publication_id,
    github_release_id: 777001, source: f.req.source,
    publisher_run_id: 111, publisher_run_attempt: 1,
    verifier_closure_sha256: VCLS, toolchain_sha256: VTOOL,
    release_attestation_evidence_sha256: H, release_verified: true, immutable: true,
    assets: plan.assets.map((a, i) => ({ asset_id: i + 1, name: a.name, sha256: a.sha256, size: a.size, verified: true })),
    observed_at: NOW,
  };
  verification.release_attestation_evidence_sha256 = await digest(canonical({
    github_release_id: verification.github_release_id, tag: verification.source.tag,
    commit: verification.source.commit,
    assets: verification.assets.map(({ asset_id, name, size, sha256 }) => ({ asset_id, name, size, sha256 })),
    observed_at: verification.observed_at }));
  const request = { schema_version: 'mcs.publication-register-request.v3', publication_id: pub.publication_id,
    expected_revision: pub.revision, fencing_token: pub.fencing_token, verification };
  const opts = { repo: f.x.repo, now: NOW,
    verifyRelease: async () => ({ observed_at: NOW, facts: { github_release_id: 777001, tag_name: 'v3.1.0',
      target_commitish: 'd'.repeat(40), assets: verification.assets.map(a => ({ asset_id: a.asset_id, name: a.name, size: a.size, sha256: a.sha256 })) } }),
    verifierPins: { closure_sha256: VCLS, toolchain_sha256: VTOOL }, oidcRun: 111, oidcAttempt: 1,
    publisherIdentity: 'publisher-test' };
  return { ...f, pub, plan, verification, request, opts };
}

test('register: GitHub再照合→PublicationRecord不変登録・replay・各種拒否', async t => {
  const f = await registerFixture(t);
  const rec = await registerPublication(f.request, f.opts);
  assert.equal(rec.replayed, false);
  assert.equal(rec.schema_version, 'mcs.publication-record.v3');
  assert.equal(rec.publication_id, f.pub.publication_id);
  assert.equal(rec.github_release_id, 777001);
  assert.equal(rec.release.release_id, f.release.release_id);
  assert.equal(rec.acceptance_sha256, f.pub.acceptance_sha256);
  assert.equal(rec.asset_set_sha256, f.pub.asset_set_sha256);
  assert.equal(rec.suspended, false);
  const row = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_publications').get();
  assert.equal(row.phase, 'registered'); assert.equal(row.github_release_id, 777001); assert.equal(row.revision, 3);
  const stored = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_publication_records').get();
  assert.equal(stored.register_request_hash.length, 64);
  // 同一request再送→replayed:true、異なるverification→409
  const replay = await registerPublication(f.request, f.opts);
  assert.equal(replay.replayed, true);
  const { replayed: _r, ...replayRecord } = replay;
  assert.equal(await hashAutoV3('publication-record', replayRecord), stored.record_sha256);
  const other = { ...f.request, verification: { ...f.verification, github_release_id: 777002 } };
  await assert.rejects(registerPublication(other, f.opts), e => e.status === 409);
});

test('register: 束縛違反とfail-closedを拒否', async t => {
  { // verifyRelease未構成→503
    const f = await registerFixture(t);
    await assert.rejects(registerPublication(f.request, { ...f.opts, verifyRelease: undefined }), e => e.status === 503);
  }
  { // OIDC run不一致→403
    const f = await registerFixture(t);
    await assert.rejects(registerPublication(f.request, { ...f.opts, oidcRun: 999 }), e => e.status === 403 && e.code === 'PUBLISHER_RUN_MISMATCH');
  }
  { // verifier pin不一致→403
    const f = await registerFixture(t);
    await assert.rejects(registerPublication(f.request, { ...f.opts,
      verifierPins: { closure_sha256: '9'.repeat(64), toolchain_sha256: VTOOL } }), e => e.status === 403);
  }
  { // asset sha差し替え→422(名称一致でもplan正本と不一致)
    const f = await registerFixture(t);
    const bad = { ...f.request, verification: { ...f.verification,
      assets: f.verification.assets.map((a, i) => i === 0 ? { ...a, sha256: '8'.repeat(64) } : a) } };
    await assert.rejects(registerPublication(bad, f.opts), e => e.status === 422 && e.code === 'ASSET_MISMATCH');
  }
  { // source不一致(所有者改竄)→422
    const f = await registerFixture(t);
    const bad = { ...f.request, verification: { ...f.verification,
      source: { ...f.verification.source, repository_owner_id: 8 } } };
    await assert.rejects(registerPublication(bad, f.opts), e => e.status === 422 && e.code === 'SOURCE_MISMATCH');
  }
  { // 未finalize(phase=reserved)→409
    const f = await finalizeFixture(t);
    const pub = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_publications').get();
    await assert.rejects(registerPublication({ schema_version: 'mcs.publication-register-request.v3',
      publication_id: pub.publication_id, expected_revision: pub.revision, fencing_token: pub.fencing_token,
      verification: { schema_version: 'mcs.github-verification.v3' } }, f.opts), e => [400, 422, 409].includes(e.status));
  }
});
