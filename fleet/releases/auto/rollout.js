import { HttpError } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { autoAttemptId } from './repository.js';
import { policyAuth, policyPermitted } from './admin.js';

// CEN rollout: cohort freeze/rank/stage policy (C5)。createはdraftを作るだけで
// 端末を開始しない。freezeは同一commitのINSERT…SELECTでtenant/device snapshotを
// 固定し、sealまでcandidateを返さない。freeze後のUPDATEは禁止(SCHEMA_DESIGN)。
// api-contract.jsonのroute正本にfreeze専用pathは無く、sealはcreate時または
// 後続action(activate系、C6)の内部stepとして行う。
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA_RE = /^[0-9a-f]{64}$/;
const ZERO_COUNTERS = Object.freeze({ customer_allowed: 0, reserved: 0, granted: 0, verified: 0, healthy: 0, unknown: 0, deferred_no_grant: 0, excluded_before_grant: 0 });

const rolloutRow = (repo, rolloutId) => repo.db.prepare('SELECT * FROM mcs_rollouts WHERE rollout_id=?').bind(rolloutId).first();
const policyVersion = (repo, policyId, revision) => repo.db.prepare(
  'SELECT * FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_revision=?').bind(policyId, revision).first();

function b64urlToBytes(text) {
  if (typeof text !== 'string' || text.length > 512) return null;
  try {
    const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch { return null; }
}

// policy.rank_key_idに対応する中央私有HMAC鍵。key_id不一致・未設定・短鍵は全て503でfail-closed。
async function rankingKey(env, keyId) {
  const keyBytes = b64urlToBytes(env.MCS_AUTO_RANKING_KEY);
  if (env.MCS_AUTO_RANKING_KEY_ID !== keyId || !keyBytes || keyBytes.length < 32)
    throw new HttpError(503, 'RANKING_KEY_UNAVAILABLE');
  return crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}

// 08§ROL03-4: HMAC-SHA256(key, "MCS-ROLLOUT-RANK-v3\n" + CJSON({rollout_id,tenant}))。
// digest全体の昇順、同値はtenant slugのASCII順。
async function tenantRankDigest(key, rolloutId, tenant) {
  const msg = new TextEncoder().encode('MCS-ROLLOUT-RANK-v3\n' + canonical({ rollout_id: rolloutId, tenant }));
  const sig = await crypto.subtle.sign('HMAC', key, msg);
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function activePolicy(repo, rollout, now) {
  const row = await policyVersion(repo, rollout.rollout_policy_id, rollout.rollout_policy_revision);
  check(row && row.active === 1 && row.policy_sha256 === rollout.rollout_policy_sha256, 409, 'POLICY_MISMATCH');
  const policy = validateAutoValue(JSON.parse(row.policy_raw), { definition: 'RolloutPolicy' });
  check(policy.expires_at > now, 409, 'POLICY_EXPIRED');
  return { row, policy };
}

function scopeOf(rollout) {
  return { product: 'hermes-mcs', environment: rollout.environment, trust_domain: rollout.trust_domain, stream_id: rollout.stream_id };
}

function sameScope(a, b) {
  return a.product === b.product && a.environment === b.environment
    && a.trust_domain === b.trust_domain && a.stream_id === b.stream_id;
}

// RolloutCounters: grant/health系はC6/C7で実値を入れる。C5時点ではcohort確定数と
// assignment行数だけを実測し、残りは0で返す(draftでは許可・付与は発生しない)。
async function rolloutCounters(repo, rolloutId) {
  const tenants = await repo.db.prepare('SELECT COUNT(*) AS c FROM mcs_rollout_tenants WHERE rollout_id=?').bind(rolloutId).first();
  const assigned = await repo.db.prepare('SELECT COUNT(*) AS c FROM mcs_rollout_assignments WHERE rollout_id=?').bind(rolloutId).first();
  return { customer_total: tenants?.c ?? 0, customer_allowed: 0, device_assigned: assigned?.c ?? 0, ...ZERO_COUNTERS };
}

async function rolloutView(repo, row) {
  return validateAutoValue({
    rollout_id: row.rollout_id, publication_id: row.publication_id,
    stage: row.current_stage, status: row.status, revision: row.revision,
    health_revision: row.health_revision, authorization_epoch: row.authorization_epoch,
    policy_sha256: row.rollout_policy_sha256, cohort_sha256: row.cohort_sha256,
    counters: await rolloutCounters(repo, row.rollout_id), pause_reason: row.pause_reason ?? null,
  }, { definition: 'RolloutView' });
}

function adminReceipt(row, request, actionSha, acceptedAt, counters) {
  return validateAutoValue({
    schema_version: 'mcs.rollout-admin-receipt.v3', request_id: request.request_id,
    request_nonce: request.request_nonce, rollout_id: row.rollout_id, action_sha256: actionSha,
    revision: row.revision, health_revision: row.health_revision,
    authorization_epoch: row.authorization_epoch, stage: row.current_stage, status: row.status,
    cohort_sha256: row.cohort_sha256, counters, accepted_at: acceptedAt,
  }, { definition: 'RolloutAdminReceipt' });
}

async function activePolicyForRequest(repo, request, now) {
  const row = await policyVersion(repo, request.policy_id, request.expected_policy_revision);
  check(row && row.active === 1 && row.policy_sha256 === request.policy_sha256, 409, 'POLICY_MISMATCH');
  const policy = validateAutoValue(JSON.parse(row.policy_raw), { definition: 'RolloutPolicy' });
  check(sameScope(policy.product_scope, request.product_scope), 409, 'POLICY_SCOPE_MISMATCH');
  check(policy.expires_at > now, 409, 'POLICY_EXPIRED');
  return { row, policy };
}

// freeze対象の選定・rank・snapshot構築。書込みは行わず、結果のrow dataとhashを返す。
// 対象0件はnullを返し、呼出側はcohort未sealのdraftとして扱う(N=0はself受入のみ可能)。
async function planCohort(repo, { rolloutId, cohortId, allocationEpoch, policySha256, publicationId,
  trustDomain, environment, streamId, policy, pilotSet, env, now }) {
  const rows = await repo.db.prepare(
    `SELECT tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
            consent_id,consent_sha256,consent_raw,profile_sha256,qualification_id,qualification_sha256,
            pilot_opt_in,expires_at,enrollment_revision
       FROM mcs_auto_enrollments
      WHERE state='active' AND product='hermes-mcs' AND trust_domain=? AND environment=? AND stream_id=?
        AND tenant_id!='self'
        AND consent_id IS NOT NULL AND consent_sha256 IS NOT NULL AND consent_raw IS NOT NULL
        AND profile_sha256 IS NOT NULL
        AND qualification_id IS NOT NULL AND qualification_sha256 IS NOT NULL
        AND (expires_at IS NULL OR expires_at>?)`,
  ).bind(trustDomain, environment, streamId, now).all();
  const devices = rows.results ?? rows;
  // 同一deviceの複数realm enrollmentはsnapshot一意性を壊すためHOLD(推測で選ばない)。
  const seenDevice = new Set();
  for (const d of devices) {
    const key = `${d.tenant_id}${d.installation_id}${d.device_id}`;
    check(!seenDevice.has(key), 409, 'COHORT_ANOMALY');
    seenDevice.add(key);
  }
  if (devices.length === 0) return null;
  check(devices.length <= policy.max_devices, 409, 'COHORT_LIMIT');
  const tenants = new Map();
  const profiles = new Set();
  const parsed = [];
  for (const d of devices) {
    check(SHA_RE.test(d.profile_sha256) && SHA_RE.test(d.consent_sha256 ?? '') && SHA_RE.test(d.qualification_sha256 ?? ''), 409, 'COHORT_ANOMALY');
    check(UUID_RE.test(d.device_id) && UUID_RE.test(d.consent_id) && UUID_RE.test(d.qualification_id), 409, 'COHORT_ANOMALY');
    profiles.add(d.profile_sha256);
    check(profiles.size <= policy.max_profiles, 409, 'COHORT_LIMIT');
    let consent;
    try { consent = JSON.parse(d.consent_raw); } catch { throw new HttpError(409, 'COHORT_ANOMALY'); }
    check(consent && consent.enabled === true, 409, 'COHORT_ANOMALY');
    const scope = { product: 'hermes-mcs', tenant: d.tenant_id, installation: d.installation_id,
      device_id: d.device_id, realm_epoch: d.realm_epoch, environment: d.environment, stream_id: d.stream_id };
    check(canonical(consent.scope) === canonical(scope), 409, 'COHORT_ANOMALY');
    const tenant = tenants.get(d.tenant_id) ?? { pilot_opt_in: false };
    tenant.pilot_opt_in = tenant.pilot_opt_in || d.pilot_opt_in === 1;
    tenants.set(d.tenant_id, tenant);
    parsed.push({ d, scope, early_adopter: consent.early_adopter === true });
  }
  check(tenants.size <= policy.max_tenants && tenants.size >= 1, 409, 'COHORT_LIMIT');
  // pilotはoperator明示選択∩opt-in済みのみ。未opt-inの選択は拒否、snapshotへ記録する。
  for (const t of pilotSet) check(tenants.has(t), 409, 'PILOT_NOT_IN_COHORT');
  for (const [t, info] of tenants) {
    if (pilotSet.has(t)) check(info.pilot_opt_in, 409, 'PILOT_NOT_OPTED_IN');
  }
  // artifact解決: release retention_class='release'のready objectが一意のときだけ採用。
  const artifacts = await repo.db.prepare(
    `SELECT object_sha256,size FROM mcs_auto_objects
      WHERE publication_id=? AND status='ready' AND retention_class='release'`).bind(publicationId).all();
  const artifactRows = artifacts.results ?? artifacts;
  check(artifactRows.length === 1, 409, 'PUBLICATION_ARTIFACT_AMBIGUOUS');
  const artifact = artifactRows[0];
  const pub = await repo.db.prepare('SELECT * FROM mcs_auto_publications WHERE publication_id=?').bind(publicationId).first();
  const target = { release_id: pub.core_digest, code_seq: pub.code_seq, source_commit: pub.source_commit,
    artifact_sha256: artifact.object_sha256, artifact_size: artifact.size };
  validateAutoValue(target, { definition: 'ReleaseRef' });
  // tenant rank: 凍結tenant集合へHMACを計算しdigest昇順・同値はslug ASCII順。
  const key = await rankingKey(env, policy.rank_key_id);
  const ranked = [];
  for (const tenant of tenants.keys()) {
    const digestHex = await tenantRankDigest(key, rolloutId, tenant);
    ranked.push({ tenant, digestHex });
  }
  ranked.sort((a, b) => a.digestHex === b.digestHex ? (a.tenant < b.tenant ? -1 : 1) : (a.digestHex < b.digestHex ? -1 : 1));
  const rankByTenant = new Map(ranked.map((r, i) => [r.tenant, i + 1]));
  // device順序: (tenant.rank, tenant slug, scope canonical)の全順序で1..M。
  parsed.sort((a, b) => {
    const ra = rankByTenant.get(a.d.tenant_id), rb = rankByTenant.get(b.d.tenant_id);
    if (ra !== rb) return ra - rb;
    if (a.d.tenant_id !== b.d.tenant_id) return a.d.tenant_id < b.d.tenant_id ? -1 : 1;
    const ca = canonical(a.scope), cb = canonical(b.scope);
    return ca === cb ? 0 : (ca < cb ? -1 : 1);
  });
  const snapshot = {
    schema_version: 'mcs.cohort-snapshot.v3',
    cohort_id: cohortId, rollout_id: rolloutId,
    product_scope: { product: 'hermes-mcs', environment, trust_domain: trustDomain, stream_id: streamId },
    policy_sha256: policySha256,
    publication_id: publicationId, target,
    allocation_epoch: allocationEpoch, frozen_at: now,
    ranking_key_id: policy.rank_key_id,
    profiles: [...profiles].sort(),
    customer_tenants: ranked.map(r => ({ tenant: r.tenant, rank: rankByTenant.get(r.tenant),
      pilot: pilotSet.has(r.tenant), rank_sha256: r.digestHex })),
    devices: parsed.map((p, i) => ({
      scope: p.scope, profile_sha256: p.d.profile_sha256,
      consent_id: p.d.consent_id, consent_sha256: p.d.consent_sha256,
      qualification_id: p.d.qualification_id, qualification_sha256: p.d.qualification_sha256,
      device_rank: i + 1, early_adopter: p.early_adopter })),
  };
  validateAutoValue(snapshot, { definition: 'CohortSnapshot' });
  const cohortSha = await hashAutoV3('cohort-snapshot', snapshot);
  const tenantRows = ranked.map(r => [rolloutId, r.tenant, pilotSet.has(r.tenant) ? 1 : 0, rankByTenant.get(r.tenant), r.digestHex]);
  const deviceRows = parsed.map((p, i) => [rolloutId, p.scope.tenant, p.scope.installation, p.scope.device_id,
    'hermes-mcs', trustDomain, environment, streamId, p.scope.realm_epoch, canonical(p.scope),
    p.d.profile_sha256, p.d.consent_sha256, p.d.qualification_sha256, i + 1, cohortSha, p.early_adopter ? 1 : 0]);
  return { snapshot, cohortSha, tenantRows, deviceRows, cohortSize: parsed.length };
}

const TENANT_INSERT = `INSERT INTO mcs_rollout_tenants(rollout_id,tenant_id,pilot,rank,rank_sha256)
  SELECT ?,?,?,?,? WHERE $COMMIT`;
const DEVICE_INSERT = `INSERT INTO mcs_rollout_devices(rollout_id,tenant_id,installation_id,device_id,product,trust_domain,
  environment,stream_id,realm_epoch,scope,profile_sha256,consent_sha256,qualification_sha256,device_rank,eligibility_sha256,early_adopter)
  SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE $COMMIT`;

/** POST /admin/v3/mcs/rollouts/create: draft rolloutを1件作成する。端末は開始しない。 */
export async function createRollout(body, { repo, s, admin, now, env }) {
  const request = parseAutoInput(body, { definition: 'RolloutCreateRequest' });
  check(s.tenant === 'self', 403, 'SCOPE_DENIED');
  check(await policyPermitted(repo, admin, env, now), 403, 'SCOPE_DENIED');
  check(new Set(request.pilot_tenants).size === request.pilot_tenants.length, 409, 'PILOT_DUPLICATE');
  const requestRaw = canonicalAuto(request, { definition: 'RolloutCreateRequest' });
  const prior = await repo.db.prepare('SELECT * FROM mcs_rollouts WHERE request_id=?').bind(request.request_id).first();
  if (prior) {
    check(prior.rollout_id === request.rollout_id
      && prior.create_request_raw === requestRaw, 409, 'ROLLOUT_CONFLICT');
    const req = JSON.parse(prior.create_request_raw);
    return adminReceipt(prior, req, await hashAutoV3('rollout-create', req), prior.created_at, await rolloutCounters(repo, prior.rollout_id));
  }
  const { row: policyRow } = await activePolicyForRequest(repo, request, now);
  const pub = await repo.db.prepare('SELECT * FROM mcs_auto_publications WHERE publication_id=?').bind(request.publication_id).first();
  check(pub && pub.phase === 'registered', 409, 'PUBLICATION_NOT_READY');
  check(sameScope({ product: pub.product, environment: pub.environment, trust_domain: pub.trust_domain, stream_id: pub.stream_id },
    request.product_scope), 409, 'SCOPE_MISMATCH');
  const cohortId = crypto.randomUUID();
  const cohort = await planCohort(repo, {
    rolloutId: request.rollout_id, cohortId, allocationEpoch: 1, policySha256: request.policy_sha256,
    publicationId: request.publication_id, trustDomain: request.product_scope.trust_domain,
    environment: request.product_scope.environment, streamId: request.product_scope.stream_id,
    policy: validateAutoValue(JSON.parse(policyRow.policy_raw), { definition: 'RolloutPolicy' }),
    pilotSet: new Set(request.pilot_tenants), env, now,
  });
  const writes = [[`INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,publication_id,target_release_id,
     rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,cohort_id,cohort_sha256,cohort_sealed,cohort_size,
     current_stage,status,revision,authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,
     requires_manual_advance,created_at,updated_at,request_id,create_request_raw)
     SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,'self','draft',1,1,1,1,$NOW,NULL,1,$NOW,$NOW,?,? WHERE $COMMIT
     AND NOT EXISTS(SELECT 1 FROM mcs_rollouts WHERE rollout_id=?)
     AND NOT EXISTS(SELECT 1 FROM mcs_rollouts WHERE request_id=?)`,
    [request.rollout_id, request.product_scope.product, request.product_scope.trust_domain,
      request.product_scope.environment, request.product_scope.stream_id, request.publication_id, pub.core_digest,
      request.policy_id, policyRow.policy_revision, request.policy_sha256, cohortId,
      cohort?.cohortSha ?? null, cohort ? 1 : 0, cohort?.cohortSize ?? 0,
      request.request_id, requestRaw, request.rollout_id, request.request_id]]];
  // cohort行はrollout行へのFK/整合のため、親INSERTを先頭に置く。
  if (cohort) {
    writes.push(...cohort.tenantRows.map(r => [TENANT_INSERT, r]),
      ...cohort.deviceRows.map(r => [DEVICE_INSERT, r]));
  }
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_publications WHERE publication_id=? AND phase='registered'
      AND product=? AND trust_domain=? AND environment=? AND stream_id=?)
    AND EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_revision=? AND policy_sha256=? AND active=1)
    AND NOT EXISTS(SELECT 1 FROM mcs_rollouts WHERE rollout_id=? OR request_id=?)`;
  const guardArgs = [request.publication_id, request.product_scope.product, request.product_scope.trust_domain,
    request.product_scope.environment, request.product_scope.stream_id,
    request.policy_id, policyRow.policy_revision, request.policy_sha256, request.rollout_id, request.request_id];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'rollout_create', guard, guardArgs, writes,
      { admin: policyAuth(s, admin, env, now), audit: { action: 'MCS_AUTO_ROLLOUT_CREATE', resource: request.rollout_id } });
  } catch (error) {
    const done = await repo.db.prepare('SELECT * FROM mcs_rollouts WHERE request_id=?').bind(request.request_id).first();
    if (done && done.rollout_id === request.rollout_id && done.create_request_raw === requestRaw) {
      const req = JSON.parse(done.create_request_raw);
      return adminReceipt(done, req, await hashAutoV3('rollout-create', req), done.created_at, await rolloutCounters(repo, done.rollout_id));
    }
    throw error;
  }
  const row = await rolloutRow(repo, request.rollout_id);
  return adminReceipt(row, request, await hashAutoV3('rollout-create', request), row.created_at, await rolloutCounters(repo, row.rollout_id));
}

// ROL03/ROL04: stage対象集合とwave割当を凍結行だけから決定的に計算するread-only plan。
// 書込みは行わず、C6のactivate/advance commitがこの順序でassignmentを発行する。
// stage='self'は中央self対象でcustomer cohortを使わないため空を返す。
export async function planStageTargets(repo, rolloutId, stage) {
  check(['self', 'pilot', 'pct10', 'pct50', 'general'].includes(stage), 400, 'CONTRACT_INVALID');
  const rollout = await rolloutRow(repo, rolloutId);
  check(rollout, 404, 'ROLLOUT_NOT_FOUND');
  check(rollout.cohort_sealed === 1, 409, 'COHORT_NOT_SEALED');
  const { policy } = await activePolicy(repo, rollout, repo.now());
  if (stage === 'self') return { stage, tenants: [], devices: [] };
  const tenantRows = await repo.db.prepare(
    'SELECT tenant_id,pilot,rank FROM mcs_rollout_tenants WHERE rollout_id=? ORDER BY rank').bind(rolloutId).all();
  const tenants = (tenantRows.results ?? tenantRows).map(r => ({ ...r }));
  const N = tenants.length;
  const p = tenants.filter(t => t.pilot === 1).length;
  const deviceRows = await repo.db.prepare(
    `SELECT tenant_id,installation_id,device_id,realm_epoch,scope,profile_sha256,device_rank,early_adopter
       FROM mcs_rollout_devices WHERE rollout_id=? ORDER BY device_rank`).bind(rolloutId).all();
  const devices = deviceRows.results ?? deviceRows;
  const pilotSet = new Set(tenants.filter(t => t.pilot === 1).map(t => t.tenant_id));
  const nonPilot = tenants.filter(t => t.pilot !== 1).sort((a, b) => a.rank - b.rank);
  // 概念式: 対象tenant = pilot + 非pilot順位の先頭(cap - p)件。capは累積tenant数。
  const capFor = { pilot: p, pct10: Math.max(p, Math.ceil(N / 10)), pct50: Math.max(p, Math.ceil(N / 2)), general: N };
  const cap = capFor[stage];
  const targetTenants = new Set([...pilotSet, ...nonPilot.slice(0, Math.max(0, cap - p)).map(t => t.tenant_id)]);
  // tenant内順序: 各profileのcanary(最小device_rank)を先に、同tenant内で直列。
  // waveはrank順にmax_wave_tenants件ずつ固定。(rollout_id,stage,wave_index)で束縛。
  const byTenant = new Map();
  for (const d of devices) {
    if (!targetTenants.has(d.tenant_id)) continue;
    const list = byTenant.get(d.tenant_id) ?? [];
    list.push(d);
    byTenant.set(d.tenant_id, list);
  }
  const tenantOrder = tenants.filter(t => targetTenants.has(t.tenant_id)).sort((a, b) => a.rank - b.rank);
  const maxWave = policy.max_wave_tenants ?? 10;
  // 契約RolloutBinding.wave_indexはPositive(>=1)のため1-basedで採番する。
  const waveByTenant = new Map(tenantOrder.map((t, i) => [t.tenant_id, Math.floor(i / maxWave) + 1]));
  const out = [];
  for (const t of tenantOrder) {
    const list = byTenant.get(t.tenant_id) ?? [];
    const canary = new Map();
    for (const d of list) {
      const cur = canary.get(d.profile_sha256);
      if (!cur || d.device_rank < cur.device_rank) canary.set(d.profile_sha256, d);
    }
    const canaries = [...canary.values()].sort((a, b) => a.profile_sha256 < b.profile_sha256 ? -1 : 1);
    const rest = list.filter(d => !canaries.includes(d)).sort((a, b) => a.device_rank - b.device_rank);
    for (const d of [...canaries, ...rest]) {
      out.push({ tenant_id: d.tenant_id, installation_id: d.installation_id, device_id: d.device_id,
        realm_epoch: d.realm_epoch, profile_sha256: d.profile_sha256, device_rank: d.device_rank,
        early_adopter: d.early_adopter === 1, wave_index: waveByTenant.get(d.tenant_id),
        canary: canaries.includes(d) });
    }
  }
  return { stage, tenants: tenantOrder.map(t => ({ tenant_id: t.tenant_id, rank: t.rank, pilot: t.pilot === 1,
    wave_index: waveByTenant.get(t.tenant_id) })), devices: out };
}

// 未seal draftのcohortを後から固定する内部step。C6のactivate経路が
// cohort_sealed=0を検出したときに呼ぶ。routeはapi-contractに存在しない。
export async function freezeRolloutCohort(body, { repo, s, admin, now, env }) {
  check(body && typeof body === 'object' && !Array.isArray(body)
    && Object.keys(body).sort().join(',') === 'rollout_id'
    && UUID_RE.test(body.rollout_id), 400, 'CONTRACT_INVALID');
  const rolloutId = body.rollout_id;
  check(s.tenant === 'self', 403, 'SCOPE_DENIED');
  check(await policyPermitted(repo, admin, env, now), 403, 'SCOPE_DENIED');
  const rollout = await rolloutRow(repo, rolloutId);
  check(rollout, 404, 'ROLLOUT_NOT_FOUND');
  check(rollout.cohort_sealed === 0 && rollout.status === 'draft', 409, 'STATE_CONFLICT');
  const { policy } = await activePolicy(repo, rollout, now);
  const result = await freezeCohort(repo, rollout, policy, s, admin, env, now);
  if (result.skipped) return rolloutView(repo, rollout);
  return rolloutView(repo, await rolloutRow(repo, rolloutId));
}

// freeze本体。tenant/device行のINSERTとseal CASを同一commitで行う。
// rank計算は凍結行のみに対して行い、元registryを再readしない(SCHEMA_DESIGN)。
async function freezeCohort(repo, rollout, policy, s, admin, env, now) {
  const createReq = JSON.parse(rollout.create_request_raw);
  const cohort = await planCohort(repo, {
    rolloutId: rollout.rollout_id, cohortId: rollout.cohort_id, allocationEpoch: rollout.allocation_epoch,
    policySha256: rollout.rollout_policy_sha256, publicationId: rollout.publication_id,
    trustDomain: rollout.trust_domain, environment: rollout.environment, streamId: rollout.stream_id,
    policy, pilotSet: new Set(createReq.pilot_tenants), env, now,
  });
  if (!cohort) return { skipped: true };
  const writes = [
    ...cohort.tenantRows.map(r => [TENANT_INSERT, r]),
    ...cohort.deviceRows.map(r => [DEVICE_INSERT, r]),
    [`UPDATE mcs_rollouts SET cohort_sha256=?,cohort_sealed=1,cohort_size=?,freeze_at=$NOW,revision=revision+1,updated_at=$NOW
      WHERE rollout_id=? AND status='draft' AND cohort_sealed=0 AND revision=? AND $COMMIT`,
      [cohort.cohortSha, cohort.cohortSize, rollout.rollout_id, rollout.revision]],
  ];
  const guard = `EXISTS(SELECT 1 FROM mcs_rollouts WHERE rollout_id=? AND status='draft' AND cohort_sealed=0 AND revision=?)
    AND NOT EXISTS(SELECT 1 FROM mcs_rollout_tenants WHERE rollout_id=?)`;
  const guardArgs = [rollout.rollout_id, rollout.revision, rollout.rollout_id];
  await repo.commit('self', autoAttemptId(), now, 'rollout_freeze', guard, guardArgs, writes,
    { admin: policyAuth(s, admin, env, now), audit: { action: 'MCS_AUTO_ROLLOUT_FREEZE', resource: rollout.rollout_id } });
  return { cohortSha: cohort.cohortSha, cohortSize: cohort.cohortSize };
}
