import { HttpError, digest } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { autoAttemptId } from './repository.js';
import { policyAuth, policyPermitted } from './admin.js';
import { derivedUuid } from './consent.js';

// CEN rollout: cohort freeze/rank/stage policy (C5)。createはdraftを作るだけで
// 端末を開始しない。freezeは同一commitのINSERT…SELECTでtenant/device snapshotを
// 固定し、sealまでcandidateを返さない。freeze後のUPDATEは禁止(SCHEMA_DESIGN)。
// api-contract.jsonのroute正本にfreeze専用pathは無く、sealはcreate時または
// 後続action(activate系、C6)の内部stepとして行う。
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA_RE = /^[0-9a-f]{64}$/;
const rowsOf = result => result?.results ?? result ?? [];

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

async function rolloutCounters(repo, rolloutId) {
  const tenants = await repo.db.prepare('SELECT COUNT(*) AS c FROM mcs_rollout_tenants WHERE rollout_id=?').bind(rolloutId).first();
  const assigns = rowsOf(await repo.db.prepare('SELECT status,COUNT(*) AS c FROM mcs_rollout_assignments WHERE rollout_id=? GROUP BY status').bind(rolloutId).all());
  const ops = rowsOf(await repo.db.prepare('SELECT phase,COUNT(*) AS c FROM mcs_auto_operations WHERE rollout_id=? GROUP BY phase').bind(rolloutId).all());
  const by = (rows, key) => Object.fromEntries((rows ?? []).map(r => [r[key], r.c]));
  const a = by(assigns, 'status'), o = by(ops, 'phase');
  const healthy = await repo.db.prepare(
    `SELECT COUNT(DISTINCT h.operation_id) AS c FROM mcs_auto_health_heads h
      JOIN mcs_auto_operations op ON op.tenant_id=h.tenant_id AND op.device_id=h.device_id AND op.operation_id=h.operation_id
      WHERE op.rollout_id=? AND h.status='healthy'`).bind(rolloutId).first();
  return {
    customer_total: tenants?.c ?? 0, customer_allowed: tenants?.c ?? 0,
    device_assigned: Object.values(a).reduce((n, c) => n + c, 0),
    reserved: (o.signing_reserved ?? 0) + (o.grant_issued ?? 0) + (o.started ?? 0) + (o.reported ?? 0),
    granted: o.grant_issued ?? 0, verified: o.verified ?? 0, healthy: healthy?.c ?? 0, unknown: o.unknown ?? 0,
    deferred_no_grant: a.deferred_no_grant ?? 0, excluded_before_grant: a.excluded_before_grant ?? 0,
  };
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
    // 失効済みstanding consentのdeviceはfreeze分母から除外する(撤回と同じ扱い)。
    if (!(consent.expires_at > now)) continue;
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
  const cohortSha = await cohortSnapshotSha(snapshot);
  const tenantRows = ranked.map(r => [rolloutId, r.tenant, pilotSet.has(r.tenant) ? 1 : 0, rankByTenant.get(r.tenant), r.digestHex]);
  const deviceRows = parsed.map((p, i) => [rolloutId, p.scope.tenant, p.scope.installation, p.scope.device_id,
    'hermes-mcs', trustDomain, environment, streamId, p.scope.realm_epoch, canonical(p.scope),
    p.d.profile_sha256, p.d.consent_sha256, p.d.qualification_sha256, i + 1, cohortSha, p.early_adopter ? 1 : 0]);
  return { snapshot, cohortSha, tenantRows, deviceRows, cohortSize: parsed.length };
}

// snapshot canonical recordのSHA256固定(08章)。canonical()はwire上限16KiBのため
// 大きいcohortでは直接hash化できない。行ごとのcanonical hashを集め、sort済み
// digest列+件数を束縛するdigest木で同じ内容を決定的に固定する。snapshot自体は
// tenant/device行としてD1へ永続化され、ここではseal値だけを作る。
async function digestRowSet(kind, items) {
  const digests = [];
  for (const item of items) digests.push(await hashAutoV3(kind + '-row', item));
  digests.sort();
  return digest(`MCS-AUTO-v3\n${kind}-set\n${digests.length}\n${digests.join('\n')}`);
}

async function cohortSnapshotSha(snapshot) {
  const { customer_tenants, devices, ...rest } = snapshot;
  return hashAutoV3('cohort-snapshot', {
    ...rest,
    customer_tenants_sha256: await digestRowSet('cohort-tenant', customer_tenants),
    customer_tenant_count: customer_tenants.length,
    devices_sha256: await digestRowSet('cohort-device', devices),
    device_count: devices.length,
  });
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

// 08_STAGED_ROLLOUT: p>ceil(N/10)のときpct10の累積capはpとなり対象はpilot集合のみ
// (新規non-pilot追加0件)。preview表示と明示承認を要求するpilot_minimum_exception。
// wire契約に項目を持たない運用表示要件のため、Consoleがこの値で警告と確認を出す。
export async function pilotMinimumException(repo, rolloutId, stage) {
  if (stage !== 'pct10') return null;
  const row = await repo.db.prepare(
    'SELECT COUNT(*) AS n, COALESCE(SUM(pilot),0) AS p FROM mcs_rollout_tenants WHERE rollout_id=?').bind(rolloutId).first();
  const n = row?.n ?? 0, p = row?.p ?? 0, floor = Math.ceil(n / 10);
  return p > floor ? { pilot: p, tenants: n, floor } : null;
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


// ---- C7: rollout admin actions (ROL04/ROL08) ----
// previewはread-only評価+preview行の永続化、actionはaction_id冪等+preview hash束縛+
// 期待revision/health_revisionのCASで状態機械を進める。
const STAGES = ['self', 'pilot', 'pct10', 'pct50', 'general'];
const nextStageOf = stage => STAGES[STAGES.indexOf(stage) + 1] ?? null;
const ACTIONS = new Set(['activate_self', 'advance', 'pause', 'resume', 'cancel', 'exclude_unstarted']);
const REASON_CODES = new Set(['STAGE_ACCEPTED', 'OPERATOR_PAUSE', 'CAUSE_RESOLVED', 'ROLLOUT_CANCELLED', 'OFFLINE_BEFORE_GRANT', 'NO_NEW_TARGETS']);
const PREVIEW_REQUIRED = new Set(['activate_self', 'advance', 'resume', 'cancel', 'exclude_unstarted']);
const actorRef = admin => hashAutoV3('actor-ref', { issuer: admin.issuer, subject: admin.subject });

// ROL06昇格条件の評価。blockersは契約enumのみ返し、preview/action双方で同じ判定を使う。
// Consoleの状態表示からも呼ぶためexportする(永続化はしないread-only評価)。
export async function stageEvaluation(repo, rollout, policy, now) {
  const blockers = new Set();
  if (rollout.cohort_sealed !== 1) blockers.add('UNSEALED_COHORT');
  const pub = await repo.db.prepare(
    `SELECT p.phase, r.record_raw FROM mcs_auto_publications p
      LEFT JOIN mcs_auto_publication_records r ON r.publication_id=p.publication_id
      WHERE p.publication_id=?`).bind(rollout.publication_id).first();
  const suspended = pub?.record_raw ? JSON.parse(pub.record_raw).suspended === true : false;
  if (!pub || pub.phase !== 'registered' || suspended) blockers.add('PUBLICATION_HOLD');
  const unresolved = rowsOf(await repo.db.prepare(
    `SELECT phase,COUNT(*) AS c FROM mcs_auto_operations WHERE rollout_id=? AND phase IN ('signing_reserved','grant_issued','started','reported','unknown') GROUP BY phase`)
    .bind(rollout.rollout_id).all());
  const un = Object.fromEntries((unresolved ?? []).map(r => [r.phase, r.c]));
  if ((un.unknown ?? 0) > 0) blockers.add('OUTCOME_UNKNOWN');
  if ((un.signing_reserved ?? 0) + (un.grant_issued ?? 0) + (un.started ?? 0) + (un.reported ?? 0) > 0) blockers.add('ACTIVE_GRANTS');
  const stageRule = (policy.stages ?? []).find(x => x.stage === rollout.current_stage);
  const verifiedOps = rowsOf(await repo.db.prepare(
    `SELECT operation_id,tenant_id,device_id,assigned_stage FROM mcs_auto_operations WHERE rollout_id=? AND phase='verified'`)
    .bind(rollout.rollout_id).all());
  // min_new_verifiedとprofile coverageは現stageへ新規割当した分の成功だけで判定する
  // (前stageの累積verifiedで昇格条件を満たしてはいけない)。health/soakは全stage累積のまま。
  const stageVerified = (verifiedOps ?? []).filter(o => o.assigned_stage === rollout.current_stage);
  const verifiedCount = stageVerified.length;
  if (stageRule && verifiedCount < (stageRule.min_new_verified ?? 0)) blockers.add('NO_NEW_SUCCESS');
  // 08章: 新規対象0件(このstageに未割当のdeviceが残らない)のstageはNO_NEW_TARGETSで
  // 人が明示skipできる。割当が一切発行されずfresh planも空のときだけ有効。
  // planStageTargetsはseal前に409を返すため、seal済みのときだけ新規対象を数える。
  const stageAssigned = rollout.cohort_sealed === 1 ? await repo.db.prepare(
    'SELECT COUNT(*) AS c FROM mcs_rollout_assignments WHERE rollout_id=? AND assigned_stage=?')
    .bind(rollout.rollout_id, rollout.current_stage).first() : null;
  const freshTargets = rollout.cohort_sealed === 1 ? (await freshStageTargets(repo, rollout, rollout.current_stage)).fresh.length : -1;
  // 'self' はplanが常に空のため、対象なし判定から外す(自社検証の迂回を防ぐ)。
  const noNewTargets = rollout.cohort_sealed === 1 && rollout.current_stage !== 'self' && (stageAssigned?.c ?? 0) === 0 && freshTargets === 0;
  const soakMs = stageRule?.soak_ms ?? policy.wave_soak_ms ?? 3600000;
  if ((verifiedOps ?? []).length > 0) {
    let allHealthy = true, soakOk = true;
    for (const op of verifiedOps) {
      const head = await repo.db.prepare('SELECT status,healthy_since FROM mcs_auto_health_heads WHERE tenant_id=? AND device_id=? AND operation_id=?')
        .bind(op.tenant_id, op.device_id, op.operation_id).first();
      if (!head || head.status !== 'healthy') { allHealthy = false; continue; }
      if (head.healthy_since === null || head.healthy_since + soakMs > now) soakOk = false;
    }
    if (!allHealthy) blockers.add('HEALTH_GAP');
    else if (!soakOk) blockers.add('SOAK_INCOMPLETE');
  }
  // coverageは現stageで1件でもverifiedがある場合だけ評価する(成功ゼロのstageは
  // min_new_verified側の条件に委ねる)。集合は同じく現stage割当分に限定する。
  if (verifiedCount > 0) {
    const profiles = new Set();
    for (const op of stageVerified) {
      const asg = await repo.db.prepare(
        `SELECT a.profile_sha256 FROM mcs_rollout_assignments a
          JOIN mcs_auto_operations o ON o.assignment_id=a.assignment_id
          WHERE o.operation_id=? LIMIT 1`).bind(op.operation_id).first();
      if (asg?.profile_sha256) profiles.add(asg.profile_sha256);
    }
    const need = new Set(rowsOf(await repo.db.prepare(
      `SELECT DISTINCT profile_sha256 FROM mcs_rollout_assignments WHERE rollout_id=? AND assigned_stage=? AND status NOT IN ('deferred_no_grant','excluded_before_grant','cancelled')`)
      .bind(rollout.rollout_id, rollout.current_stage).all()).map(r => r.profile_sha256));
    for (const p of need) if (!profiles.has(p)) { blockers.add('PROFILE_COVERAGE'); break; }
  }
  const consentHolds = await repo.db.prepare(
    `SELECT COUNT(*) AS c FROM mcs_rollout_devices d WHERE d.rollout_id=? AND NOT EXISTS(
      SELECT 1 FROM mcs_auto_enrollments e WHERE e.installation_id=d.installation_id
        AND e.device_id=d.device_id AND e.realm_epoch=d.realm_epoch AND e.state='active' AND e.consent_sha256 IS NOT NULL)`)
    .bind(rollout.rollout_id).first();
  if ((consentHolds?.c ?? 0) > 0) blockers.add('CONSENT_HOLD');
  return { blockers: [...blockers], verified: verifiedCount, stage_rule: stageRule ?? null, no_new_targets: noNewTargets };
}

// 新規対象0件で、不足が現stageの新規成功件数だけのとき、人が明示skipできる(08章)。
export const stageSkippable = evaluation =>
  evaluation.no_new_targets && evaluation.blockers.length === 1 && evaluation.blockers[0] === 'NO_NEW_SUCCESS';

// stage突入時のassignment/wave発行。planStageTargetsの凍結行だけから決定的に作る。
// assignment_idは(rollout,tenant,installation,device,profile)から導出し再起動でも同一。
// 凍結planのうち未割当のdeviceだけを決定的に返す(割当発行と新規対象判定で共有)。
async function freshStageTargets(repo, rollout, stage) {
  const plan = await planStageTargets(repo, rollout.rollout_id, stage);
  if (plan.devices.length === 0) return { plan, fresh: [] };
  // planは累積対象を返すため、既割当deviceを除く。assignment_idはstageを含まず
  // 最初の割当stageを保持する契約(08章)で、再INSERTはNOT EXISTSで捨てられるが
  // wave memberとdevice_assigned counterへ既割当分が混入するのを防ぐ。
  const existing = new Set(rowsOf(await repo.db.prepare(
    'SELECT assignment_id FROM mcs_rollout_assignments WHERE rollout_id=?').bind(rollout.rollout_id).all())
    .map(r => r.assignment_id));
  const fresh = [];
  for (const d of plan.devices) {
    const id = await derivedUuid('rollout-assignment', {
      rollout_id: rollout.rollout_id, tenant_id: d.tenant_id, installation_id: d.installation_id,
      device_id: d.device_id, profile_sha256: d.profile_sha256 });
    if (!existing.has(id)) fresh.push({ ...d, assignment_id: id });
  }
  return { plan, fresh };
}

async function issueStageAssignments(repo, rollout, policy, stage, now) {
  const { plan, fresh } = await freshStageTargets(repo, rollout, stage);
  if (fresh.length === 0) return { issued: 0, waves: 0, writes: [] };
  const startBy = now + (policy.assignment_wait_ms ?? 604800000);
  const targetRelease = rollout.target_release_id;
  const deviceRows = [];
  const waveMembers = new Map();
  for (const d of fresh) {
    deviceRows.push([`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
      product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,
      cohort_sha256,rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'assigned' WHERE $COMMIT
      AND NOT EXISTS(SELECT 1 FROM mcs_rollout_assignments WHERE assignment_id=?)`,
      [d.assignment_id, rollout.rollout_id, d.tenant_id, d.installation_id, d.device_id,
        'hermes-mcs', rollout.trust_domain, rollout.environment, rollout.stream_id, targetRelease,
        d.profile_sha256, stage, d.wave_index, rollout.cohort_sha256, rollout.rollout_policy_sha256,
        rollout.allocation_epoch, now, startBy, d.assignment_id]]);
    const w = waveMembers.get(d.wave_index) ?? [];
    w.push(d.assignment_id); waveMembers.set(d.wave_index, w);
  }
  const waveRows = [];
  const firstWave = Math.min(...waveMembers.keys());
  for (const [waveIndex, members] of waveMembers) {
    members.sort();
    // member一覧はwave内device数に比例して大きくなり得るため、canonical上限を
    // 越えないようsort済みID列のdigestで束縛する(cohort snapshotと同じ方式)。
    const memberSetSha = await digest(`MCS-AUTO-v3\nwave-member-set\n${members.length}\n${members.join('\n')}`);
    const memberSha = await hashAutoV3('wave-members', { rollout_id: rollout.rollout_id, stage, wave_index: waveIndex, member_set_sha256: memberSetSha });
    // 先頭waveのみactiveで開き、後続はformingのまま。次wave開放は
    // reconcileRolloutWavesが前wave完了(結果確定+soak+未START整理)を確認して行う。
    waveRows.push([`INSERT INTO mcs_rollout_waves(rollout_id,stage,wave_index,member_set_sha256,state,revision,soak_until)
      SELECT ?,?,?,?,?,1,NULL WHERE $COMMIT
      AND NOT EXISTS(SELECT 1 FROM mcs_rollout_waves WHERE rollout_id=? AND stage=? AND wave_index=?)`,
      [rollout.rollout_id, stage, waveIndex, memberSha, waveIndex === firstWave ? 'active' : 'forming', rollout.rollout_id, stage, waveIndex]]);
  }
  return { issued: deviceRows.length, waves: waveRows.length, writes: [...deviceRows, ...waveRows] };
}

async function validPreview(repo, rollout, request, now) {
  if (!PREVIEW_REQUIRED.has(request.action)) return true;
  check(request.preview_sha256 !== null, 409, 'PREVIEW_REQUIRED');
  const preview = await repo.db.prepare(
    `SELECT * FROM mcs_rollout_previews WHERE rollout_id=? AND payload_sha256=? AND action=? AND expires_at>?`)
    .bind(rollout.rollout_id, request.preview_sha256, request.action, now).first();
  check(preview, 409, 'PREVIEW_STALE');
  const payload = JSON.parse(preview.payload);
  // previewでoperatorが確認した内容と実行内容を束縛する(revision/health/target_stage/対象assignment)。
  const expectedStage = request.action === 'advance' ? nextStageOf(rollout.current_stage) : request.target_stage;
  check(payload.expected_revision === request.expected_revision
    && payload.expected_health_revision === request.expected_health_revision
    && payload.target_stage === expectedStage
    && canonical(payload.assignment_ids ?? null) === canonical(request.assignment_ids ?? null), 409, 'PREVIEW_STALE');
  return true;
}

// POST /admin/v3/mcs/rollouts/read
export async function readRollouts(body, { repo, s, admin, now, env }) {
  const request = parseAutoInput(body, { definition: 'RolloutReadRequest' });
  check(s.tenant === 'self', 403, 'SCOPE_DENIED');
  check(await policyPermitted(repo, admin, env, now), 403, 'SCOPE_DENIED');
  let rows;
  if (request.rollout_id) {
    const row = await rolloutRow(repo, request.rollout_id);
    rows = row ? [row] : [];
  } else {
    rows = rowsOf(await repo.db.prepare(
      `SELECT * FROM mcs_rollouts WHERE rollout_id>? ORDER BY rollout_id LIMIT ?`)
      .bind(request.cursor ?? '', request.limit + 1).all());
  }
  const page = rows.slice(0, request.limit);
  const next = rows.length > request.limit ? page[page.length - 1].rollout_id : null;
  const items = [];
  for (const row of page) items.push(await rolloutView(repo, row));
  return validateAutoValue({
    schema_version: 'mcs.rollout-read-response.v3', request_id: request.request_id,
    request_nonce: request.request_nonce, items, next_cursor: next }, { definition: 'RolloutReadResponse' });
}

// POST /admin/v3/mcs/rollouts/preview (read-only評価+preview永続化)
export async function previewRollout(body, { repo, s, admin, now, env }) {
  const request = parseAutoInput(body, { definition: 'RolloutPreviewRequest' });
  check(s.tenant === 'self', 403, 'SCOPE_DENIED');
  check(await policyPermitted(repo, admin, env, now), 403, 'SCOPE_DENIED');
  check(ACTIONS.has(request.action), 400, 'CONTRACT_INVALID');
  const rollout = await rolloutRow(repo, request.rollout_id);
  check(rollout, 404, 'ROLLOUT_NOT_FOUND');
  const { policy } = await activePolicy(repo, rollout, now);
  const evaluation = await stageEvaluation(repo, rollout, policy, now);
  const targetStage = request.action === 'advance' ? nextStageOf(rollout.current_stage) : request.target_stage;
  const counters = await rolloutCounters(repo, rollout.rollout_id);
  const previewId = await derivedUuid('rollout-preview', { request_id: request.request_id, rollout_id: rollout.rollout_id, action: request.action });
  const expiresAt = now + 300000;
  const payload = { expected_revision: rollout.revision, expected_health_revision: rollout.health_revision,
    action: request.action, target_stage: targetStage, blockers: evaluation.blockers,
    assignment_ids: request.assignment_ids ?? null };
  const payloadRaw = canonical(payload);
  const payloadSha = await hashAutoV3('rollout-preview', payload);
  // preview_idはrequest由来の決定値。同一requestの再送は保存済み行を使い、
  // 別内容での衝突だけを409にする(他handlerのprior replay規則に揃える)。
  const existingPreview = await repo.db.prepare(
    'SELECT payload_sha256 FROM mcs_rollout_previews WHERE preview_id=?').bind(previewId).first();
  if (existingPreview) {
    check(existingPreview.payload_sha256 === payloadSha, 409, 'PREVIEW_CONFLICT');
  } else {
    await repo.db.prepare(
      `INSERT INTO mcs_rollout_previews(preview_id,rollout_id,action,actor_ref,payload,payload_sha256,expected_revision,expected_health_revision,expires_at,created_at)
       VALUES(?,?,?,?,?,?,?,?,?,?)`)
      .bind(previewId, rollout.rollout_id, request.action, await actorRef(admin), payloadRaw, payloadSha,
        rollout.revision, rollout.health_revision, expiresAt, now).run();
  }
  // RolloutPreview.cohort_sha256はnon-null契約。未seal(N=0)は決定的な派生値で表す。
  const cohortSha = rollout.cohort_sha256 ?? await hashAutoV3('empty-cohort', { rollout_id: rollout.rollout_id });
  return validateAutoValue({
    schema_version: 'mcs.rollout-preview.v3', request_id: request.request_id, request_nonce: request.request_nonce,
    preview_id: previewId, rollout_id: rollout.rollout_id, action: request.action,
    expected_revision: rollout.revision, health_revision: rollout.health_revision,
    authorization_epoch: rollout.authorization_epoch, current_stage: rollout.current_stage, current_status: rollout.status,
    target_stage: targetStage, policy_sha256: rollout.rollout_policy_sha256, cohort_sha256: cohortSha,
    counters, assignment_ids: request.assignment_ids, evaluation_sha256: payloadSha, blockers: evaluation.blockers,
    issued_at: now, expires_at: expiresAt }, { definition: 'RolloutPreview' });
}

// POST /admin/v3/mcs/rollouts/{activate,advance,pause,resume,cancel,exclude-unstarted}
// ROL08: action ID冪等・preview hash束縛・期待revision/health_revision/epoch CAS。
export async function rolloutAction(body, { repo, s, admin, now, env }) {
  const request = parseAutoInput(body, { definition: 'RolloutActionRequest' });
  check(s.tenant === 'self', 403, 'SCOPE_DENIED');
  check(await policyPermitted(repo, admin, env, now), 403, 'SCOPE_DENIED');
  check(ACTIONS.has(request.action), 400, 'CONTRACT_INVALID');
  check(REASON_CODES.has(request.reason_code), 400, 'CONTRACT_INVALID');
  const inputSha = await hashAutoV3('rollout-action', request);
  const prior = await repo.db.prepare('SELECT * FROM mcs_rollout_actions WHERE action_id=?').bind(request.action_id).first();
  if (prior) {
    check(prior.input_sha256 === inputSha && prior.rollout_id === request.rollout_id, 409, 'ACTION_CONFLICT');
    return JSON.parse(prior.receipt);
  }
  const rollout = await rolloutRow(repo, request.rollout_id);
  check(rollout, 404, 'ROLLOUT_NOT_FOUND');
  check(rollout.revision === request.expected_revision
    && rollout.health_revision === request.expected_health_revision
    && rollout.authorization_epoch === request.expected_authorization_epoch, 409, 'STATE_CONFLICT');
  await validPreview(repo, rollout, request, now);
  const { policy } = await activePolicy(repo, rollout, now);

  // ---- 状態遷移の決定 ----
  let nextStatus = rollout.status, nextStage = rollout.current_stage;
  let epochDelta = 0, pauseReason = rollout.pause_reason, prePause = rollout.pre_pause_status;
  const extraWrites = [];
  let auditAction = 'MCS_AUTO_ROLLOUT_ACTION';
  const unresolvedCount = async () => (rowsOf(await repo.db.prepare(
    `SELECT COUNT(*) AS c FROM mcs_auto_operations WHERE rollout_id=? AND phase IN ('signing_reserved','grant_issued','started','reported','unknown')`)
    .bind(rollout.rollout_id).all()))[0]?.c ?? 0;

  if (request.action === 'activate_self') {
    check(rollout.status === 'draft' && rollout.current_stage === 'self', 409, 'INVALID_TRANSITION');
    // ROL04: 同streamに未終結(active/awaiting_approval/paused/cancelling)のrolloutが
    // 残る間は後続を有効化しない。一意index(mcs_rollouts_active_scope)と同じ範囲。
    const streamOpen = await repo.db.prepare(
      `SELECT 1 FROM mcs_rollouts WHERE product=? AND trust_domain=? AND environment=? AND stream_id=?
       AND status IN ('active','awaiting_approval','paused','cancelling') AND rollout_id!=?`)
      .bind(rollout.product, rollout.trust_domain, rollout.environment, rollout.stream_id, rollout.rollout_id).first();
    check(!streamOpen, 409, 'STREAM_OCCUPIED');
    if (rollout.cohort_sealed === 0) {
      const createReq = JSON.parse(rollout.create_request_raw);
      const cohort = await planCohort(repo, {
        rolloutId: rollout.rollout_id, cohortId: rollout.cohort_id, allocationEpoch: rollout.allocation_epoch,
        policySha256: rollout.rollout_policy_sha256, publicationId: rollout.publication_id,
        trustDomain: rollout.trust_domain, environment: rollout.environment, streamId: rollout.stream_id,
        policy, pilotSet: new Set(createReq.pilot_tenants ?? []), env, now });
      if (cohort) {
        // freezeを別commitで先行させる(action commitのguardはseal後のrevisionを見る)
        const fw = [
          ...cohort.tenantRows.map(r => [TENANT_INSERT, r]),
          ...cohort.deviceRows.map(r => [DEVICE_INSERT, r]),
          [`UPDATE mcs_rollouts SET cohort_sha256=?,cohort_sealed=1,cohort_size=?,freeze_at=$NOW,revision=revision+1,updated_at=$NOW
            WHERE rollout_id=? AND status='draft' AND cohort_sealed=0 AND revision=? AND $COMMIT`,
            [cohort.cohortSha, cohort.cohortSize, rollout.rollout_id, rollout.revision]]];
        const fg = `EXISTS(SELECT 1 FROM mcs_rollouts WHERE rollout_id=? AND status='draft' AND cohort_sealed=0 AND revision=?)
          AND NOT EXISTS(SELECT 1 FROM mcs_rollout_tenants WHERE rollout_id=?)`;
        await repo.commit('self', autoAttemptId(), now, 'rollout_freeze', fg, [rollout.rollout_id, rollout.revision, rollout.rollout_id], fw,
          { admin: policyAuth(s, admin, env, now), audit: { action: 'MCS_AUTO_ROLLOUT_FREEZE', resource: rollout.rollout_id } });
        rollout.revision += 1; rollout.cohort_sha256 = cohort.cohortSha; rollout.cohort_sealed = 1;
      }
    }
    nextStatus = 'active';
    auditAction = 'MCS_AUTO_ROLLOUT_ACTIVATE_SELF';
  } else if (request.action === 'advance') {
    check(request.target_stage === null || request.target_stage === nextStageOf(rollout.current_stage), 409, 'INVALID_TRANSITION');
    if (rollout.status === 'active') {
      const evaluation = await stageEvaluation(repo, rollout, policy, now);
      // 新規対象0件のstageはreason_code=NO_NEW_TARGETSの明示skipで昇格を許す(08章)。
      check(evaluation.blockers.length === 0 || (stageSkippable(evaluation) && request.reason_code === 'NO_NEW_TARGETS'), 409, 'STAGE_NOT_READY');
      nextStatus = 'awaiting_approval'; epochDelta = 0;
      const evidenceId = await derivedUuid('rollout-evidence', { rollout_id: rollout.rollout_id, stage: rollout.current_stage, revision: rollout.revision });
      extraWrites.push([`INSERT INTO mcs_rollout_health_evidence(rollout_id,stage,evidence_id,aggregate_sha256,coverage,observed_from,observed_until,counts,health_revision,created_at)
        SELECT ?,?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
        [rollout.rollout_id, rollout.current_stage, evidenceId, await hashAutoV3('stage-evidence', evaluation),
          canonical({ verified: evaluation.verified, blockers: [] }), now - 1, now, canonical({ verified: evaluation.verified }),
          rollout.health_revision + 1, now]]);
      epochDelta = 0;
      auditAction = 'MCS_AUTO_ROLLOUT_AWAITING_APPROVAL';
    } else if (rollout.status === 'awaiting_approval') {
      const next = nextStageOf(rollout.current_stage);
      if (next === null) {
        nextStatus = 'completed';
      } else {
        const issued = await issueStageAssignments(repo, rollout, policy, next, now);
        extraWrites.push(...issued.writes);
        nextStage = next; nextStatus = 'active'; epochDelta = 1;
      }
      auditAction = 'MCS_AUTO_ROLLOUT_ADVANCE';
    } else check(false, 409, 'INVALID_TRANSITION');
  } else if (request.action === 'pause') {
    check(['active', 'awaiting_approval'].includes(rollout.status), 409, 'INVALID_TRANSITION');
    nextStatus = 'paused'; prePause = rollout.status; pauseReason = request.reason_code; epochDelta = 1;
    auditAction = 'MCS_AUTO_ROLLOUT_PAUSE';
  } else if (request.action === 'resume') {
    check(rollout.status === 'paused' && rollout.pre_pause_status !== null, 409, 'INVALID_TRANSITION');
    check(request.reason_code === 'CAUSE_RESOLVED', 409, 'INVALID_TRANSITION');
    nextStatus = rollout.pre_pause_status; prePause = null; pauseReason = null; epochDelta = 1;
    auditAction = 'MCS_AUTO_ROLLOUT_RESUME';
  } else if (request.action === 'cancel') {
    check(!['cancelled', 'completed'].includes(rollout.status), 409, 'INVALID_TRANSITION');
    const unresolved = await unresolvedCount();
    nextStatus = unresolved > 0 ? 'cancelling' : 'cancelled'; epochDelta = 1; pauseReason = request.reason_code;
    auditAction = 'MCS_AUTO_ROLLOUT_CANCEL';
  } else if (request.action === 'exclude_unstarted') {
    check(rollout.status === 'active' || rollout.status === 'awaiting_approval', 409, 'INVALID_TRANSITION');
    check(request.assignment_ids.length >= 1, 400, 'CONTRACT_INVALID');
    check(new Set(request.assignment_ids).size === request.assignment_ids.length, 409, 'ASSIGNMENT_DUPLICATE');
    const marks = request.assignment_ids.map(() => '?').join(',');
    const targets = rowsOf(await repo.db.prepare(
      `SELECT assignment_id,status FROM mcs_rollout_assignments WHERE rollout_id=? AND assignment_id IN (${marks})`)
      .bind(rollout.rollout_id, ...request.assignment_ids).all());
    check(targets.length === request.assignment_ids.length, 409, 'ASSIGNMENT_NOT_FOUND');
    check(targets.every(t => t.status === 'assigned'), 409, 'ASSIGNMENT_NOT_UNSTARTED');
    // reason_codeで延期(deferred)と除外(excluded)を書き分ける。OFFLINE_BEFORE_GRANTは
    // 後で再加入を見込む延期、その他は恒久的な除外として記録する。
    const excludedStatus = request.reason_code === 'OFFLINE_BEFORE_GRANT' ? 'deferred_no_grant' : 'excluded_before_grant';
    for (const id of request.assignment_ids) {
      extraWrites.push([`UPDATE mcs_rollout_assignments SET status=? WHERE assignment_id=? AND rollout_id=? AND status='assigned' AND $COMMIT`,
        [excludedStatus, id, rollout.rollout_id]]);
    }
    epochDelta = 0;
    auditAction = 'MCS_AUTO_ROLLOUT_EXCLUDE_UNSTARTED';
  }

  // ---- 単一commit: rollout UPDATE + 副作用 + action receipt ----
  // receiptはcommit前に確定する。counterは現値へ本actionの既知差分だけを足す
  // (assignment発行=advance、defer=exclude_unstarted。operation系は本actionで不変)。
  const newRevision = rollout.revision + 1;
  const newEpoch = rollout.authorization_epoch + epochDelta;
  const healthBump = request.action === 'advance' && rollout.status === 'active' ? 1 : 0;
  const newHealthRevision = rollout.health_revision + healthBump;
  const countersNow = await rolloutCounters(repo, rollout.rollout_id);
  const countersAfter = { ...countersNow };
  if (request.action === 'advance' && rollout.status === 'awaiting_approval' && nextStage !== rollout.current_stage) {
    countersAfter.device_assigned += extraWrites.filter(w => w[0].includes('mcs_rollout_assignments')).length;
  }
  if (request.action === 'exclude_unstarted') {
    if (request.reason_code === 'OFFLINE_BEFORE_GRANT') countersAfter.deferred_no_grant += request.assignment_ids.length;
    else countersAfter.excluded_before_grant += request.assignment_ids.length;
  }
  const receipt = validateAutoValue({
    schema_version: 'mcs.rollout-admin-receipt.v3', request_id: request.action_id,
    request_nonce: request.request_nonce, rollout_id: rollout.rollout_id, action_sha256: inputSha,
    revision: newRevision, health_revision: newHealthRevision, authorization_epoch: newEpoch,
    stage: nextStage, status: nextStatus, cohort_sha256: rollout.cohort_sha256, counters: countersAfter, accepted_at: now,
  }, { definition: 'RolloutAdminReceipt' });
  const writes = [
    [`UPDATE mcs_rollouts SET status=?,current_stage=?,revision=?,authorization_epoch=?,health_revision=?,pause_reason=?,pre_pause_status=?,updated_at=$NOW
      WHERE rollout_id=? AND revision=? AND health_revision=? AND authorization_epoch=? AND status=? AND $COMMIT`,
      [nextStatus, nextStage, newRevision, newEpoch, newHealthRevision, pauseReason, prePause,
        rollout.rollout_id, rollout.revision, rollout.health_revision, rollout.authorization_epoch, rollout.status]],
    ...extraWrites,
    [`INSERT INTO mcs_rollout_actions(action_id,rollout_id,actor_ref,auth_binding,input_sha256,preview_id,preview_sha256,before_epoch,after_epoch,reason,receipt,created_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
      [request.action_id, rollout.rollout_id, await actorRef(admin),
        canonical({ issuer: admin.issuer, subject: admin.subject, expires_at: admin.expiresAt }),
        inputSha, null, request.preview_sha256, rollout.authorization_epoch, newEpoch, request.reason_code,
        canonical(receipt), now]],
  ];
  let guard = `EXISTS(SELECT 1 FROM mcs_rollouts WHERE rollout_id=? AND revision=? AND health_revision=? AND authorization_epoch=? AND status=?)`;
  const guardArgs = [rollout.rollout_id, rollout.revision, rollout.health_revision, rollout.authorization_epoch, rollout.status];
  if (request.action === 'cancel' && nextStatus === 'cancelled') {
    guard += ` AND NOT EXISTS(SELECT 1 FROM mcs_auto_operations WHERE rollout_id=? AND phase IN ('signing_reserved','grant_issued','started','reported','unknown'))`;
    guardArgs.push(rollout.rollout_id);
  }
  try {
    await repo.commit('self', autoAttemptId(), now, 'rollout_action', guard, guardArgs, writes,
      { admin: policyAuth(s, admin, env, now), audit: { action: auditAction, resource: rollout.rollout_id } });
  } catch (error) {
    const done = await repo.db.prepare('SELECT * FROM mcs_rollout_actions WHERE action_id=?').bind(request.action_id).first();
    if (done && done.input_sha256 === inputSha) return JSON.parse(done.receipt);
    throw error;
  }
  return receipt;
}

// stage内waveの状態機械をscheduled経路で進める。
// forming→active: 最初の非completed waveを開く(先行waveは全てcompleted)。
// active→soaking: wave内operationの未解決phaseが0件。
// soaking→completed: 全member assignmentがcompleted/cancelled/deferred/excludedで、
//   verified member全員のhealthy_since+soak_ms<=now。verified 0件のwaveは自動完了しない。
// 1passにつきrollout毎1遷移まで(soakは時間尺度が大きく連鎖は次回passで収束する)。
async function transitionWave(repo, rollout, wave, to, now, soakUntil = null) {
  const guard = `EXISTS(SELECT 1 FROM mcs_rollout_waves WHERE rollout_id=? AND stage=? AND wave_index=? AND state=? AND revision=?)`;
  await repo.commit('self', autoAttemptId(), now, 'wave_transition', guard,
    [rollout.rollout_id, rollout.current_stage, wave.wave_index, wave.state, wave.revision],
    [[`UPDATE mcs_rollout_waves SET state=?,revision=revision+1,soak_until=COALESCE(?,soak_until) WHERE rollout_id=? AND stage=? AND wave_index=? AND $COMMIT`,
      [to, soakUntil, rollout.rollout_id, rollout.current_stage, wave.wave_index]]],
    { audit: { action: 'MCS_AUTO_WAVE_' + to.toUpperCase(), resource: rollout.rollout_id } });
}

export async function reconcileRolloutWaves(repo, tenant, now, { limit = 50 } = {}) {
  if (!await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='mcs_rollout_waves'").first()) return 0;
  // mcs_rolloutsはtenant横断のグローバル表(管理commitは常に'self'スコープ)。
  const rollouts = rowsOf(await repo.db.prepare(
    `SELECT * FROM mcs_rollouts WHERE status IN ('active','awaiting_approval') ORDER BY rollout_id LIMIT ?`)
    .bind(limit).all());
  let moved = 0;
  for (const rollout of rollouts) {
    let soakMs = 3600000;
    try { soakMs = (await activePolicy(repo, rollout, now)).policy.wave_soak_ms ?? soakMs; } catch { continue; }
    const waves = rowsOf(await repo.db.prepare(
      `SELECT * FROM mcs_rollout_waves WHERE rollout_id=? AND stage=? ORDER BY wave_index`)
      .bind(rollout.rollout_id, rollout.current_stage).all());
    const frontier = waves.find(w => w.state !== 'completed');
    if (!frontier) continue;
    try {
      if (frontier.state === 'forming') {
        await transitionWave(repo, rollout, frontier, 'active', now); moved++;
      } else if (frontier.state === 'active') {
        const pending = await repo.db.prepare(
          `SELECT COUNT(*) AS c FROM mcs_auto_operations o JOIN mcs_rollout_assignments a ON a.assignment_id=o.assignment_id
           WHERE a.rollout_id=? AND a.assigned_stage=? AND a.wave_index=?
           AND o.phase IN ('signing_reserved','grant_issued','started','reported','unknown')`)
          .bind(rollout.rollout_id, rollout.current_stage, frontier.wave_index).first();
        // 未開始(assigned)・実行中(in_progress)のmemberが残るwaveをsoakingへ進めると
        // select/startが永久に閉じる(遷移は前進のみ)。未START分はexclude等で整理するまではactiveのまま。
        const unstarted = await repo.db.prepare(
          `SELECT COUNT(*) AS c FROM mcs_rollout_assignments
           WHERE rollout_id=? AND assigned_stage=? AND wave_index=? AND status IN ('assigned','in_progress')`)
          .bind(rollout.rollout_id, rollout.current_stage, frontier.wave_index).first();
        if ((pending?.c ?? 0) === 0 && (unstarted?.c ?? 0) === 0) { await transitionWave(repo, rollout, frontier, 'soaking', now, now + soakMs); moved++; }
      } else if (frontier.state === 'soaking') {
        const members = rowsOf(await repo.db.prepare(
          `SELECT status,tenant_id,installation_id,device_id,current_operation_id FROM mcs_rollout_assignments
           WHERE rollout_id=? AND assigned_stage=? AND wave_index=?`)
          .bind(rollout.rollout_id, rollout.current_stage, frontier.wave_index).all());
        const open = members.filter(m => !['completed', 'cancelled', 'deferred_no_grant', 'excluded_before_grant'].includes(m.status));
        const verified = members.filter(m => m.status === 'completed');
        if (open.length !== 0 || verified.length === 0) continue;
        let soakOk = true;
        for (const m of verified) {
          const head = m.current_operation_id
            ? await repo.db.prepare('SELECT healthy_since FROM mcs_auto_health_heads WHERE tenant_id=? AND device_id=? AND operation_id=?')
              .bind(m.tenant_id, m.device_id, m.current_operation_id).first() : null;
          if (!head || head.healthy_since === null || head.healthy_since + soakMs > now) { soakOk = false; break; }
        }
        if (soakOk) { await transitionWave(repo, rollout, frontier, 'completed', now); moved++; }
      }
    } catch { /* CAS負けやpolicy期限切れは次回passで収束する */ }
  }
  return moved;
}

// ROL07自動停止: 同release内でoutcome unknownまたは期待verified端末のhealth gapが
// policy.max_health_gap_msを超えたら、新規grantを止めるためrolloutをpauseし
// authorization_epochを増分する。pre-startの単発失敗(released_prestart/cancelled)や
// 未だ結果未着のstartedは対象外。pauseは後続配信の停止であり、発行済みgrantの
// 有限結果保存は妨害しない。再開はoperatorのresume(CAUSE_RESOLVED)のみ。
export async function detectRolloutAutoPause(repo, tenant, now, { limit = 50 } = {}) {
  if (!await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='mcs_rollouts'").first()) return 0;
  const rollouts = rowsOf(await repo.db.prepare(
    `SELECT * FROM mcs_rollouts WHERE status IN ('active','awaiting_approval') ORDER BY rollout_id LIMIT ?`)
    .bind(limit).all());
  let paused = 0;
  for (const rollout of rollouts) {
    let reason = null;
    const unknown = await repo.db.prepare(
      `SELECT COUNT(*) AS c FROM mcs_auto_operations WHERE rollout_id=? AND phase='unknown'`)
      .bind(rollout.rollout_id).first();
    if ((unknown?.c ?? 0) > 0) reason = 'ROL07_OUTCOME_UNKNOWN';
    if (reason === null) {
      let gapMs = 3600000;
      try { gapMs = (await activePolicy(repo, rollout, now)).policy.max_health_gap_ms ?? gapMs; } catch { continue; }
      const verified = rowsOf(await repo.db.prepare(
        `SELECT tenant_id,device_id,operation_id,updated_at FROM mcs_auto_operations
         WHERE rollout_id=? AND phase='verified'`).bind(rollout.rollout_id).all());
      for (const op of verified) {
        const head = await repo.db.prepare(
          `SELECT status,received_at,healthy_since FROM mcs_auto_health_heads WHERE tenant_id=? AND device_id=? AND operation_id=?`)
          .bind(op.tenant_id, op.device_id, op.operation_id).first();
        const freshHealthy = head !== null && head.status === 'healthy' && head.received_at >= now - gapMs;
        // 非healthy報告が連続して届いている間もgapとして扱う: 基準は最後に
        // healthy区間が確認できた時点(headが無ければverified確定時)。
        const since = head === null ? op.updated_at
          : (head.status === 'healthy' ? head.received_at : (head.healthy_since ?? op.updated_at));
        if (!freshHealthy && now - since > gapMs) { reason = 'ROL07_HEALTH_GAP'; break; }
      }
    }
    // ROL07: 発行済みgrantの結果が完了期限(expires_at)を過ぎても未着ならpauseする。
    if (reason === null) {
      const staleGrant = await repo.db.prepare(
        `SELECT COUNT(*) AS c FROM mcs_auto_operations WHERE rollout_id=? AND phase='grant_issued' AND expires_at<=?`)
        .bind(rollout.rollout_id, now).first();
      if ((staleGrant?.c ?? 0) > 0) reason = 'ROL07_GRANT_RESULT_TIMEOUT';
    }
    if (reason === null) continue;
    const guard = `EXISTS(SELECT 1 FROM mcs_rollouts WHERE rollout_id=? AND status IN ('active','awaiting_approval') AND revision=?)`;
    try {
      await repo.commit('self', autoAttemptId(), now, 'rollout_autopause', guard,
        [rollout.rollout_id, rollout.revision],
        [[`UPDATE mcs_rollouts SET status='paused',pre_pause_status=status,pause_reason=?,
            authorization_epoch=authorization_epoch+1,revision=revision+1,updated_at=$NOW
          WHERE rollout_id=? AND $COMMIT`, [reason, rollout.rollout_id]]],
        { audit: { action: 'MCS_AUTO_ROLLOUT_AUTO_PAUSE', resource: rollout.rollout_id } });
      paused++;
    } catch { /* CAS負けは次回passで収束する */ }
  }
  return paused;
}
