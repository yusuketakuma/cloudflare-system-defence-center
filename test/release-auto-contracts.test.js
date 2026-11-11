import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { digest } from '../src/security.js';
import { canonical } from '../fleet/support/contracts.js';
import { parseAutoInput, validateAutoValue, canonicalAuto, hashAutoV3, AUTO_LIMITS } from '../fleet/releases/auto/contracts.js';
import { signAutoPayload, verifyAutoEnvelope } from '../fleet/releases/auto/signatures.js';

const DIR = new URL('../contracts/mcs-auto/v3/examples/', import.meta.url);
const fixtures = readdirSync(DIR).filter(f => f.endsWith('.json') && f !== 'negative-vectors.json')
  .map(f => JSON.parse(readFileSync(new URL(f, DIR), 'utf8')));
const negatives = JSON.parse(readFileSync(new URL('negative-vectors.json', DIR), 'utf8')).vectors;
const same = (a, b) => canonical(a) === canonical(b);
const fixed = (fn, ...args) => assert.throws(fn, e => typeof e?.status === 'number' && !(e instanceof TypeError), undefined, 'native TypeError leaked');

// context非依存semanticを実装済みのdefinition。残りは機能module側の照合待ち。
const SEMANTIC_COVERED = new Set(['Offer', 'StartGrant', 'Outcome', 'FileIdentity', 'MaintenanceWindow',
  'RolloutPolicy', 'StandingConsent', 'ConsentPreview', 'EnrollmentProposalRequest']);

test('positive fixtures: 全exampleがdefinitionへ適合しcanonical往復が一致する', () => {
  assert.ok(fixtures.length >= 15);
  for (const fx of fixtures) {
    const parsed = parseAutoInput(JSON.stringify(fx.data), { definition: fx.definition });
    assert.ok(same(parsed, fx.data), `${fx.definition} canonical mismatch`);
    const c = canonicalAuto(parsed, { definition: fx.definition });
    assert.ok(same(parseAutoInput(c, { definition: fx.definition }), fx.data));
    validateAutoValue(fx.data, { definition: fx.definition });
  }
});

test('negative vectors: structure層は全件CONTRACT_INVALID、semantic層は実装済み範囲を拒否', () => {
  const pending = [];
  for (const v of negatives) {
    const covered = v.reject_layer === 'structure' || SEMANTIC_COVERED.has(v.definition);
    if (!covered) { pending.push(`${v.id}(${v.definition})`); continue; }
    fixed(() => parseAutoInput(JSON.stringify(v.data), { definition: v.definition }), v.id);
  }
  // context照合(SEM02–11,14–17,19–23,27–34)は機能module実装時に個別vectorで固定する。
  // ReleaseAcceptanceの4件はSEM04–06の署名・実測・承認証拠との照合が必要で、publication側(C5)で固定する。
  assert.deepEqual(pending.sort(), ['duplicate_lane(ReleaseAcceptance)', 'full_run_wrong_sha(ReleaseAcceptance)',
    'reused_without_review(ReleaseAcceptance)', 'unresolved_failure(ReleaseAcceptance)'].sort());
});

test('ENC01 input guards: byte/depth/node/数値/重複key/未知fieldを拒否', () => {
  const fx = fixtures.find(f => f.definition === 'Offer');
  const raw = JSON.stringify(fx.data);
  fixed(() => parseAutoInput(' '.repeat(AUTO_LIMITS.input_bytes + 1) + raw, { definition: 'Offer' }));
  fixed(() => parseAutoInput(raw, { definition: 'NoSuchDef' }));
  fixed(() => parseAutoInput('{"schema_version":"mcs.offer.v3","schema_version":"mcs.offer.v3"}', { definition: 'Offer' }));
  fixed(() => parseAutoInput(raw.replace('"rollout_epoch":1', '"rollout_epoch":1.5'), { definition: 'Offer' }));
  fixed(() => parseAutoInput(raw.replace('"rollout_epoch":1', '"rollout_epoch":-0'), { definition: 'Offer' }));
  fixed(() => parseAutoInput(raw.replace('"status":"candidate"', '"status":"candidate","extra":1'), { definition: 'Offer' }));
  let deep = '1'; for (let i = 0; i < AUTO_LIMITS.depth + 2; i++) deep = `[${deep}]`;
  fixed(() => parseAutoInput(deep, { definition: 'Offer' }));
});

test('R10: FileIdentity.inodeは0を拒否しUInt64境界を保持、入れ子DTOにもsemantic適用', () => {
  const fx = fixtures.find(f => f.definition === 'FileIdentity').data;
  const parse = (inode, wrap = false) => {
    const identity = { ...fx, inode };
    const doc = wrap
      ? { logical_id: 'release-owner.json', identity, sha256: 'a'.repeat(64) }
      : identity;
    return parseAutoInput(JSON.stringify(doc), { definition: wrap ? 'PrivateFileWitness' : 'FileIdentity' });
  };
  parse('1');
  parse('18446744073709551615'); // 2^64-1
  parse('18446744073709551614'); // positive fixture値
  for (const bad of ['0', '18446744073709551616', '00', '-1', '0\n', '1\n', ' 1', '1 ', '1\t']) {
    fixed(() => parse(bad), bad);
    fixed(() => parse(bad, true), `${bad} nested`);
  }
  // inode以外のUInt64Decimal項目(device等)も同じ型経路で末尾LFを拒否する
  fixed(() => parseAutoInput(JSON.stringify({ ...fx, device: '1\n' }), { definition: 'FileIdentity' }));
  parse('1', true);
  parse('18446744073709551615', true);
  // UInt64Decimalを直接definition指定した入口(root)でも同一検査を通る（r17/r19）
  assert.equal(parseAutoInput('"1"', { definition: 'UInt64Decimal' }), '1');
  for (const bad of ['0\n', '1\n', ' 1', '1 ', '1\t', '00', '-1']) {
    fixed(() => parseAutoInput(JSON.stringify(bad), { definition: 'UInt64Decimal' }), `direct ${JSON.stringify(bad)}`);
  }
});

test('R21: RolloutPolicyのstage順序/bp/health関係/時刻を直接・入れ子で拒否', () => {
  const fx = fixtures.find(f => f.definition === 'RolloutPolicy').data;
  const parse = (over, wrap = false) => {
    const policy = { ...fx, ...over };
    const doc = wrap
      ? { schema_version: 'mcs.policy-preview-request.v3', request_id: '10000000-0000-4000-8000-000000000099',
          request_nonce: 'a'.repeat(64), action: 'approve', policy, expected_policy_revision: 0 }
      : policy;
    return parseAutoInput(JSON.stringify(doc), { definition: wrap ? 'PolicyPreviewRequest' : 'RolloutPolicy' });
  };
  parse({});
  parse({}, true);
  const bad = [
    { stages: [...fx.stages].reverse() },
    { stages: [fx.stages[0], fx.stages[0], ...fx.stages.slice(2)] },
    { stages: fx.stages.slice(0, 4) },
    { stages: fx.stages.map((s, i) => i === 2 ? { ...s, cumulative_basis_points: 999 } : s) },
    { max_health_gap_ms: fx.health_interval_ms - 1, max_health_observation_age_ms: 200000 },
    { max_health_gap_ms: 700000, max_health_observation_age_ms: 800000 },
    { issued_at: fx.expires_at },
  ];
  for (const over of bad) {
    fixed(() => parse(over), JSON.stringify(over).slice(0, 80));
    fixed(() => parse(over, true), `nested ${JSON.stringify(over).slice(0, 60)}`);
  }
});

test('hashAutoV3: domain分離canonical hashが仕様式と一致する', async () => {
  const value = { b: [1, 'x'], a: null };
  const expected = await digest('MCS-AUTO-v3\nprobe\n' + canonical(value));
  assert.equal(await hashAutoV3('probe', value), expected);
  assert.match(expected, /^[0-9a-f]{64}$/);
  await assert.rejects(hashAutoV3('Bad Kind', value));
});

// --- signature envelope ---
const b64u = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const unb64u = s => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));

test('sign/verify round-trip: purpose pin・expected照合・改竄拒否', async () => {
  const offer = fixtures.find(f => f.definition === 'Offer').data;
  // pinのspkiはrsaEncryption OID必須（既存SPKI検査）。RSASSA-PKCS1-v1_5鍵で生成し、
  // 署名側は同一RSAパラメータをJWK経由でRSA-PSS importする。
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const kid = await digest(spki);
  const pin = { kid, purposes: ['mcs-auto-offer-v3'], spki: b64u(spki), not_before: 0, expires_at: 9007199254740991 };
  const now = Date.now();
  const envelope = await signAutoPayload(offer, { purpose: 'mcs-auto-offer-v3', kid, privateJwk, pins: [pin], now });
  const expected = { request_id: offer.request_id, scope: offer.scope, profile_sha256: offer.profile_sha256 };
  const payload = await verifyAutoEnvelope(envelope, { purpose: 'mcs-auto-offer-v3', pins: [pin], expected, now });
  assert.ok(same(payload, offer));
  // purpose違い・expected改竄・signature改竄を拒否
  await assert.rejects(verifyAutoEnvelope(envelope, { purpose: 'mcs-auto-grant-v3', pins: [pin], expected, now }), e => e.code === 'SIGNATURE_INVALID');
  await assert.rejects(verifyAutoEnvelope(envelope, { purpose: 'mcs-auto-offer-v3', pins: [pin], expected: { request_id: '0'.repeat(8) + '-0000-4000-8000-000000000000' }, now }), e => e.status === 403 && e.code === 'SCOPE_MISMATCH');
  const tampered = { ...envelope, signature: envelope.signature.slice(0, -2) + (envelope.signature.endsWith('A') ? 'B' : 'A') };
  await assert.rejects(verifyAutoEnvelope(tampered, { purpose: 'mcs-auto-offer-v3', pins: [pin], expected, now }), e => e.status === 401);
  // 非canonical payload・未知purposeを拒否
  const badInner = { alg: 'PS256', kid, purpose: 'mcs-auto-offer-v3', payload: b64u(new TextEncoder().encode('{"b":1,"a":2}')), signature: envelope.signature };
  await assert.rejects(verifyAutoEnvelope(badInner, { purpose: 'mcs-auto-offer-v3', pins: [pin], expected, now }));
  await assert.rejects(signAutoPayload(offer, { purpose: 'sdc.support.intent.v1', kid, privateJwk, pins: [pin], now }));
});

test('AT035: 署名pin新旧chain併存受理・未pin鍵と未来not_before拒否', async () => {
  const offer = fixtures.find(f => f.definition === 'Offer').data;
  const mk = async () => {
    const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
    return { kid: await digest(spki), spki: b64u(spki), privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey) };
  };
  const now = Date.now(), MAX = 9007199254740991;
  const oldK = await mk(), newK = await mk(), rogueK = await mk(), futureK = await mk();
  const pinOf = (k, not_before = 0, expires_at = MAX) => ({ kid: k.kid, purposes: ['mcs-auto-offer-v3'], spki: k.spki, not_before, expires_at });
  // rotation threshold期: 旧pinと新pinが併存し、どちらの鍵の署名も受理される
  const pins = [pinOf(oldK), pinOf(newK)];
  const expected = { request_id: offer.request_id };
  for (const k of [oldK, newK]) {
    const env = await signAutoPayload(offer, { purpose: 'mcs-auto-offer-v3', kid: k.kid, privateJwk: k.privateJwk, pins, now });
    await verifyAutoEnvelope(env, { purpose: 'mcs-auto-offer-v3', pins, expected, now });
  }
  // 自己提示の新key(pin一覧に無いkidで正しく署名)は拒否
  const roguePin = pinOf(rogueK);
  const envRogue = await signAutoPayload(offer, { purpose: 'mcs-auto-offer-v3', kid: rogueK.kid, privateJwk: rogueK.privateJwk, pins: [roguePin], now });
  await assert.rejects(verifyAutoEnvelope(envRogue, { purpose: 'mcs-auto-offer-v3', pins, expected, now }));
  // not_beforeが未来のpinはpayload.issued_atがそれより前なら拒否
  // (署名時は同一kidの緩和pinで生成し、検証側の厳格pinでwindow拒否を確認)
  const futurePin = pinOf(futureK, now + 86400000);
  const envFuture = await signAutoPayload(offer, { purpose: 'mcs-auto-offer-v3', kid: futureK.kid, privateJwk: futureK.privateJwk, pins: [pinOf(futureK)], now });
  await assert.rejects(verifyAutoEnvelope(envFuture, { purpose: 'mcs-auto-offer-v3', pins: [futurePin], expected, now }));
});

test('AT101: v1/v2系schema_versionのv3契ordinate投入を拒否する', async () => {
  const offer = fixtures.find(f => f.definition === 'Offer').data;
  // v3 routeが解釈するのはmcs.*.v3のみ。旧版schema_versionはcontract parseで拒否される
  for (const sv of ['mcs.offer.v2', 'mcs.offer.v1', 'sdc.release.core.v1', 'mcs.offer.v3.extra']) {
    assert.throws(() => parseAutoInput({ ...offer, schema_version: sv }, { definition: 'Offer' }), undefined, sv);
  }
  // 対照: 正規v3 payloadは受理される
  assert.ok(parseAutoInput({ ...offer }, { definition: 'Offer' }));
});

// AT038: signed payload 8KiB・envelope input 16KiBの境界を契約層で検証。
// 署名payloadのcanonical JSONが8192 bytesを超えるenvelope、および
// envelope全体が16384 bytesを超える入力は受理されない。
// (catalog/profile分離の製品側適用はMCS責務 — ここではwire境界を固定)
test('AT038: payload 8KiB・envelope 16KiB境界を拒否する', async () => {
  const offer = fixtures.find(f => f.definition === 'Offer').data;
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const kid = await digest(spki);
  const pin = { kid, purposes: ['mcs-auto-offer-v3'], spki: b64u(spki), not_before: 0, expires_at: 9007199254740991 };
  const now = Date.now();
  const envelope = await signAutoPayload(offer, { purpose: 'mcs-auto-offer-v3', kid, privateJwk, pins: [pin], now });
  const expected = { request_id: offer.request_id };
  // 対照: 正規envelopeは受理
  await verifyAutoEnvelope(envelope, { purpose: 'mcs-auto-offer-v3', pins: [pin], expected, now });
  // payload fieldのschema上限maxLength=10923は8192 bytesのbase64url表現
  // 上限と一致するため、8KiB超payloadはschema層で拒否される(decode側の
  // 8192上限は多層防御)。10924文字のbase64url適合文字列で境界超過を確認。
  const bigPayload = 'A'.repeat(10924);
  await assert.rejects(verifyAutoEnvelope({ ...envelope, payload: bigPayload }, { purpose: 'mcs-auto-offer-v3', pins: [pin], expected, now }));
  // 対照: 上限内のpayload fieldはschemaを通過する(署名不一致で後段拒否)
  const edgePayload = 'A'.repeat(10923);
  await assert.rejects(verifyAutoEnvelope({ ...envelope, payload: edgePayload }, { purpose: 'mcs-auto-offer-v3', pins: [pin], expected, now }),
    e => !(e instanceof TypeError));
  // envelope全体が16KiB超の入力はinput_bytes境界で拒否
  const hugeInput = JSON.stringify({ ...envelope, padding: 'x'.repeat(20000) });
  assert.ok(hugeInput.length > 16384);
  await assert.rejects(verifyAutoEnvelope(JSON.parse(hugeInput), { purpose: 'mcs-auto-offer-v3', pins: [pin], expected, now }));
});

// AT099: CONTRACT_MANIFEST.jsonの自己整合 — 全entryのpath/size/sha256が
// 実ファイルと一致し、bundle_digestが仕様の計算式で再現できることを検証。
// 1byteの転記漏れ・版ずれをこの試験が検出する(両repo mirror間のbyte比較は
// cross-repo CIの責務で、本試験はmanifest⇔実ファイルの整合を担保する)。
test('AT099: CONTRACT_MANIFESTのentry hashとbundle_digestを再計算で検証する', async () => {
  const { createHash } = await import('node:crypto');
  const base = new URL('../contracts/mcs-auto/v3/', import.meta.url);
  const manifest = JSON.parse(readFileSync(new URL('CONTRACT_MANIFEST.json', base), 'utf8'));
  const sha256 = b => createHash('sha256').update(b).digest('hex');
  // entriesはpath昇順がcanonical形
  const sorted = [...manifest.entries].sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  assert.deepEqual(manifest.entries.map(e => e.path), sorted.map(e => e.path), 'entriesがpath昇順でない');
  for (const e of manifest.entries) {
    const bytes = readFileSync(new URL(e.path, base));
    assert.equal(bytes.length, e.size, `${e.path} size不一致`);
    assert.equal(sha256(bytes), e.sha256, `${e.path} sha256不一致(1byte差異を含む)`);
  }
  // bundle_digest = SHA256("MCS-CONTRACT-BUNDLE-v3\n" + JSON(entries昇順,
  // sort_keys=true, ensure_ascii=true, separators=(",",":")))。
  // JSのJSON.stringifyは挿入順を保つため、key昇順(path<sha256<size)で明示構築する。
  const entryJson = '[' + sorted.map(e => `{"path":${JSON.stringify(e.path)},"sha256":${JSON.stringify(e.sha256)},"size":${e.size}}`).join(',') + ']';
  const digest = createHash('sha256').update('MCS-CONTRACT-BUNDLE-v3\n' + entryJson, 'utf8').digest('hex');
  assert.equal(digest, manifest.bundle_digest, 'bundle_digestが仕様計算と不一致');
});
