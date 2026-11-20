import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { digest } from '../src/security.js';
import { canonical } from '../fleet/support/contracts.js';
import { AUTO_PURPOSES } from '../fleet/releases/auto/contracts.js';
import { signAutoPayload, verifyAutoEnvelope } from '../fleet/releases/auto/signatures.js';

// G03: v3 auto署名familyの鍵用途分離。全11 purposeについて、用途を含まないpin・
// 別purpose宛の検証・envelope purpose書換・用途外pinでの署名を拒否することを固定する。
// mcs-rollout-policy-v3は契約上のpurposeとして公開APIで署名可能だが、現行fleetコードに
// 呼出経路はない(結線の要否は契約側の判断事項で、本試験は署名APIの用途分離のみを対象)。
const DIR = new URL('../contracts/mcs-auto/v3/examples/', import.meta.url);
const examples = readdirSync(DIR).filter(f => f.endsWith('.json') && f !== 'negative-vectors.json').sort()
  .map(f => JSON.parse(readFileSync(new URL(f, DIR), 'utf8')));
const fixture = name => examples.find(f => f.definition === name).data;
const same = (a, b) => canonical(a) === canonical(b);
const b64u = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const NOW = Date.now(), MAX = 9007199254740991;
const U = n => `10000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const H = n => n.toString(16).padStart(64, '0');

// exampleを持たないdefinitionはschema必須項目を合成値で構成する。
const consent = fixture('StandingConsent');
const SCOPE = consent.scope, PROFILE = consent.profile;
const opStatus = {
  schema_version: 'mcs.operation-status.v3', request_id: U(101), request_nonce: H(1),
  scope: SCOPE, operation_id: U(102), kind: 'start', object_id: U(103),
  object_sha256: null, state: 'pending', issued_at: NOW, expires_at: NOW + 300000,
};
const publishPlan = {
  schema_version: 'mcs.publish-plan.v3', publication_id: U(104),
  request: {
    schema_version: 'mcs.build-request.v3', request_id: H(2), source: fixture('ReleaseAcceptance').source,
    acceptance_id: U(105), acceptance_sha256: H(3), upstream_run_id: null, upstream_run_attempt: null,
    publisher_source_commit: 'b'.repeat(40), publisher_policy_sha256: H(4), created_at: NOW,
  },
  release: fixture('StartGrant').target, profile_sha256s: [PROFILE.profile_sha256],
  assets: [0, 1, 2, 3, 4].map(i => ({
    name: `synthetic-${i}.bin`, sha256: H(10 + i), size: 128 + i, media_type: 'application/octet-stream',
  })),
  asset_set_sha256: H(9), github_release_id: null, revision: 1, fencing_token: 1,
  phase: 'packaged', issued_at: NOW, expires_at: NOW + 60000,
};
const consentPreview = {
  schema_version: 'mcs.consent-preview.v3', request_id: U(106), request_nonce: H(6),
  preview_id: U(107), central_proposal_id: U(108), scope: SCOPE, profile: PROFILE,
  central_policy_id: consent.central_policy_id, central_policy_sha256: consent.central_policy_sha256,
  policy_epoch: consent.policy_epoch, local_consent_epoch: consent.local_consent_epoch,
  timezone: consent.timezone, windows: consent.windows,
  max_prepare_seconds: consent.max_prepare_seconds,
  max_prepare_attempts_24h: consent.max_prepare_count_24h,
  max_prepare_seconds_24h: consent.max_prepare_seconds_24h,
  early_adopter: consent.early_adopter, allowed_class: 'code-only-compatible',
  consent_expires_at: consent.expires_at, issued_at: NOW, expires_at: NOW + 300000,
  rollout_policy_sha256: consent.rollout_policy_sha256,
};
const consentReceipt = {
  schema_version: 'mcs.consent-receipt.v3', request_id: U(110), request_nonce: H(11),
  scope: SCOPE, consent_id: consent.consent_id, consent_sha256: H(12),
  local_consent_epoch: consent.local_consent_epoch, policy_epoch: consent.policy_epoch,
  status: 'active', accepted_at: NOW, issued_at: NOW, expires_at: NOW + 300000,
};

const PAYLOADS = {
  'mcs-auto-offer-v3': fixture('Offer'),
  'mcs-auto-compatibility-v3': fixture('Compatibility'),
  'mcs-auto-grant-v3': fixture('StartGrant'),
  'mcs-auto-ack-v3': fixture('OutcomeAck'),
  'mcs-auto-status-v3': opStatus,
  'mcs-publication-plan-v3': publishPlan,
  'mcs-release-acceptance-v3': fixture('ReleaseAcceptance'),
  'mcs-auto-health-ack-v3': fixture('HealthAck'),
  'mcs-auto-consent-preview-v3': consentPreview,
  'mcs-auto-consent-receipt-v3': consentReceipt,
  'mcs-rollout-policy-v3': fixture('RolloutPolicy'),
};
// AUTO_PURPOSES追加時にpayload未対応のまま試験が縮退しないよう全件対応を固定する。
assert.deepEqual(Object.keys(PAYLOADS).sort(), [...AUTO_PURPOSES].sort());

let keyPromise, otherKeyPromise;
const keyMaterial = () => keyPromise ??= (async () => {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072,
    publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return { kid: await digest(spki), spki: b64u(spki), privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey) };
})();
// 同一purposeを許可された別鍵のpinでは、署名した鍵と一致しないため拒否されることを確認する。
const otherKeyMaterial = () => otherKeyPromise ??= (async () => {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072,
    publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return { kid: await digest(spki), spki: b64u(spki) };
})();

for (const purpose of AUTO_PURPOSES) {
  test(`G03 ${purpose}: 用途pinでのみ署名・検証できる`, async () => {
    const { kid, spki, privateJwk } = await keyMaterial();
    const otherKey = await otherKeyMaterial();
    const payload = PAYLOADS[purpose];
    const other = AUTO_PURPOSES.find(p => p !== purpose);
    const rest = AUTO_PURPOSES.filter(p => p !== purpose);
    const pinFor = purposes => ({ kid, purposes, spki, not_before: 0, expires_at: MAX });
    const own = pinFor([purpose]);
    const expected = { schema_version: payload.schema_version };

    // 正規pinでは署名→検証が往復する
    const envelope = await signAutoPayload(payload, { purpose, kid, privateJwk, pins: [own], now: NOW });
    assert.equal(envelope.purpose, purpose);
    const verified = await verifyAutoEnvelope(envelope, { purpose, pins: [own], expected, now: NOW });
    assert.ok(same(verified, payload));

    // 検証側: 当該purposeを含まないpin(他全purpose保持・他1 purposeのみ)は拒否
    for (const purposes of [rest, [other]]) {
      await assert.rejects(verifyAutoEnvelope(envelope, { purpose, pins: [pinFor(purposes)], expected, now: NOW }),
        e => e.code === 'SIGNATURE_INVALID');
    }
    // 別purposeとしての検証要求も拒否(envelope.purpose不一致)
    await assert.rejects(verifyAutoEnvelope(envelope, { purpose: other, pins: [pinFor([other])], expected, now: NOW }),
      e => e.code === 'SIGNATURE_INVALID');
    // 同一purposeを許可された別鍵のpinでも、envelopeの署名鍵と一致しないため拒否
    const foreignPin = { kid: otherKey.kid, purposes: [purpose], spki: otherKey.spki, not_before: 0, expires_at: MAX };
    await assert.rejects(verifyAutoEnvelope(envelope, { purpose, pins: [foreignPin], expected, now: NOW }),
      e => e.code === 'SIGNATURE_INVALID');

    // envelope.purpose書換は元purpose・書換先purposeどちらの検証でも拒否
    const rewritten = { ...envelope, purpose: other };
    await assert.rejects(verifyAutoEnvelope(rewritten, { purpose, pins: [own], expected, now: NOW }),
      e => e.code === 'SIGNATURE_INVALID');
    await assert.rejects(verifyAutoEnvelope(rewritten, { purpose: other, pins: [pinFor([other])], expected, now: NOW }),
      e => e.status === 422 && e.code === 'CONTRACT_INVALID');

    // 署名側も用途外pinを拒否
    for (const purposes of [rest, [other]]) {
      await assert.rejects(signAutoPayload(payload, { purpose, kid, privateJwk, pins: [pinFor(purposes)], now: NOW }),
        e => e.code === 'SIGNATURE_INVALID');
    }
  });
}
