import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyAutoEnvelope } from '../fleet/releases/auto/signatures.js';
import { canonical } from '../fleet/support/contracts.js';

// I1: Python(端末)側とJS(中央)側で生成した署名envelopeを相互に検証する静的fixture。
// 生成: test/gen-auto-v3-fixture-js.mjs (JS署名) と MCS側 gen_auto_v3_signature_fixture.py (Python署名)。
const fixture = JSON.parse(readFileSync(new URL('./fixtures/release-auto-v3-signature-vectors.json', import.meta.url), 'utf8'));
const same = (a, b) => canonical(a) === canonical(b);

test('interop fixture: JS/Python双方の署名envelopeを全件検証できる', async () => {
  assert.equal(fixture.vectors.length, 3);
  for (const vector of fixture.vectors) {
    const payload = await verifyAutoEnvelope(vector.envelope, {
      purpose: vector.purpose, pins: vector.pins, expected: vector.expected, now: vector.now_ms,
    });
    const b64 = vector.envelope.payload.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - vector.envelope.payload.length % 4) % 4);
    const decoded = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
    assert.ok(same(payload, decoded), `${vector.name}: payload不一致`);
  }
});

test('interop fixture: expected不一致・purpose違い・署名改竄を拒否', async () => {
  const vector = fixture.vectors[0];
  await assert.rejects(verifyAutoEnvelope(vector.envelope, {
    purpose: vector.purpose, pins: vector.pins, expected: { request_id: '0'.repeat(8) + '-0000-4000-8000-000000000000' }, now: vector.now_ms,
  }), e => e.status === 403);
  const other = fixture.vectors.find(v => v.purpose !== vector.purpose);
  await assert.rejects(verifyAutoEnvelope(vector.envelope, {
    purpose: other.purpose, pins: vector.pins, expected: vector.expected, now: vector.now_ms,
  }));
  const tampered = { ...vector.envelope, signature: vector.envelope.signature.slice(0, -2) + 'AA' };
  await assert.rejects(verifyAutoEnvelope(tampered, {
    purpose: vector.purpose, pins: vector.pins, expected: vector.expected, now: vector.now_ms,
  }));
});

// R9: 選択されないpinもSPKIのDER/OID/modulus/exponent構造検査を全件へ適用する。
const b64u = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const unb64u = s => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));

test('R9: 未選択pinのSPKI構造不正・不正サイズを設定全体で拒否', async () => {
  const vector = fixture.vectors[0];
  const good = vector.pins[0];
  const raw = unb64u(good.spki);
  // 末尾byte反転でexponentを壊す(構造は残るがrsaJWKのexponent検査で拒否)
  const flipped = raw.slice();
  flipped[flipped.length - 1] ^= 0x01;
  const corruptPins = [
    { ...good, kid: 'f'.repeat(64), spki: b64u(flipped) },
    { ...good, kid: 'e'.repeat(64), spki: b64u(raw.slice(0, 96)) }, // DER途中切断
    { ...good, kid: 'd'.repeat(64), spki: b64u(new Uint8Array(16)) }, // 短小blob
  ];
  for (const bad of corruptPins) {
    await assert.rejects(verifyAutoEnvelope(vector.envelope, {
      purpose: vector.purpose, pins: [good, bad], expected: vector.expected, now: vector.now_ms,
    }), undefined, `corrupt pin ${bad.kid.slice(0, 8)}`);
  }
  // 正常な第2pin併存は引き続き検証できる(kid重複のみ拒否)
  const second = { ...good, kid: 'c'.repeat(64) };
  const payload = await verifyAutoEnvelope(vector.envelope, {
    purpose: vector.purpose, pins: [good, second], expected: vector.expected, now: vector.now_ms,
  });
  assert.ok(payload !== null);
});
