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
