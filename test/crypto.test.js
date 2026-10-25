import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { authenticateV1, digest, hmac, v1Canonical } from '../src/security.js';

test('R0 HMAC and raw-body hashing match the independent Python vector', async () => {
  const vector = JSON.parse(readFileSync(new URL('../contracts/v1-vectors.json', import.meta.url), 'utf8'));
  assert.equal(await digest(vector.raw_body), vector.body_sha256);
  assert.equal(v1Canonical(vector.source, vector.time, vector.nonce, vector.body_sha256), vector.canonical);
  assert.equal(await hmac(vector.key_hex, vector.canonical), vector.signature);
  const request = new Request('https://test.invalid/v1/events', { method: 'POST', body: vector.raw_body, headers: {
    'x-cfad-source': vector.source, 'x-cfad-time': vector.time,
    'x-cfad-nonce': vector.nonce, 'x-cfad-signature': vector.signature,
  } });
  const auth = await authenticateV1(request, new TextEncoder().encode(vector.raw_body), vector.key_hex, Number(vector.time) * 1000);
  assert.equal(auth.bodyHash, vector.body_sha256);
  await assert.rejects(authenticateV1(request, new TextEncoder().encode(vector.raw_body + ' '), vector.key_hex, Number(vector.time) * 1000));
});
