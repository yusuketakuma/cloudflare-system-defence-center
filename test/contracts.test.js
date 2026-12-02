// New spec-derived contracts: these are not the unavailable historical 11 tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createWorker } from '../src/index.js';
import { strictJSON, normalizeIP } from '../src/security.js';
import { database, event, KEY, signedRequest } from './support.js';

test('C01 health exposes only process response', async () => {
  const response = await createWorker().fetch(new Request('https://test.invalid/health'), {});
  assert.equal(response.status, 200);
  assert.deepEqual(Object.keys(await response.json()).sort(), ['code', 'request_id']);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});
test('C02 unknown and command endpoints are closed', async () => {
  for (const path of ['/command/poll', '/execute', '/admin', '/v2/heartbeats', '/health?db=1']) {
    assert.equal((await createWorker().fetch(new Request('https://test.invalid' + path), {})).status, 404);
  }
});
test('C02b optional R0_HOST closes event ingestion on other hosts and leaves health open', async t => {
  const DB = database(); t.after(() => DB.close());
  const env = { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }), R0_HOST: 'events.invalid' };
  const denied = await createWorker().fetch(await signedRequest(), env);
  assert.equal(denied.status, 403);
  assert.equal((await denied.json()).code, 'ORIGIN_DENIED');
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 0);
  assert.equal((await createWorker().fetch(await signedRequest(), { ...env, R0_HOST: 'test.invalid' })).status, 202);
  assert.equal((await createWorker().fetch(new Request('https://other.invalid/health'), env)).status, 200);
});
test('C03 event ingestion requires POST', async () => {
  assert.equal((await createWorker().fetch(new Request('https://test.invalid/v1/events'), {})).status, 405);
});
test('C04 unsigned request is rejected without persistence', async t => {
  const DB = database(); t.after(() => DB.close());
  const response = await createWorker().fetch(new Request('https://test.invalid/v1/events', { method: 'POST', body: JSON.stringify(event()), headers: { 'content-type': 'application/json' } }), { DB });
  assert.equal(response.status, 401);
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 0);
});
test('C05 valid signature persists before accepted acknowledgement', async t => {
  const DB = database(); t.after(() => DB.close());
  const response = await createWorker().fetch(await signedRequest(), { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) });
  assert.equal(response.status, 202);
  assert.equal((await response.json()).code, 'accepted');
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 1);
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM telemetry_outbox').get().n, 1);
});
test('C06 stale and wrong-key signatures fail', async t => {
  const DB = database(); t.after(() => DB.close());
  for (const options of [{ now: Date.now() - 301000 }, { key: 'c3'.repeat(32) }])
    assert.equal((await createWorker().fetch(await signedRequest(event(), options), { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) })).status, 401);
});
test('C07 authenticated unknown fields do not enter storage', async t => {
  const DB = database(); t.after(() => DB.close());
  const response = await createWorker().fetch(await signedRequest(event({ tenant_id: 'other' })), { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) });
  assert.equal(response.status, 400);
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 0);
});
test('C08 duplicate raw event returns saved result without new row', async t => {
  const DB = database(); t.after(() => DB.close());
  const env = { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) };
  const worker = createWorker();
  await worker.fetch(await signedRequest(), env);
  const response = await worker.fetch(await signedRequest(), env);
  assert.equal((await response.json()).code, 'duplicate');
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 1);
});
test('C09 duplicate JSON keys, invalid numbers and depth are rejected', () => {
  for (const raw of ['{"x":1,"x":2}', '{"x":1,"\\u0078":2}', '[NaN]', '[Infinity]', '[1e999]', '[[[[[[[[[[0]]]]]]]]]]', '{"__proto__":1,"__proto__":2}', '[01]', 'true false'])
    assert.throws(() => strictJSON(raw));
});
test('C10 IP normalization rejects ambiguous IPv4 and normalizes IPv6', () => {
  assert.equal(normalizeIP('2001:0db8:0000:0000:0000:0000:0000:0001'), '2001:db8::1');
  for (const ip of ['127.1', '2130706433', '192.000.2.1', '256.1.1.1', 'fe80::1%en0', 'example.test']) assert.throws(() => normalizeIP(ip));
});
test('C11 storage failure never acknowledges success or exposes exception text', async t => {
  const DB = database(); t.after(() => DB.close());
  DB.failSQL = /INSERT OR IGNORE INTO events/;
  const response = await createWorker().fetch(await signedRequest(), { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) });
  assert.equal(response.status, 503);
  assert.equal((await response.json()).code, 'SERVICE_UNAVAILABLE');
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 0);
});
