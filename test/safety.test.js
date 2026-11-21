import test from 'node:test';
import assert from 'node:assert/strict';
import { acceptEvent, createWorker } from '../src/index.js';
import { dispatchLease, planLease, reconcileLease, releaseSweep, revokeSource, stopPolicy } from '../src/edge.js';
import { maintain } from '../src/poller.js';
import { CloudflareLists } from '../src/cloudflare.js';
import { D1, database, ENV, event, KEY, leaseRow, NOW, Provider, receipts, signedRequest } from './support.js';

async function fixture(t, overrides = {}) {
  const db = database(); t.after(() => db.close());
  const provider = new Provider();
  let now = NOW;
  const leaseId = await planLease(db, { source: 'test_source', ip: '192.0.2.1', expiresAt: NOW + 600000, actionExpiresAt: NOW + 60000, ...overrides }, now);
  assert.ok(leaseId);
  return { db, provider, leaseId, clock: () => now, advance: ms => { now += ms; } };
}

test('F01 current observe mode denies maintenance dispatch', async t => {
  const f = await fixture(t);
  assert.equal(await dispatchLease(f.db, f.leaseId, f.provider, { ...ENV, MODE: 'observe' }, f.clock), 'DENIED');
  await stopPolicy(f.db, f.clock());
  await maintain(f.db, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'canceled');
});
test('F02 source removal denies a previously planned ADD', async t => {
  const f = await fixture(t);
  await f.db.prepare('UPDATE source_permissions SET allowed=0 WHERE source=?').bind('test_source').run();
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
});
test('F03 expiry during external preflight cannot cross admission', async t => {
  const f = await fixture(t);
  f.provider.beforeFind = async () => f.advance(60001);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
  assert.equal((await receipts(f.db, f.leaseId)).length, 0);
});
test('F04 accepted ADD followed by response loss is never automatically resent', async t => {
  const f = await fixture(t); f.provider.loseAddResponse = true;
  assert.equal(await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock), 'OUTCOME_UNKNOWN');
  await maintain(f.db, f.provider, ENV, f.clock);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 1);
  assert.equal((await receipts(f.db, f.leaseId))[0].state, 'outcome_unknown');
});
test('F05 Queue failure cannot prevent expired lease removal', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  await acceptEvent(await signedRequest(event(), { now: NOW }), { DB: f.db, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) }, NOW);
  f.advance(60001);
  const codes = await maintain(f.db, f.provider, { ...ENV, TELEMETRY_QUEUE: { send: async () => { throw new Error('QUEUE_DOWN'); } } }, f.clock);
  assert.equal(f.provider.removes.length, 1);
  assert.ok(codes.includes('TELEMETRY_REQUEUE_FAILED'));
  assert.deepEqual((await receipts(f.db, f.leaseId)).map(r => r.kind), ['ADD', 'DELETE']);
});
test('F06 same source/event ID with different raw body returns 409 and preserves original', async t => {
  const DB = database(); t.after(() => DB.close());
  const env = { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) };
  const worker = createWorker();
  assert.equal((await worker.fetch(await signedRequest(), env)).status, 202);
  assert.equal((await worker.fetch(await signedRequest(event({ kind: 'auth_success' })), env)).status, 409);
  assert.equal(DB.sqlite.prepare('SELECT kind FROM events').get().kind, 'auth_failure');
  assert.equal(DB.sqlite.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE action='EVENT_COLLISION'").get().n, 1);
});
test('R0 cancellation committed before CAS wins over dispatch', async t => {
  const f = await fixture(t);
  f.provider.beforeFind = () => stopPolicy(f.db, f.clock());
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
});
test('R0 cancellation after admission preserves in-flight ADD for removal', async t => {
  const f = await fixture(t);
  f.db.afterCommit = () => stopPolicy(f.db, f.clock());
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 1);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'revoke_requested');
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 1);
});
test('R0 concurrent dispatch admits exactly one ADD intent and one packet', async t => {
  const f = await fixture(t);
  await Promise.all([dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock), dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock)]);
  assert.equal(f.provider.adds.length, 1);
  assert.equal((await receipts(f.db, f.leaseId)).filter(r => r.kind === 'ADD').length, 1);
});
test('R0 audit failure rolls admission back and sends nothing', async t => {
  const f = await fixture(t); f.db.failSQL = /INSERT INTO audit_events/;
  await assert.rejects(dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock));
  assert.equal(f.provider.adds.length, 0);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'planned');
  assert.equal((await receipts(f.db, f.leaseId)).length, 0);
});
test('R0 receipt DB failure after successful ADD remains unknown and never resends', async t => {
  const f = await fixture(t); f.db.failSQL = /SET state='submitted',provider_operation_id/;
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  await maintain(f.db, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 1);
  assert.equal((await receipts(f.db, f.leaseId))[0].state, 'outcome_unknown');
});
test('R0 synchronous expiry after durable admission prevents packet', async t => {
  const f = await fixture(t); f.db.afterCommit = async () => f.advance(60001);
  assert.equal(await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock), 'EXPIRED');
  assert.equal(f.provider.adds.length, 0);
  assert.equal((await receipts(f.db, f.leaseId))[0].state, 'not_sent');
});
test('R0 absent item while ADD pending is not final; late ADD is removed', async t => {
  const f = await fixture(t); f.provider.delayAdd = true;
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.advance(60001); await releaseSweep(f.db, f.provider, f.clock);
  assert.notEqual((await leaseRow(f.db, f.leaseId)).state, 'confirmed_absent');
  f.provider.settleAdd(); await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 1);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'confirmed_absent');
});
test('R0 unknown ADD cannot become final absence after removal', async t => {
  const f = await fixture(t); f.provider.loseAddResponse = true;
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.advance(60001); await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 1);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.notEqual((await leaseRow(f.db, f.leaseId)).state, 'confirmed_absent');
  assert.equal((await leaseRow(f.db, f.leaseId)).last_code, 'ADD_UNRESOLVED');
});
test('R0 foreign edit makes ownership conflict and prohibits DELETE', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.provider.items[0].comment = 'foreign_owner'; f.advance(60001);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 0);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'manual_conflict');
});
test('R0 incomplete listing never proves absence or dispatch permission', async t => {
  const f = await fixture(t); f.provider.complete = false;
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
  f.provider.complete = true; await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.provider.complete = false; f.provider.items = []; f.advance(60001);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.notEqual((await leaseRow(f.db, f.leaseId)).state, 'confirmed_absent');
});
test('R0 IPv6 textual variants preserve ownership comparison', async t => {
  const f = await fixture(t, { ip: '2001:0db8:0000:0000:0000:0000:0000:0001' });
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.provider.items[0].ip = '2001:db8::1'; f.advance(60001);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 1);
});
test('R0 source cancellation after ADD retains independent cleanup authority', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  await revokeSource(f.db, 'test_source', f.clock());
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 1);
});
test('R0 migrated hashless event is conservatively rejected without fabricated hash', async t => {
  const DB = new D1({ safety: false }); t.after(() => DB.close());
  DB.sqlite.prepare('INSERT INTO events VALUES(?,?,?,?,?,?)').run('test_source', 'synthetic_event_1', 'auth_failure', '192.0.2.1', 'b2'.repeat(32), NOW);
  DB.migrate(); DB.sqlite.exec("INSERT INTO source_permissions VALUES('test_source','account_one','list_one',1)");
  const response = await createWorker().fetch(await signedRequest(), { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) });
  assert.equal(response.status, 409);
  assert.equal(DB.sqlite.prepare('SELECT body_hash FROM events').get().body_hash, null);
});
test('R0 nonce cannot authenticate a different signed request', async t => {
  const DB = database(); t.after(() => DB.close());
  const worker = createWorker(); const env = { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) };
  const options = { nonce: 'd4'.repeat(16) };
  await worker.fetch(await signedRequest(event(), options), env);
  const response = await worker.fetch(await signedRequest(event({ event_id: 'different_event' }), options), env);
  assert.equal(response.status, 401);
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 1);
});
test('R0 provider follows pagination and cannot treat missing metadata as complete', async () => {
  const calls = [];
  const provider = new CloudflareLists('synthetic-token', async url => {
    calls.push(url);
    return Response.json({ success: true, result: [], result_info: { cursors: calls.length === 1 ? { after: 'next' } : {} } });
  });
  assert.deepEqual(await provider.find('account_one', 'list_one', '192.0.2.1'), { items: [], complete: true, authoritative: false });
  assert.equal(calls.length, 2);
  assert.ok(calls[1].includes('cursor=next'));
  const incomplete = new CloudflareLists('synthetic-token', async () => Response.json({ success: true, result: [] }));
  assert.equal((await incomplete.find('account_one', 'list_one', '192.0.2.1')).complete, false);
});
test('R0 production defaults cannot add even with a durable enforce policy', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, {}, f.clock);
  assert.equal(f.provider.adds.length, 0);
});
test('R0 worker loss after admission remains reconciliation-only', async t => {
  const f = await fixture(t);
  f.db.afterCommit = async () => { throw new Error('SYNTHETIC_WORKER_LOSS'); };
  await assert.rejects(dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock));
  assert.equal((await receipts(f.db, f.leaseId))[0].state, 'dispatching');
  await maintain(f.db, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
  assert.notEqual((await leaseRow(f.db, f.leaseId)).state, 'planned');
});
test('R0 DELETE followed by late ADD is not finalized and is removed again', async t => {
  const f = await fixture(t); f.provider.delayAdd = true;
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.provider.items.push({ ...f.provider.pendingItem });
  f.advance(60001); await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 1);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.notEqual((await leaseRow(f.db, f.leaseId)).state, 'confirmed_absent');
  f.provider.settleAdd(); await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 2);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'confirmed_absent');
  assert.deepEqual((await receipts(f.db, f.leaseId)).map(r => r.kind), ['ADD', 'DELETE', 'DELETE']);
});
test('R0 account/list drift after planning denies dispatch', async t => {
  const f = await fixture(t);
  f.db.sqlite.exec("UPDATE source_permissions SET list_id='different_list'");
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
});
test('R0 manual conflict still consumes the active safety budget', async t => {
  const f = await fixture(t);
  f.db.sqlite.exec("UPDATE safety_policy SET max_active=1; UPDATE leases SET state='manual_conflict'");
  assert.equal(await planLease(f.db, { source: 'test_source', ip: '192.0.2.2', expiresAt: NOW + 100000, actionExpiresAt: NOW + 60000 }, NOW), null);
});
test('R0 daily limit counts admitted ADDs even after successful removal', async t => {
  const f = await fixture(t); f.db.sqlite.exec('UPDATE safety_policy SET max_daily=1');
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.advance(60001); await releaseSweep(f.db, f.provider, f.clock); await releaseSweep(f.db, f.provider, f.clock);
  const second = await planLease(f.db, { source: 'test_source', ip: '192.0.2.2', expiresAt: f.clock() + 100000, actionExpiresAt: f.clock() + 60000 }, f.clock());
  assert.ok(second);
  await dispatchLease(f.db, second, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 1);
});
test('R0 body size, UTF-8 and content encoding are enforced independently of length header', async () => {
  const worker = createWorker();
  for (const [body, headers, expected] of [
    [' '.repeat(16385), { 'content-type': 'application/json', 'content-length': '1' }, 413],
    [new Uint8Array([0xff]), { 'content-type': 'application/json' }, 400],
    ['{}', { 'content-type': 'application/json', 'content-encoding': 'gzip' }, 415],
    ['{}', { 'content-type': 'text/plain' }, 415],
  ]) {
    const response = await worker.fetch(new Request('https://test.invalid/v1/events', { method: 'POST', body, headers }), {});
    assert.equal(response.status, expected);
  }
});
test('R0 unknown DELETE is not retried merely because the same item is still visible', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  const previous = { ...f.provider.items[0] };
  f.provider.loseDeleteResponse = true; f.advance(60001);
  await releaseSweep(f.db, f.provider, f.clock);
  f.provider.items.push(previous); f.advance(300000);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 1);
  assert.equal((await receipts(f.db, f.leaseId)).filter(r => r.kind === 'DELETE')[0].state, 'outcome_unknown');
  assert.equal((await leaseRow(f.db, f.leaseId)).remove_requested, 1);
});
test('R0 shared-writer or nonauthoritative provider cannot admit an ADD', async t => {
  const f = await fixture(t);
  f.provider.capabilities.exclusiveWriter = false;
  assert.equal(await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock), 'UNVERIFIED_WRITER_SCOPE');
  f.provider.capabilities.exclusiveWriter = true;
  f.provider.capabilities.authoritativeAbsence = false;
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
  assert.equal((await receipts(f.db, f.leaseId)).length, 0);
});
test('R0 terminal ADD plus nonauthoritative absence is still unresolved', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.provider.capabilities.authoritativeAbsence = false;
  f.provider.items = []; f.advance(60001);
  await releaseSweep(f.db, f.provider, f.clock);
  const row = await leaseRow(f.db, f.leaseId);
  assert.notEqual(row.state, 'confirmed_absent');
  assert.equal(row.last_code, 'ABSENCE_UNVERIFIED');
  assert.equal(row.absence_proof, null);
});
test('R0 ownership changed after DELETE admission is caught by the final recheck', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.advance(60001);
  const race = async statements => {
    if (statements.some(s => s.sql.includes('DELETE_ADMITTED'))) f.provider.items[0].comment = 'foreign_owner';
    else f.db.afterCommit = race;
  };
  f.db.afterCommit = race;
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 0);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'manual_conflict');
  assert.equal((await receipts(f.db, f.leaseId)).filter(r => r.kind === 'DELETE')[0].state, 'not_sent');
});
test('R0 real provider capability cannot be enabled by the writable environment gate', async t => {
  const f = await fixture(t);
  let packets = 0;
  const real = new CloudflareLists('synthetic-token', async () => { packets++; throw new Error('FORBIDDEN'); });
  await dispatchLease(f.db, f.leaseId, real, ENV, f.clock);
  assert.equal(packets, 0);
  assert.equal(Object.isFrozen(real.capabilities), true);
});
test('R0 stop and re-enable ABA does not revive the old admission', async t => {
  const f = await fixture(t);
  f.provider.beforeFind = async () => {
    await stopPolicy(f.db, f.clock());
    f.db.sqlite.exec("UPDATE safety_policy SET mode='enforce'");
  };
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal(f.provider.adds.length, 0);
  assert.equal((await leaseRow(f.db, f.leaseId)).remove_requested, 1);
});
test('R0 two actions racing for one daily slot admit at most one ADD', async t => {
  const f = await fixture(t);
  const other = await planLease(f.db, { source: 'test_source', ip: '192.0.2.2', expiresAt: NOW + 100000, actionExpiresAt: NOW + 60000 }, NOW);
  f.db.sqlite.exec('UPDATE safety_policy SET max_daily=1');
  await Promise.all([dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock), dispatchLease(f.db, other, f.provider, ENV, f.clock)]);
  assert.equal(f.provider.adds.length, 1);
  assert.equal(f.db.sqlite.prepare("SELECT COUNT(*) AS n FROM mutation_receipts WHERE kind='ADD'").get().n, 1);
});
test('R0 DELETE audit failure rolls back intent without an external deletion', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.advance(60001); f.db.failSQL = /INSERT INTO audit_events/;
  const errors = await releaseSweep(f.db, f.provider, f.clock);
  assert.ok(errors.includes('RELEASE_RECONCILIATION_FAILED'));
  assert.equal(f.provider.removes.length, 0);
  assert.equal((await receipts(f.db, f.leaseId)).filter(r => r.kind === 'DELETE').length, 0);
  await releaseSweep(f.db, f.provider, f.clock);
  assert.equal(f.provider.removes.length, 1);
});
test('R0 cursor cycles and page failure cannot establish absence', async () => {
  const cyclic = new CloudflareLists('synthetic-token', async () => Response.json({ success: true, result: [], result_info: { cursors: { after: 'same_cursor' } } }));
  assert.equal((await cyclic.find('account_one', 'list_one', '192.0.2.1')).complete, false);
  let count = 0;
  const failed = new CloudflareLists('synthetic-token', async () => {
    if (++count === 2) throw new Error('SYNTHETIC_PAGE_FAILURE');
    return Response.json({ success: true, result: [], result_info: { cursors: { after: 'next_cursor' } } });
  });
  await assert.rejects(failed.find('account_one', 'list_one', '192.0.2.1'));
});
test('R0 review L1 stale reconciliation cannot revive a manual conflict', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.provider.beforeFind = async () => f.db.sqlite.exec("UPDATE leases SET state='manual_conflict'");
  await reconcileLease(f.db, f.leaseId, f.provider, f.clock);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'manual_conflict');
});
test('R0 review L1 post-poll terminal state cannot be overwritten for removal', async t => {
  const f = await fixture(t);
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  f.advance(60001);
  f.provider.operation = async () => { f.db.sqlite.exec("UPDATE leases SET state='manual_conflict'"); return 'completed'; };
  await reconcileLease(f.db, f.leaseId, f.provider, f.clock);
  assert.equal((await leaseRow(f.db, f.leaseId)).state, 'manual_conflict');
  assert.equal(f.provider.removes.length, 0);
});
test('R0 review L2 preexisting item conflict is atomically audited', async t => {
  const f = await fixture(t);
  f.provider.items.push({ id: 'existing', ip: '192.0.2.1', comment: 'foreign' });
  await dispatchLease(f.db, f.leaseId, f.provider, ENV, f.clock);
  assert.equal((await leaseRow(f.db, f.leaseId)).last_code, 'PREEXISTING_ITEM');
  assert.equal(f.db.sqlite.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE action='PREEXISTING_ITEM'").get().n, 1);
  assert.equal(f.provider.adds.length, 0);
});
test('R0 review A1 signature freshness is measured after streamed body arrival', async t => {
  const DB = database(); t.after(() => DB.close());
  let now = NOW; const originalNow = Date.now; Date.now = () => now;
  try {
    const signed = await signedRequest(event(), { now: NOW });
    const bytes = new TextEncoder().encode(await signed.text());
    const stream = new ReadableStream({ pull(controller) { now = NOW + 301000; controller.enqueue(bytes); controller.close(); } }, { highWaterMark: 0 });
    const request = new Request(signed.url, { method: 'POST', headers: signed.headers, body: stream, duplex: 'half' });
    await assert.rejects(acceptEvent(request, { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) }), error => error.status === 401);
    assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 0);
  } finally { Date.now = originalNow; }
});
test('R0 review A2 event ID and subject hash require strings', async t => {
  const DB = database(); t.after(() => DB.close());
  const env = { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) };
  for (const extra of [{ event_id: 123 }, { event_id: true }, { event_id: ['abc'] }, { subject_hash: ['b2'.repeat(32)] }]) {
    const response = await createWorker().fetch(await signedRequest(event(extra)), env);
    assert.equal(response.status, 400);
  }
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 0);
});
test('R0 review A3 nonhealth API refuses plaintext HTTP', async t => {
  const DB = database(); t.after(() => DB.close());
  const signed = await signedRequest();
  const request = new Request('http://test.invalid/v1/events', { method: 'POST', headers: signed.headers, body: await signed.text() });
  assert.equal((await createWorker().fetch(request, { DB, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) })).status, 400);
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM events').get().n, 0);
});
