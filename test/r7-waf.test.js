import test from 'node:test';
import assert from 'node:assert/strict';
import { database, ENV, KEY, NOW, Provider, signedRequest, leaseRow } from './support.js';
import { acceptEvent } from '../src/index.js';
import { evaluateEvent } from '../src/poller.js';
import {
  confirmWafBusinessOperation,
  dispatchLease,
  enableWafPilot,
  markWafFalsePositive,
  planLease,
  reconcileLease,
  recordWafNormalLogin,
  reenableWafAsset,
  registerWafAsset,
  wafLeaseStatus,
} from '../src/edge.js';

const assetInput = (suffix = 'a') => ({
  assetId: 'asset_' + suffix,
  tenantId: 'tenant_' + suffix,
  environment: 'production',
  host: `app-${suffix.replaceAll('_', '-')}.example.jp`,
  source: 'test_source',
  accountId: 'account_one',
  listId: 'list_one',
});
const scopedPlan = suffix => ({
  tenantId: 'tenant_' + suffix,
  assetId: 'asset_' + suffix,
  environment: 'production',
  routeClass: 'browser',
  source: 'test_source',
  ip: '192.0.2.10',
  expiresAt: NOW + 600000,
  actionExpiresAt: NOW + 60000,
});

async function pilotAsset(db, suffix = 'a', now = NOW) {
  assert.equal(await registerWafAsset(db, assetInput(suffix), now), true);
  db.sqlite.exec(`UPDATE waf_assets SET mode='pilot',normal_login_count=100,observation_started_at=${now - 8 * 86400000} WHERE asset_id='asset_${suffix}'`);
}

test('R7 lease key is scoped by tenant asset environment list and ip', async () => {
  const db = database();
  await pilotAsset(db, 'a');
  await pilotAsset(db, 'b');
  const first = await planLease(db, scopedPlan('a'), NOW);
  const second = await planLease(db, scopedPlan('b'), NOW);
  assert.ok(first);
  assert.ok(second);
  assert.notEqual(first, second);
  assert.equal((await leaseRow(db, first)).asset_id, 'asset_a');
  assert.equal((await leaseRow(db, second)).asset_id, 'asset_b');
  assert.equal(await planLease(db, scopedPlan('a'), NOW), null);
  db.close();
});

test('R7 pilot gate requires seven days and one hundred normal logins', async () => {
  const db = database();
  assert.equal(await registerWafAsset(db, assetInput('gate'), NOW), true);
  assert.equal(await enableWafPilot(db, 'asset_gate', NOW), false);
  assert.equal(await planLease(db, scopedPlan('gate'), NOW), null);
  db.sqlite.exec(`UPDATE waf_assets SET normal_login_count=99,observation_started_at=${NOW - 8 * 86400000} WHERE asset_id='asset_gate'`);
  assert.equal(await enableWafPilot(db, 'asset_gate', NOW), false);
  db.sqlite.exec(`UPDATE waf_assets SET normal_login_count=100 WHERE asset_id='asset_gate'`);
  assert.equal(await enableWafPilot(db, 'asset_gate', NOW), true);
  assert.ok(await planLease(db, scopedPlan('gate'), NOW));
  db.close();
});

test('R7 admits browser scoped routes only', async () => {
  const db = database();
  await pilotAsset(db, 'route');
  assert.equal(await planLease(db, { ...scopedPlan('route'), routeClass: 'api' }, NOW), null);
  assert.equal(await planLease(db, { ...scopedPlan('route'), routeClass: 'webhook' }, NOW), null);
  assert.ok(await planLease(db, scopedPlan('route'), NOW));
  db.close();
});

test('R7 scoped auth success increments normal login count once', async () => {
  const db = database();
  assert.equal(await registerWafAsset(db, assetInput('login'), NOW), true);
  const env = { DB: db, SOURCE_KEYS_JSON: JSON.stringify({ test_source: KEY }) };
  const event = {
    event_id: 'login_event_1', kind: 'auth_success', ip: '192.0.2.20', subject_hash: 'c3'.repeat(32),
    tenant_id: 'tenant_login', asset_id: 'asset_login', environment: 'production', route_class: 'browser',
  };
  assert.equal(await acceptEvent(await signedRequest(event, { now: NOW }), env, NOW), 'accepted');
  assert.equal(await acceptEvent(await signedRequest(event, { now: NOW + 1000 }), env, NOW + 1000), 'duplicate');
  assert.equal(db.sqlite.prepare('SELECT normal_login_count FROM waf_assets WHERE asset_id=?').get('asset_login').normal_login_count, 1);
  db.close();
});

test('R7 event evaluation creates an asset scoped lease', async () => {
  const db = database();
  await pilotAsset(db, 'eval');
  const received = NOW - 1000;
  const values = [];
  for (let index = 0; index < 100; index += 1) {
    const subject = String(index).padStart(2, '0').repeat(32);
    values.push(`('test_source','eval_event_${index}','auth_failure','192.0.2.30','${subject}',${received},'hash','tenant_eval','asset_eval','production','browser')`);
  }
  db.sqlite.exec(`INSERT INTO events(source,event_id,kind,ip,subject_hash,received_at,body_hash,tenant_id,asset_id,environment,route_class) VALUES ${values.join(',')}`);
  const leaseId = await evaluateEvent(db, 'test_source', 'eval_event_99', NOW);
  assert.ok(leaseId);
  const lease = await leaseRow(db, leaseId);
  assert.equal(lease.tenant_id, 'tenant_eval');
  assert.equal(lease.asset_id, 'asset_eval');
  assert.equal(lease.route_class, 'browser');
  db.close();
});

test('R7 false positive stop revokes existing owned restriction and status remains separated', async () => {
  const db = database();
  await pilotAsset(db, 'false_positive');
  const leaseId = await planLease(db, scopedPlan('false_positive'), NOW);
  assert.ok(leaseId);
  const provider = new Provider();
  assert.equal(await dispatchLease(db, leaseId, provider, ENV, () => NOW), 'SUBMITTED');
  await reconcileLease(db, leaseId, provider, () => NOW);
  assert.equal((await leaseRow(db, leaseId)).state, 'confirmed_present');
  assert.deepEqual(await wafLeaseStatus(db, leaseId), {
    api_accepted: true,
    list_observed: true,
    edge_behavior_verified: false,
    lease_state: 'confirmed_present',
    last_code: null,
  });
  await markWafFalsePositive(db, 'asset_false_positive', NOW + 1);
  await reconcileLease(db, leaseId, provider, () => NOW + 2);
  await reconcileLease(db, leaseId, provider, () => NOW + 3);
  assert.equal(provider.removes.length, 1);
  assert.equal((await leaseRow(db, leaseId)).state, 'confirmed_absent');
  assert.equal(db.sqlite.prepare('SELECT mode,false_positive FROM waf_assets WHERE asset_id=?').get('asset_false_positive').mode, 'false_positive');
  db.close();
});

test('R7 pilot cap counts active and nonterminal reservations', async () => {
  const db = database();
  await pilotAsset(db, 'cap');
  const leaseIds = [];
  for (let index = 0; index < 5; index += 1) {
    leaseIds.push(await planLease(db, { ...scopedPlan('cap'), ip: `192.0.2.${100 + index}` }, NOW));
  }
  assert.ok(leaseIds.every(Boolean));
  assert.equal(await planLease(db, { ...scopedPlan('cap'), ip: '192.0.2.200' }, NOW), null);
  db.close();
});

test('R7 disables automatic restriction on a host shared across tenants', async () => {
  const db = database();
  await pilotAsset(db, 'shared_a');
  assert.equal(await registerWafAsset(db, { ...assetInput('shared_b'), host: 'app-shared-a.example.jp' }, NOW), true);
  db.sqlite.exec(`UPDATE waf_assets SET mode='pilot' WHERE asset_id='asset_shared_b'`);
  assert.equal(await planLease(db, scopedPlan('shared_a'), NOW), null);
  assert.equal(await planLease(db, scopedPlan('shared_b'), NOW), null);
  db.close();
});

test('R7 asset scope does not transfer across sources', async () => {
  const db = database();
  await pilotAsset(db, 'source_bound');
  assert.equal(await planLease(db, { ...scopedPlan('source_bound'), source: 'other_source' }, NOW), null);
  db.close();
});

test('R7 false positive re-enable requires business confirmation and recorded conditions', async () => {
  const db = database();
  await pilotAsset(db, 'reenable');
  await markWafFalsePositive(db, 'asset_reenable', NOW, {
    reason: 'synthetic customer-impacting challenge',
    reenableConditions: 'reviewed routing and completed a new observation window',
  });
  assert.equal(await reenableWafAsset(db, 'asset_reenable', NOW + 1), false);
  assert.equal(await confirmWafBusinessOperation(db, 'asset_reenable', NOW + 2), true);
  assert.equal(await reenableWafAsset(db, 'asset_reenable', NOW + 3), true);
  const asset = db.sqlite.prepare('SELECT mode,false_positive,normal_login_count,pilot_enabled_at FROM waf_assets WHERE asset_id=?').get('asset_reenable');
  assert.equal(asset.mode, 'observe');
  assert.equal(asset.false_positive, 0);
  assert.equal(asset.normal_login_count, 0);
  assert.equal(asset.pilot_enabled_at, null);
  db.close();
});

test('R7 normal login observation helper is closed to observing assets', async () => {
  const db = database();
  assert.equal(await registerWafAsset(db, assetInput('observe'), NOW), true);
  assert.equal(await recordWafNormalLogin(db, 'asset_observe', NOW), true);
  db.sqlite.exec("UPDATE waf_assets SET mode='false_positive',false_positive=1 WHERE asset_id='asset_observe'");
  assert.equal(await recordWafNormalLogin(db, 'asset_observe', NOW + 1), false);
  db.close();
});

test('R7 daily cap denies a sixth admitted ADD after terminal cleanup', async () => {
  const db = database();
  await pilotAsset(db, 'daily');
  const provider = new Provider();
  for (let index = 0; index < 5; index += 1) {
    const leaseId = await planLease(db, { ...scopedPlan('daily'), ip: `192.0.2.${10 + index}` }, NOW);
    assert.equal(await dispatchLease(db, leaseId, provider, ENV, () => NOW), 'SUBMITTED');
    await reconcileLease(db, leaseId, provider, () => NOW + 1);
    db.sqlite.exec(`UPDATE leases SET state='confirmed_absent' WHERE lease_id='${leaseId}'`);
  }
  const sixth = await planLease(db, { ...scopedPlan('daily'), ip: '192.0.2.99' }, NOW);
  assert.ok(sixth);
  assert.equal(await dispatchLease(db, sixth, provider, ENV, () => NOW), 'DENIED');
  db.close();
});

test('R7 shared host discovered after planning denies dispatch', async () => {
  const db = database();
  await pilotAsset(db, 'late_shared');
  const leaseId = await planLease(db, scopedPlan('late_shared'), NOW);
  assert.ok(leaseId);
  assert.equal(await registerWafAsset(db, { ...assetInput('other_tenant'), host: 'app-late-shared.example.jp' }, NOW), true);
  assert.equal(await dispatchLease(db, leaseId, new Provider(), ENV, () => NOW), 'DENIED');
  db.close();
});

test('R7 only one asset can enter pilot at a time', async () => {
  const db = database();
  for (const suffix of ['pilot_one', 'pilot_two']) {
    assert.equal(await registerWafAsset(db, assetInput(suffix), NOW - 8 * 86400000), true);
    db.sqlite.exec(`UPDATE waf_assets SET normal_login_count=100 WHERE asset_id='asset_${suffix}'`);
  }
  assert.equal(await enableWafPilot(db, 'asset_pilot_one', NOW), true);
  assert.equal(await enableWafPilot(db, 'asset_pilot_two', NOW), false);
  db.close();
});

test('R7 replanned lease can admit a new ADD generation', async () => {
  const db = database();
  await pilotAsset(db, 'replan_add');
  const provider = new Provider();
  const first = await planLease(db, scopedPlan('replan_add'), NOW);
  assert.equal(await dispatchLease(db, first, provider, ENV, () => NOW), 'SUBMITTED');
  await reconcileLease(db, first, provider, () => NOW + 1);
  db.sqlite.exec(`UPDATE leases SET state='confirmed_absent' WHERE lease_id='${first}'`);
  provider.items = [];
  const second = await planLease(db, scopedPlan('replan_add'), NOW + 2);
  assert.equal(second, first);
  assert.equal(await dispatchLease(db, second, provider, ENV, () => NOW + 3), 'SUBMITTED');
  db.close();
});

test('R7 shared host cannot occupy the single pilot slot', async () => {
  const db = database();
  assert.equal(await registerWafAsset(db, assetInput('shared_slot_a'), NOW - 8 * 86400000), true);
  assert.equal(await registerWafAsset(db, { ...assetInput('shared_slot_b'), host: 'app-shared-slot-a.example.jp' }, NOW - 8 * 86400000), true);
  db.sqlite.exec("UPDATE waf_assets SET normal_login_count=100 WHERE asset_id IN ('asset_shared_slot_a','asset_shared_slot_b')");
  assert.equal(await enableWafPilot(db, 'asset_shared_slot_a', NOW), false);
  db.close();
});

test('R7 replan waits for in-flight receipts of the old generation', async () => {
  const db = database();
  await pilotAsset(db, 'inflight');
  const provider = new Provider();
  provider.delayAdd = true;
  const first = await planLease(db, scopedPlan('inflight'), NOW);
  assert.equal(await dispatchLease(db, first, provider, ENV, () => NOW), 'SUBMITTED');
  db.sqlite.exec(`UPDATE leases SET state='confirmed_absent' WHERE lease_id='${first}'`);
  assert.equal(await planLease(db, scopedPlan('inflight'), NOW + 1), null);
  provider.settleAdd();
  await reconcileLease(db, first, provider, () => NOW + 2);
  const receipt = db.sqlite.prepare(`SELECT state FROM mutation_receipts WHERE lease_id=?`).get(first);
  assert.equal(receipt.state, 'completed');
  assert.equal(await planLease(db, scopedPlan('inflight'), NOW + 3), first);
  db.close();
});

test('R7 releaseSweep collects receipts of terminal leases', async () => {
  const db = database();
  await pilotAsset(db, 'sweep');
  const provider = new Provider();
  provider.delayAdd = true;
  const first = await planLease(db, scopedPlan('sweep'), NOW);
  assert.equal(await dispatchLease(db, first, provider, ENV, () => NOW), 'SUBMITTED');
  db.sqlite.exec(`UPDATE leases SET state='confirmed_absent' WHERE lease_id='${first}'`);
  provider.settleAdd();
  const { releaseSweep } = await import('../src/edge.js');
  await releaseSweep(db, provider, () => NOW + 1);
  const receipt = db.sqlite.prepare(`SELECT state FROM mutation_receipts WHERE lease_id=?`).get(first);
  assert.equal(receipt.state, 'completed');
  assert.equal(await planLease(db, scopedPlan('sweep'), NOW + 2), first);
  db.close();
});

test('0007 restores unique inflight ADD intent after asset-scope migration', async () => {
  const db = database();
  await pilotAsset(db, 'intent_unique');
  const leaseId = await planLease(db, scopedPlan('intent_unique'), NOW);
  const provider = new Provider();
  assert.equal(await dispatchLease(db, leaseId, provider, ENV, () => NOW), 'SUBMITTED');
  assert.throws(() => db.sqlite.prepare(`INSERT INTO mutation_receipts VALUES(?,?, 'ADD','dispatching',NULL,NULL,?,?)`)
    .run(crypto.randomUUID(), leaseId, NOW + 1, NOW + 1), /UNIQUE/);
  db.close();
});
