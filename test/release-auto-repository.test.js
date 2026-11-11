import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW } from './support.js';
import { AutoRepository, deviceConflictGuard, slotFreeGuard, slotInsert, slotRelease, startRequest, operation, activeAutoOperation, AUTO_UNRESOLVED_PHASES } from '../fleet/releases/auto/repository.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
function insert(db, table, row) {
  const n = Object.keys(row);
  db.sqlite.prepare(`INSERT INTO ${table}(${n.join(',')}) VALUES(${n.map(() => '?').join(',')})`).run(...Object.values(row));
}
function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  db.sqlite.exec(sql('0018_releases.sql')); db.sqlite.exec(sql('0019_release_apply.sql'));
  db.sqlite.exec(sql('0020_mcs_auto_foundation.sql')); db.sqlite.exec(sql('0021_mcs_auto_rollout.sql'));
  return { db, repo: new AutoRepository(db, () => NOW, { tenant: 'self' }) };
}
const opRow = (over = {}) => ({
  tenant_id: 'self', device_id: 'dev-1', operation_id: crypto.randomUUID(),
  product: 'hermes-mcs', trust_domain: 'td', environment: 'env', stream_id: 'st',
  installation_id: 'inst', realm_epoch: 'realm-1',
  target_release_id: H, request_hash: H, phase: 'started', slot_held: 1,
  execution_revision: 1, revision: 1, created_at: NOW, updated_at: NOW, ...over,
});
const supportOpRow = (over = {}) => ({
  tenant_id: 'self', operation_id: crypto.randomUUID(), case_id: 'case-1',
  installation_id: 'inst', environment: 'env', device_id: 'dev-1',
  request_hash: H, requested_by: H, requester_issuer: 'iss', requester_subject: 'sub',
  intent: '{}', intent_hash: H, state: 'running', created_at: NOW, expires_at: NOW + 60000, updated_at: NOW, ...over,
});

test('migration: 0020/0021が既存schemaへ追加適用できる', t => {
  const { db } = setup(t);
  const names = db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='table' AND (name LIKE 'mcs_auto_%' OR name LIKE 'mcs_rollout%')").all().map(r => r.name);
  assert.equal(names.length, 24);
});

test('deviceConflictGuard: auto未解決と旧family未解決を両方向で拒否', t => {
  const { db } = setup(t);
  db.sqlite.exec('PRAGMA foreign_keys=OFF'); // guard意味試験のため旧family行をFK鎖なしでseedする
  const g = deviceConflictGuard('self', 'dev-1');
  const okSql = `SELECT (${g.sql}) AS permitted`;
  assert.equal(db.sqlite.prepare(okSql).get(...g.args).permitted, 1);
  // auto未解決phaseは拒否、終端phase+slot解放は許可
  insert(db, 'mcs_auto_operations', opRow({ phase: 'started' }));
  assert.equal(db.sqlite.prepare(okSql).get(...g.args).permitted, 0);
  db.sqlite.prepare("UPDATE mcs_auto_operations SET phase='verified',slot_held=0").run();
  assert.equal(db.sqlite.prepare(okSql).get(...g.args).permitted, 1);
  for (const phase of AUTO_UNRESOLVED_PHASES) {
    db.sqlite.prepare('DELETE FROM mcs_auto_operations').run();
    insert(db, 'mcs_auto_operations', opRow({ phase }));
    assert.equal(db.sqlite.prepare(okSql).get(...g.args).permitted, 0, phase);
  }
  db.sqlite.prepare('DELETE FROM mcs_auto_operations').run();
  // 旧family: support_operations runningは拒否、succeededは許可
  insert(db, 'support_operations', supportOpRow({ state: 'running' }));
  assert.equal(db.sqlite.prepare(okSql).get(...g.args).permitted, 0);
  db.sqlite.prepare("UPDATE support_operations SET state='succeeded'").run();
  assert.equal(db.sqlite.prepare(okSql).get(...g.args).permitted, 1);
});

// R22: 旧familyの正本未解決定義(slot_held=1)・integrity hold・auto slotをguardが拾うこと。
// CHECK/FKを迂回してseedするのはguardのSQL意味だけを試験するためで、行の正当性は各migration側。
function seedRow(db, table, over = {}) {
  const row = {};
  for (const c of db.sqlite.prepare(`PRAGMA table_info(${table})`).all()) {
    if (!c.notnull || c.dflt_value !== null || c.name === 'rowid') continue;
    row[c.name] = /INT/i.test(c.type) ? 1 : 'x';
  }
  insert(db, table, { ...row, ...over });
}

test('deviceConflictGuard R22: slot_held・failed+slot・integrity hold・他tenant非干渉', t => {
  const { db } = setup(t);
  db.sqlite.exec('PRAGMA foreign_keys=OFF');
  db.sqlite.exec('PRAGMA ignore_check_constraints=ON');
  // guard意味試験のためretained/binding triggerを外す(行の正当性は各migration側で別途検証済み)
  for (const tr of db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='trigger'").all()) {
    db.sqlite.exec(`DROP TRIGGER ${tr.name}`);
  }
  const g = deviceConflictGuard('self', 'dev-1');
  const okSql = `SELECT (${g.sql}) AS permitted`;
  const permitted = () => db.sqlite.prepare(okSql).get(...g.args).permitted;
  assert.equal(permitted(), 1);

  // release_apply: state='failed'かつslot_held=1は正規に残り得る未解決 → 拒否
  seedRow(db, 'release_apply_operations', { tenant_id: 'self', device_id: 'dev-1', state: 'failed', slot_held: 1, released_prestart: 0 });
  assert.equal(permitted(), 0, 'release_apply failed+slot_held=1');
  db.sqlite.prepare("UPDATE release_apply_operations SET slot_held=0, released_prestart=1").run();
  assert.equal(permitted(), 1, 'slot解放後は許可');
  db.sqlite.prepare('DELETE FROM release_apply_operations').run();

  // support_config: grant前state(proposed)でもslot_held=1なら拒否
  seedRow(db, 'support_config_operations', { tenant_id: 'self', device_id: 'dev-1', state: 'proposed', slot_held: 1 });
  assert.equal(permitted(), 0, 'support_config proposed+slot_held=1');
  db.sqlite.prepare('DELETE FROM support_config_operations').run();

  // support_restart: 未解決state(running)はslot_held無しでも拒否、終端は許可
  seedRow(db, 'support_restart_operations', { tenant_id: 'self', device_id: 'dev-1', state: 'running' });
  assert.equal(permitted(), 0, 'support_restart running');
  db.sqlite.prepare("UPDATE support_restart_operations SET state='succeeded'").run();
  assert.equal(permitted(), 1, 'support_restart succeeded');
  db.sqlite.prepare('DELETE FROM support_restart_operations').run();

  // auto: phase終端でもslot_held=1が残れば拒否
  insert(db, 'mcs_auto_operations', opRow({ phase: 'verified', slot_held: 1 }));
  assert.equal(permitted(), 0, 'auto verified+slot_held=1');
  db.sqlite.prepare('DELETE FROM mcs_auto_operations').run();

  // integrity holdのみでも拒否(旧operationが解消済みでもholdは未解決)
  seedRow(db, 'release_apply_integrity_holds', { tenant_id: 'self', device_id: 'dev-1' });
  assert.equal(permitted(), 0, 'release_apply integrity hold');
  db.sqlite.prepare('DELETE FROM release_apply_integrity_holds').run();
  seedRow(db, 'support_config_integrity_holds', { tenant_id: 'self', device_id: 'dev-1' });
  assert.equal(permitted(), 0, 'support_config integrity hold');
  db.sqlite.prepare('DELETE FROM support_config_integrity_holds').run();

  // 別tenant・別deviceの未解決行は干渉しない
  seedRow(db, 'release_apply_operations', { tenant_id: 'other', device_id: 'dev-1', state: 'running', slot_held: 1 });
  seedRow(db, 'release_apply_operations', { tenant_id: 'self', device_id: 'dev-2', state: 'running', slot_held: 1 });
  assert.equal(permitted(), 1, '他tenant/別deviceは非干渉');
});

test('tenant slot: commit経由で原子的に取得し二重取得を拒否、releaseで解放', async t => {
  const { db, repo } = setup(t);
  const w = (opId, env = 'env') => [slotInsert('self', env, opId, 'dev-1')];
  const g = slotFreeGuard('self', 'env');
  const op1 = crypto.randomUUID(), op2 = crypto.randomUUID();
  await repo.commit('self', crypto.randomUUID(), NOW, 'slot1', g.sql, g.args, w(op1));
  assert.equal((await slotReleaseCheck(db)), 1);
  // 同一tenant+environmentの2件目はguard不成立で409
  await assert.rejects(repo.commit('self', crypto.randomUUID(), NOW, 'slot2', g.sql, g.args, w(op2)), e => e.status === 409);
  // 別environmentは独立
  const g2 = slotFreeGuard('self', 'env2');
  await repo.commit('self', crypto.randomUUID(), NOW, 'slot3', g2.sql, g2.args, w(op2, 'env2'));
  // release後は再取得可能
  await repo.commit('self', crypto.randomUUID(), NOW, 'rel', '1=1', [], [slotRelease('self', 'env', op1)]);
  await repo.commit('self', crypto.randomUUID(), NOW, 'slot4', g.sql, g.args, w(op2));
});
const slotReleaseCheck = db => db.sqlite.prepare('SELECT COUNT(*) n FROM mcs_auto_tenant_slots').get().n;

test('durable dedupe: start_requests/operations/attemptsのlookupがrequest_commitsを越えて残る', async t => {
  const { db, repo } = setup(t);
  const rid = crypto.randomUUID(), oid = crypto.randomUUID(), key = H;
  insert(db, 'mcs_auto_start_requests', {
    tenant_id: 'self', device_id: 'dev-1', request_id: rid, operation_id: oid,
    request_raw: '{}', request_sha256: H, created_at: NOW,
  });
  insert(db, 'mcs_auto_operations', opRow({ operation_id: oid, phase: 'grant_issued' }));
  insert(db, 'mcs_auto_attempts', {
    tenant_id: 'self', installation_id: 'inst', device_id: 'dev-1', attempt_key: key, operation_id: oid,
    target_release_id: H, profile_sha256: H, source_schema: 's', target_schema: 't',
    data_contract_sha256: H, config_contract_sha256: H, state: 'reserved', reserved_at: NOW,
  });
  assert.equal((await startRequest(repo, 'self', 'dev-1', rid)).request_id, rid);
  assert.equal((await operation(repo, 'self', 'dev-1', oid)).phase, 'grant_issued');
  assert.equal((await activeAutoOperation(repo, 'self', 'dev-1')).operation_id, oid);
  // 別device/別requestは見えない
  assert.equal(await startRequest(repo, 'self', 'dev-2', rid), null);
  assert.equal(await operation(repo, 'self', 'dev-1', crypto.randomUUID()), null);
});
