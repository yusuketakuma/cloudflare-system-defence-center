import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW } from './support.js';

// CEN02/07 受入証跡: migration 0024 が admin_scope_grants を再構築して
// 'release.rollout.manage' をCHECKへ追加する際、既存行・列・FK・制約を
// 保存し、新permissionを自動付与しないことを静的/fixtureレベルで検証する。
const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const MIGRATIONS = ['0018_releases.sql', '0019_release_apply.sql', '0020_mcs_auto_foundation.sql',
  '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql'];

function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of MIGRATIONS) db.sqlite.exec(sql(m));
  const issuer = 'https://synthetic.cloudflareaccess.com';
  db.sqlite.prepare("INSERT INTO admin_memberships VALUES('self',?,'grant-subject','tenant_admin',1)").run(issuer);
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic','active',?)")
    .run(crypto.randomUUID(), NOW);
  const deviceId = db.sqlite.prepare("SELECT device_id FROM devices WHERE alias='Synthetic'").get().device_id;
  // 移行前の既存grant: installation scope・device scope・失効済みの3系統をseedする。
  // device_idとrevoked_atは別項目。active grantはrevoked_at=NULLでなければならない。
  const grants = [
    ['g-install', 'fleet.read', null, null, null],
    ['g-device', 'support.operate', 'device', deviceId, null],
    ['g-revoked', 'lifecycle.manage', null, null, NOW - 5000],
  ];
  for (const [grantId, permission, scopeKind, deviceId_, revokedAt] of grants) {
    const scope = scopeKind ?? 'installation';
    db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at)
      VALUES('self',?,?,'grant-subject','self','synthetic',?,?,?,1,'realm-x',?,?,?,?)`)
      .run(grantId, issuer, scope, scopeKind === 'device' ? deviceId_ : null, permission,
        NOW - 1000, NOW + 86400000, revokedAt, NOW - 2000);
  }
  return { db, issuer, deviceId };
}

const tableInfo = db => db.sqlite.prepare('PRAGMA table_info(admin_scope_grants)').all()
  .map(c => `${c.name}:${c.type}:${c.notnull}:${c.dflt_value}:${c.pk}`).join('|');
const foreignKeys = db => db.sqlite.prepare('PRAGMA foreign_key_list(admin_scope_grants)').all()
  .map(f => `${f.table}:${f.from}->${f.to}`).sort().join('|');
const grantRows = db => db.sqlite.prepare('SELECT * FROM admin_scope_grants ORDER BY grant_id').all();

test('0024: 既存grant行・列・FK・indexを保存しrelease.rollout.manageを自動付与しない', t => {
  const x = setup(t);
  const before = { info: tableInfo(x.db), fk: foreignKeys(x.db), rows: grantRows(x.db) };
  assert.equal(before.rows.length, 3);
  // active device grantはdevice_idが入りrevoked_atはNULL、失効grantはrevoked_atが入る
  const deviceGrant = before.rows.find(r => r.grant_id === 'g-device');
  assert.equal(deviceGrant.device_id, x.deviceId);
  assert.equal(deviceGrant.revoked_at, null);
  const revokedGrant = before.rows.find(r => r.grant_id === 'g-revoked');
  assert.equal(revokedGrant.revoked_at, NOW - 5000);

  x.db.sqlite.exec(sql('0024_mcs_auto_rollout_permission.sql'));

  const after = { info: tableInfo(x.db), fk: foreignKeys(x.db), rows: grantRows(x.db) };
  assert.equal(after.info, before.info, '列定義が変化した');
  assert.equal(after.fk, before.fk, '外部キーが変化した');
  assert.deepEqual(after.rows, before.rows, '既存grant行が変化した');
  assert.ok(x.db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name='admin_grant_subject'").get(), 'index欠落');

  // 新permissionは明示INSERTでのみ成立し、既存行への自動付与はない
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM admin_scope_grants WHERE permission='release.rollout.manage'").get().c, 0);
  x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self','g-rollout',?,'grant-subject','self','synthetic','installation',NULL,'release.rollout.manage',1,'realm-x',?,?,?)`)
    .run(x.issuer, NOW - 1, NOW + 1000, NOW);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM admin_scope_grants WHERE permission='release.rollout.manage'").get().c, 1);

  // 旧permissionも引き続き受理され、未知permissionはCHECKで拒否される
  x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self','g-old2',?,'grant-subject','self','synthetic','installation',NULL,'audit.read',1,'realm-x',?,?,?)`)
    .run(x.issuer, NOW - 1, NOW + 1000, NOW);
  assert.throws(() => x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self','g-bad',?,'grant-subject','self','synthetic','installation',NULL,'admin.root',1,'realm-x',?,?,?)`)
    .run(x.issuer, NOW - 1, NOW + 1000, NOW), /CHECK/);

  // scope_kind整合と期間CHECKも維持される
  assert.throws(() => x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self','g-bad2',?,'grant-subject','self','synthetic','device',NULL,'fleet.read',1,'realm-x',?,?,?)`)
    .run(x.issuer, NOW - 1, NOW + 1000, NOW), /CHECK/);
  assert.throws(() => x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self','g-bad3',?,'grant-subject','self','synthetic','installation',NULL,'fleet.read',1,'realm-x',?, ?,?)`)
    .run(x.issuer, NOW + 1000, NOW - 1, NOW), /CHECK/);
});
