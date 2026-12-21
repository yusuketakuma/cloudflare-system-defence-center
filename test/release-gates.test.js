import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root=join(dirname(fileURLToPath(import.meta.url)),'..');
const gatesPath=join(root,'docs/release/production-gates.public.json');
const mdPath=join(root,'docs/release/production-gates.md');
const gates=JSON.parse(readFileSync(gatesPath,'utf8'));
const md=readFileSync(mdPath,'utf8');

test('production-gates.public.json: schema・一意ID・参照整合',()=>{
  assert.equal(gates.schema_version,'sdc.production-gates.v1');
  assert.ok(gates.recorded_at>='2026-11-25');
  const ids=gates.gates.map(g=>g.id);
  assert.equal(new Set(ids).size,ids.length,'gate idは一意');
  for(const id of ['PROD-01','PROD-02','PROD-03','PROD-04','PROD-05','PROD-06','PROD-07','PROD-08','PROD-09','PROD-10','PROD-11','PROD-12','PROD-13','PROD-14','PROD-15'])assert.ok(ids.includes(id),id);
  for(const feature of gates.feature_readiness){
    for(const id of feature.blocking_gates)assert.ok(ids.includes(id),`${feature.feature}の未知gate ${id}`);
  }
  for(const snapshot of gates.documentation_snapshots){
    assert.ok(existsSync(join(root,snapshot.path)),`${snapshot.path} が存在する`);
  }
  assert.ok(gates.prohibited_until_gates_close.includes('unapproved production deployment or deployment beyond documented limited exceptions'));
  assert.ok(Array.isArray(gates.limited_deployment_exceptions),'限定適用例外は配列');
  for(const exception of gates.limited_deployment_exceptions){
    assert.ok(existsSync(join(root,exception.record)),`${exception.record} が存在する`);
    for(const id of exception.does_not_close)assert.ok(ids.includes(id),`限定適用例外の未知gate ${id}`);
  }
});

test('production-gates.md: 表とJSONの状態が一致しsnapshot注意を保持する',()=>{
  for(const gate of gates.gates){
    const row=new RegExp(`\\| ${gate.id} \\|[^\\n]*\\| ${gate.status} \\|`);
    assert.match(md,row,`${gate.id} の表記と状態`);
  }
  assert.match(md,/implementation-matrix\.json\)は2026-10-24時点/);
  assert.match(md,/古い台帳の「未実装」表示だけで現行コードを判断しない/);
  assert.match(md,/2026-11-25 の現行整理/);
});

test('implementation matrixとv3 ledger: 現行利用注意を保持する',()=>{
  const matrix=JSON.parse(readFileSync(join(root,'docs/release/implementation-matrix.json'),'utf8'));
  assert.match(matrix.current_use_note,/production-gates\.public\.jsonを正本/);
  const ledger=JSON.parse(readFileSync(join(root,'docs/release/mcs-autoupdate-v3-acceptance-ledger.json'),'utf8'));
  assert.match(ledger.current_use_note,/現行完了率やrelease判定にはdocs\/release\/production-gates\.public\.json/);
  const ignore=readFileSync(join(root,'.gitignore'),'utf8');
  assert.match(ignore,/docs\/release\/production-gates\.json/,'実環境識別子を含み得る詳細JSONは引き続きignoreする');
});
