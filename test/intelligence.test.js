import test from 'node:test';
import assert from 'node:assert/strict';
import { createIntelligenceClient, INTELLIGENCE_LIMITS, KEV_URL, OSV_ORIGIN, intelligenceHealth, normalizeAliases, assessAdvisory, reconcileFindings } from '../fleet/intelligence.js';

const NOW = Date.parse('2026-10-23T06:00:00Z');
const MODIFIED = '2026-10-22T00:00:00Z';
const query = (name = 'synthetic-package', version = '1.0.0', ecosystem = 'PyPI') => ({ public: true, package: { ecosystem, name }, version });
const stub = (id = 'SYNTHETIC-1', modified = MODIFIED) => ({ id, modified });
const advisory = (id = 'SYNTHETIC-1', extra = {}) => ({ ...stub(id), aliases: ['CVE-2026-10001'],
  affected: [{ package: query().package, versions: ['1.0.0'] }], ...extra });
const catalog = (extra = {}) => ({ catalogVersion: '2026.10.23', dateReleased: '2026-10-23T00:00:00Z', count: 1,
  vulnerabilities: [{ cveID: 'CVE-2026-10001', vendorProject: 'Synthetic', product: 'Synthetic product', vulnerabilityName: 'Synthetic issue',
    dateAdded: '2026-10-22', dueDate: '2026-11-01', shortDescription: '<script>untrusted</script>', requiredAction: 'Review synthetic issue',
    knownRansomwareCampaignUse: 'Unknown', forensicTriage: 'No', cwes: ['CWE-1'] }], ...extra });
const response = body => Response.json(body);
function client(handler) {
  const calls = [];
  return { calls, client: createIntelligenceClient({ clock: () => NOW, fetcher: async (url, options) => {
    const body = options.body ? JSON.parse(options.body) : undefined; calls.push({ url, body, options });
    assert.equal(options.redirect, 'manual'); assert.equal(options.credentials, 'omit');
    assert.ok(url.startsWith(OSV_ORIGIN + '/v1/') || url === KEV_URL);
    return handler(url, body, options);
  } }) };
}

test('R2 T26 querybatch follows each query cursor separately and fetches every full advisory', async () => {
  const x = client((url, body) => {
    if (url.endsWith('/querybatch')) return response({ results: [{ vulns: [stub('SYNTHETIC-A')], next_page_token: 'shared-cursor' }, { next_page_token: 'shared-cursor' }, {}] });
    if (url.endsWith('/query')) {
      assert.equal(body.page_token, 'shared-cursor');
      return response({ vulns: [stub(body.package.name === 'first' ? 'SYNTHETIC-A2' : 'SYNTHETIC-B')] });
    }
    return response(advisory(url.split('/').at(-1), { details: 'https://arbitrary.invalid/never-fetch', references: [{ type: 'WEB', url: 'https://arbitrary.invalid/never-fetch' }] }));
  });
  const result = await x.client.queryOSV([query('first'), query('second'), query('clean')]);
  assert.equal(result.complete, true); assert.equal(result.health, 'fresh'); assert.match(result.hash, /^[a-f0-9]{64}$/);
  assert.equal(result.source_revision, `sha256:${result.hash}`); assert.equal(result.fetched_at, NOW);
  assert.deepEqual(result.results.map(r => r.advisories.map(a => a.id)), [['SYNTHETIC-A', 'SYNTHETIC-A2'], ['SYNTHETIC-B'], []]);
  assert.equal(result.results[2].version_match, 'not_affected');
  assert.deepEqual(x.calls.filter(c => c.url.endsWith('/query')).map(c => c.body.package.name), ['first', 'second']);
  assert.equal(x.calls.filter(c => c.url.includes('/vulns/')).length, 3);
  assert.ok(x.calls.every(c => !JSON.stringify(c.body ?? null).includes('"public"')));
});

test('R2 T26 page cursor loops retain fetched detail and cannot prove not affected', async () => {
  const x = client(url => response(url.endsWith('/querybatch') ? { results: [{ vulns: [stub()], next_page_token: 'loop' }] } :
    url.endsWith('/query') ? { next_page_token: 'loop' } : advisory()));
  const result = await x.client.queryOSV([query()]);
  assert.equal(result.complete, false); assert.equal(result.health, 'partial');
  assert.equal(result.results[0].version_match, 'unknown'); assert.equal(result.results[0].advisories.length, 1);
  assert.deepEqual(result.results[0].errors, ['OSV_CURSOR_LOOP']);
});

test('R2 T26 page cap and revision changes remain partial', async () => {
  let page = 0;
  const capped = client(url => response(url.endsWith('/querybatch') ? { results: [{ next_page_token: 'page-0' }] } : { next_page_token: `page-${++page}` }));
  const result = await capped.client.queryOSV([query()]);
  assert.equal(result.complete, false); assert.deepEqual(result.results[0].errors, ['OSV_PAGE_LIMIT']);
  assert.equal(capped.calls.length, INTELLIGENCE_LIMITS.pages);
  const changing = client(url => response(url.endsWith('/querybatch') ? { results: [{ vulns: [stub()], next_page_token: 'next' }] } :
    url.endsWith('/query') ? { vulns: [stub('SYNTHETIC-1', '2026-10-23T00:00:00Z')] } : advisory()));
  const changed = await changing.client.queryOSV([query()]); assert.equal(changed.complete, false);
  assert.ok(changed.results[0].errors.includes('OSV_REVISION_CHANGED'));
});

test('R2 T26 missing full detail or mismatched detail cannot make a complete finding', async () => {
  for (const detail of [new Response('private upstream failure', { status: 503 }), response(advisory('OTHER-1')), response(advisory('SYNTHETIC-1', { modified: '2025-01-01T00:00:00Z' }))]) {
    const x = client(url => url.endsWith('/querybatch') ? response({ results: [{ vulns: [stub()] }] }) : detail);
    const result = await x.client.queryOSV([query()]);
    assert.equal(result.complete, false); assert.equal(result.results[0].version_match, 'unknown');
    assert.equal(result.results[0].advisories.length, 0); assert.ok(!JSON.stringify(result).includes('private upstream failure'));
  }
});

test('R2 T26 malformed and truncated batch sizes do not attach results to another query', async () => {
  for (const body of [{ results: [{}] }, { results: [{}, {}, {}] }, { results: [{ vulns: 'invalid' }, {}] }]) {
    const x = client(() => response(body)); const result = await x.client.queryOSV([query('one'), query('two')]);
    assert.equal(result.complete, false); assert.equal(result.results[0].version_match, 'unknown');
  }
});

test('R2 T30 sends only explicitly public exact identifiers and strips local classification', async () => {
  const invalid = [
    { ...query(), public: false }, { package: query().package, version: '1' }, { ...query(), direct_url: 'file:///private' },
    query('/private/local'), query('../private'), query('https://user:password@private.invalid/repo'), query('user@private.invalid'),
    { public: true, commit: 'not-a-commit' }, { ...query(), version: 'file:///private' },
    { ...query(), package: { ...query().package, purl: 'pkg:pypi/example' } },
  ];
  const x = client(() => { throw new Error('must not fetch'); }); const rejected = await x.client.queryOSV(invalid);
  assert.equal(x.calls.length, 0); assert.equal(rejected.complete, false); assert.ok(rejected.results.every(r => r.query === null));
  const y = client((_url, body) => response({ results: body.queries.map(() => ({})) }));
  const accepted = await y.client.queryOSV([query('@scope/name', '1.0', 'npm'), query('org.example:artifact', '2.1', 'Maven'), { public: true, commit: 'a'.repeat(40) }]);
  assert.equal(accepted.complete, true); assert.deepEqual(y.calls[0].body.queries[2], { commit: 'a'.repeat(40) });
});

test('R2 T30 batch limit 100 is enforced before external transmission', async () => {
  const x = client((_url, body) => response({ results: body.queries.map(() => ({})) }));
  assert.equal((await x.client.queryOSV(Array.from({ length: 100 }, () => query()))).complete, true);
  assert.equal((await x.client.queryOSV(Array.from({ length: 101 }, () => query()))).complete, false);
  assert.equal(x.calls.length, 1);
});

test('R2 T27 full KEV validates structure and preserves source revision hash dates', async () => {
  const x = client(url => { assert.equal(url, KEV_URL); return response(catalog()); }); const result = await x.client.fetchKEV();
  assert.equal(result.complete, true); assert.equal(result.source_revision, '2026.10.23'); assert.equal(result.health, 'fresh');
  assert.match(result.hash, /^[a-f0-9]{64}$/); assert.equal(result.vulnerabilities[0].forensicTriage, 'No');
});

test('R2 T27 KEV rejects count CVE duplicate and invalid date inconsistencies', async () => {
  const item = catalog().vulnerabilities[0];
  const invalid = [catalog({ count: 0, vulnerabilities: [] }), catalog({ count: 2 }), catalog({ dateReleased: '2027-01-01T00:00:00Z' }),
    catalog({ count: 2, vulnerabilities: [item, item] }), ...[
      { cveID: 'not-CVE' }, { dateAdded: '2026-02-30' }, { dueDate: '2026-10-01' }, { dateAdded: '2026-10-24' },
      { requiredAction: null }, { cwes: ['http://arbitrary.invalid'] }, { forensicTriage: 'maybe' },
    ].map(delta => catalog({ vulnerabilities: [{ ...item, ...delta }] }))];
  for (const body of invalid) {
    const result = await client(() => response(body)).client.fetchKEV();
    assert.equal(result.complete, false); assert.equal(result.health, 'partial'); assert.equal(result.vulnerabilities.length, 0);
    assert.deepEqual(result.errors, ['INVALID_KEV_CATALOG']);
  }
});

test('R2 INTEL-01 rejects redirects and HTML and never follows upstream URLs or mirrors', async () => {
  for (const result of [new Response('', { status: 302, headers: { location: 'https://mirror.invalid/feed' } }),
    new Response('<html>upstream error</html>', { headers: { 'content-type': 'text/html' } }), new Response('upstream error', { status: 403 })]) {
    const x = client(() => result), snapshot = await x.client.fetchKEV();
    assert.equal(snapshot.complete, false); assert.equal(x.calls.length, 1); assert.ok(!JSON.stringify(snapshot).includes('upstream error'));
  }
});

test('R2 INTEL-01 enforces expanded streamed byte cap regardless of declared length', async () => {
  let canceled = false;
  const x = client(() => new Response(new ReadableStream({ start(controller) {
    controller.enqueue(new Uint8Array(INTELLIGENCE_LIMITS.bytes)); controller.enqueue(new Uint8Array(1));
  }, cancel() { canceled = true; } }), { headers: { 'content-type': 'application/json', 'content-length': '1', 'content-encoding': 'gzip' } }));
  const result = await x.client.fetchKEV(); assert.deepEqual(result.errors, ['SOURCE_TOO_LARGE']); assert.equal(canceled, true);
});

test('R2 INTEL-01 rejects malformed UTF8 duplicate JSON keys and excessive nesting', async () => {
  const bodies = [new Uint8Array([0xc3, 0x28]), '{"count":1,"count":2}', '['.repeat(34) + '0' + ']'.repeat(34)];
  for (const body of bodies) {
    const x = client(() => new Response(body, { headers: { 'content-type': 'application/json' } }));
    assert.deepEqual((await x.client.fetchKEV()).errors, ['SOURCE_FORMAT']);
  }
});

test('R2 INTEL-01 deadline covers a stalled body after headers and aborts fetch', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] }); let signal;
  const x = client((_url, _body, options) => { signal = options.signal; return new Response(new ReadableStream({
    pull() { return new Promise(() => {}); },
  }), { headers: { 'content-type': 'application/json' } }); });
  const pending = x.client.fetchKEV(); await Promise.resolve(); await Promise.resolve();
  t.mock.timers.tick(INTELLIGENCE_LIMITS.timeout); const result = await pending;
  assert.deepEqual(result.errors, ['SOURCE_TIMEOUT']); assert.equal(signal.aborted, true);
});

test('R2 INTEL-01 clock deadline also rejects a body delivered after timeout', async () => {
  let now = NOW;
  const x = createIntelligenceClient({ clock: () => now, fetcher: async () => { now += 15001; return response(catalog()); } });
  assert.deepEqual((await x.fetchKEV()).errors, ['SOURCE_TIMEOUT']);
});

test('R2 T27 aliases retain each original source ID without transitive merging', () => {
  assert.deepEqual(normalizeAliases('SYNTHETIC-1', ['cve-2026-10001', 'CVE-2026-10001', 'ghsa-abcd-1234-5678']), ['SYNTHETIC-1', 'CVE-2026-10001', 'GHSA-abcd-1234-5678']);
  const shared = { complete: true, fetched_at: NOW, health: 'fresh', vulnerabilities: catalog().vulnerabilities };
  const first = { id: 'SYNTHETIC-1', modified: MODIFIED, withdrawn: null, aliases: ['CVE-2026-10001'], hash: 'a', fetched_at: NOW, record: advisory() };
  const second = { ...first, id: 'SYNTHETIC-2', aliases: ['SYNTHETIC-1'], record: advisory('SYNTHETIC-2') };
  const a = assessAdvisory(query(), first, shared, NOW), b = assessAdvisory(query(), second, shared, NOW);
  assert.equal(a.known_exploited, true); assert.equal(b.known_exploited, false); assert.notEqual(a.source_id, b.source_id);
  assert.equal(a.resolution, 'open'); assert.equal(a.exposure, 'unknown');
});

test('R2 T29 exact versions are affected and unparsed ranges remain candidate', () => {
  const row = { id: 'SYNTHETIC-1', modified: MODIFIED, withdrawn: null, aliases: [], hash: 'a', fetched_at: NOW, record: advisory() };
  assert.equal(assessAdvisory(query(), row, null, NOW).version_match, 'affected');
  assert.equal(assessAdvisory(query('synthetic-package', 'v1.0.0'), row, null, NOW).version_match, 'candidate');
  assert.equal(assessAdvisory(query('synthetic-package', '1.0.0', 'npm'), row, null, NOW).version_match, 'candidate');
  assert.equal(assessAdvisory({ commit: 'a'.repeat(40) }, row, null, NOW).version_match, 'affected');
  const withdrawn = assessAdvisory(query(), { ...row, withdrawn: MODIFIED }, null, NOW);
  assert.equal(withdrawn.resolution, 'withdrawn'); assert.equal(withdrawn.version_match, 'not_affected');
  assert.equal(withdrawn.known_exploited, null);
});

const finding = (id = 'SYNTHETIC-1') => ({ source: 'OSV', source_id: id, package: query().package, version: '1.0.0', commit: null, resolution: 'open', intel_health: 'fresh' });
function evaluation() {
  return { now: NOW, runtimeVerified: true,
    inventory: { complete: true, fetched_at: NOW, runtime: { mode: 'hermes', python_version: '3.14.8' }, hash: 'a', source_revision: 'installed-v1',
      packages: [{ ecosystem: 'PyPI', name: 'synthetic-package', version: '2.0.0', public: true }] },
    osv: { complete: true, fetched_at: NOW, results: [{ query: { package: query().package, version: '2.0.0' }, complete: true, advisories: [] }] } };
}

test('R2 T28 partial stale inventory failure and anomalous disappearance never resolve findings', () => {
  const original = finding(), other = { ...finding('SYNTHETIC-2'), package: query('other').package };
  for (const options of [{ ...evaluation(), osv: { ...evaluation().osv, complete: false } },
    { ...evaluation(), inventory: { ...evaluation().inventory, complete: false } },
    { ...evaluation(), inventory: { ...evaluation().inventory, fetched_at: NOW - 86400001 } }]) {
    const result = reconcileFindings([original], [other], options);
    assert.equal(result.findings[0].resolution, 'open'); assert.equal(result.findings[0].intel_health, 'partial');
  }
  const empty = reconcileFindings([original], [], evaluation()); assert.equal(empty.findings[0].resolution, 'open');
  assert.deepEqual(empty.errors, ['ANOMALOUS_FINDING_DISAPPEARANCE']); assert.equal(original.intel_health, 'fresh');
});

test('R2 T28 verified runtime and complete matching current package are required to close a finding', () => {
  const incoming = { ...finding('SYNTHETIC-2'), package: query('other').package };
  for (const options of [{ ...evaluation(), runtimeVerified: false },
    { ...evaluation(), inventory: { ...evaluation().inventory, packages: [] } },
    { ...evaluation(), osv: { ...evaluation().osv, results: [{ query: { package: query('other').package, version: '2.0.0' }, complete: true, advisories: [] }] } }]) {
    assert.equal(reconcileFindings([finding()], [incoming], options).findings[0].resolution, 'open');
  }
  assert.equal(reconcileFindings([finding()], [incoming], evaluation()).findings[0].resolution, 'fixed_verified');
  const alias = { ...evaluation(), osv: { ...evaluation().osv, results: [{ ...evaluation().osv.results[0], advisories: [{ id: 'SYNTHETIC-ALIAS', aliases: ['CVE-2026-10001'] }] }] } };
  assert.equal(reconcileFindings([{ ...finding(), aliases: ['CVE-2026-10001'] }], [incoming], alias).findings[0].resolution, 'open');
});

test('R2 T28 freshness is independent of severity and accepted risk remains explicit', () => {
  assert.equal(intelligenceHealth({ complete: true, fetched_at: NOW - 86400001 }, NOW), 'stale');
  assert.equal(intelligenceHealth({ complete: false, fetched_at: NOW }, NOW), 'partial');
  assert.equal(intelligenceHealth(null, NOW), 'unavailable');
  const old = { ...finding(), resolution: 'accepted_risk' }, incoming = finding();
  const result = reconcileFindings([old], [incoming], evaluation());
  assert.equal(result.findings[0].resolution, 'accepted_risk'); assert.equal(incoming.resolution, 'open');
});
