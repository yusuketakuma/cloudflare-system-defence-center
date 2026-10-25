import { digest, strictJSON } from '../src/security.js';

export const OSV_ORIGIN = 'https://api.osv.dev';
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const INTELLIGENCE_LIMITS = Object.freeze({ batch: 100, pages: 100, advisories: 10000, bytes: 16 * 1024 * 1024, timeout: 15000, freshness: 86400000 });
const timestamp = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) &&
  Number.isFinite(Date.parse(value)) && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$/.test(value);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const fields = (value, expected) => record(value) && Object.keys(value).length === expected.length && expected.every(k => Object.hasOwn(value, k));
const text = (value, limit = 65536) => typeof value === 'string' && value.length <= limit;

class IntelligenceError extends Error {
  constructor(code) { super(code); this.code = code; }
}
const fail = code => { throw new IntelligenceError(code); };
const code = error => error instanceof IntelligenceError ? error.code : 'SOURCE_UNAVAILABLE';

// Only an explicitly classified public identifier reaches the external service.
function publicQuery(value) {
  if (value?.public !== true) fail('NON_PUBLIC_QUERY');
  if (fields(value, ['public', 'commit']) && /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(value.commit)) return { commit: value.commit };
  if (!fields(value, ['public', 'package', 'version']) || !fields(value.package, ['ecosystem', 'name'])) fail('INVALID_QUERY');
  const { ecosystem, name } = value.package;
  if (typeof ecosystem !== 'string' || !/^[A-Za-z][A-Za-z0-9 .:+_-]{0,63}$/.test(ecosystem) || ecosystem === 'GIT' ||
      typeof name !== 'string' || !/^[A-Za-z0-9@][A-Za-z0-9._/@:+-]{0,254}$/.test(name) || name.includes('://') ||
      (name.includes(':') && !(ecosystem === 'Maven' && /^[A-Za-z0-9._-]+:[A-Za-z0-9._-]+$/.test(name))) ||
      name.split('/').some(p => !p || p === '.' || p === '..') ||
      (name.includes('@') && !(ecosystem === 'npm' && /^@[a-z0-9._-]+\/[a-z0-9._-]+$/i.test(name))) ||
      typeof value.version !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._+!~:-]{0,127}$/.test(value.version)) fail('INVALID_QUERY');
  return { package: { ecosystem, name }, version: value.version };
}

export function intelligenceHealth(snapshot, now = Date.now()) {
  if (!snapshot || snapshot.health === 'unavailable') return 'unavailable';
  if (snapshot.complete !== true) return 'partial';
  if (!Number.isFinite(snapshot.fetched_at) || snapshot.fetched_at > now + 300000 || now - snapshot.fetched_at > INTELLIGENCE_LIMITS.freshness) return 'stale';
  return 'fresh';
}

export function normalizeAliases(id, aliases = []) {
  return [...new Set([id, ...aliases].filter(identifier).map(value => {
    if (/^CVE-\d{4}-\d{4,19}$/i.test(value)) return value.toUpperCase();
    if (/^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(value)) return `GHSA-${value.slice(5).toLowerCase()}`;
    return value;
  }))];
}

function validatePage(body) {
  if (!record(body) || (body.vulns !== undefined && !Array.isArray(body.vulns)) ||
      (body.next_page_token !== undefined && (typeof body.next_page_token !== 'string' || !body.next_page_token.length || body.next_page_token.length > 4096))) fail('INVALID_OSV_PAGE');
  const vulnerabilities = body.vulns ?? [];
  if (vulnerabilities.length > INTELLIGENCE_LIMITS.advisories || vulnerabilities.some(v => !record(v) || !identifier(v.id) || !timestamp(v.modified))) fail('INVALID_OSV_PAGE');
  return { vulnerabilities, token: body.next_page_token };
}

function validateAdvisory(body, expected) {
  if (!record(body) || body.id !== expected.id || !timestamp(body.modified) || Date.parse(body.modified) < Date.parse(expected.modified) ||
      (body.published !== undefined && !timestamp(body.published)) || (body.withdrawn !== undefined && !timestamp(body.withdrawn)) ||
      (body.aliases !== undefined && (!Array.isArray(body.aliases) || body.aliases.some(v => !identifier(v)))) ||
      (!body.withdrawn && !Array.isArray(body.affected)) ||
      (body.affected !== undefined && (!Array.isArray(body.affected) || body.affected.some(a => !record(a) || !record(a.package) ||
        !text(a.package.name, 1024) || !text(a.package.ecosystem, 128) ||
        (a.versions !== undefined && (!Array.isArray(a.versions) || a.versions.some(v => !text(v, 1024)))))))) fail('INVALID_OSV_DETAIL');
  return body;
}

function validateKEV(body, now) {
  if (!record(body) || !text(body.catalogVersion, 128) || !body.catalogVersion || !timestamp(body.dateReleased) || Date.parse(body.dateReleased) > now + 300000 ||
      !Number.isSafeInteger(body.count) || body.count < 1 || body.count > 100000 || !Array.isArray(body.vulnerabilities) || body.count !== body.vulnerabilities.length) fail('INVALID_KEV_CATALOG');
  const seen = new Set();
  const date = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`)) && new Date(`${value}T00:00:00Z`).toISOString().slice(0, 10) === value;
  for (const item of body.vulnerabilities) {
    if (!record(item) || !/^CVE-\d{4}-\d{4,19}$/.test(item.cveID ?? '') || seen.has(item.cveID) ||
        !['vendorProject', 'product', 'vulnerabilityName', 'shortDescription', 'requiredAction'].every(k => text(item[k])) ||
        !date(item.dateAdded) || !date(item.dueDate) || item.dateAdded > body.dateReleased.slice(0, 10) || item.dueDate < item.dateAdded ||
        (item.notes !== undefined && !text(item.notes)) ||
        (item.knownRansomwareCampaignUse !== undefined && !['Known', 'Unknown'].includes(item.knownRansomwareCampaignUse)) ||
        (item.forensicTriage !== undefined && !['Yes', 'No'].includes(item.forensicTriage)) ||
        (item.cwes !== undefined && (!Array.isArray(item.cwes) || item.cwes.some(c => !/^CWE-\d+$/.test(c))))) fail('INVALID_KEV_CATALOG');
    seen.add(item.cveID);
  }
  return body;
}

export function createIntelligenceClient({ fetcher = fetch, clock = () => Date.now() } = {}) {
  async function request(url, body) {
    if (!(url === KEV_URL || url === `${OSV_ORIGIN}/v1/querybatch` || url === `${OSV_ORIGIN}/v1/query` ||
        /^https:\/\/api\.osv\.dev\/v1\/vulns\/[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$/.test(url))) fail('SOURCE_NOT_ALLOWED');
    const controller = new AbortController(), deadline = clock() + INTELLIGENCE_LIMITS.timeout;
    let reader, timer;
    const check = () => { if (clock() >= deadline || controller.signal.aborted) fail('SOURCE_TIMEOUT'); };
    const timeout = new Promise((_, reject) => { timer = setTimeout(() => {
      controller.abort(); reader?.cancel().catch(() => {}); reject(new IntelligenceError('SOURCE_TIMEOUT'));
    }, INTELLIGENCE_LIMITS.timeout); });
    try {
      return await Promise.race([timeout, (async () => {
        const response = await fetcher(url, { method: body === undefined ? 'GET' : 'POST', redirect: 'manual', credentials: 'omit', referrerPolicy: 'no-referrer',
          headers: body === undefined ? { accept: 'application/json' } : { accept: 'application/json', 'content-type': 'application/json' },
          ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: controller.signal });
        check();
        const reject = reason => { response.body?.cancel().catch(() => {}); fail(reason); };
        if (response.status >= 300 && response.status < 400 || response.redirected || response.url && response.url !== url) reject('SOURCE_REDIRECT');
        if (response.status !== 200) reject('SOURCE_HTTP_ERROR');
        if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(response.headers.get('content-type') ?? '') || !response.body) reject('SOURCE_FORMAT');
        reader = response.body.getReader();
        const chunks = []; let length = 0;
        try {
          for (;;) {
            const { value, done } = await reader.read(); check();
            if (done) break;
            length += value.byteLength;
            if (length > INTELLIGENCE_LIMITS.bytes) { reader.cancel().catch(() => {}); fail('SOURCE_TOO_LARGE'); }
            chunks.push(value);
          }
        } finally { reader.releaseLock(); }
        const raw = new Uint8Array(length); let offset = 0;
        for (const chunk of chunks) { raw.set(chunk, offset); offset += chunk.byteLength; }
        let parsed;
        try { parsed = strictJSON(new TextDecoder('utf-8', { fatal: true }).decode(raw), 32); }
        catch { fail('SOURCE_FORMAT'); }
        check(); const hash = await digest(raw); check();
        return { body: parsed, hash, fetched_at: clock() };
      })()]);
    } catch (error) {
      controller.abort(); reader?.cancel().catch(() => {}); throw error;
    } finally { clearTimeout(timer); }
  }

  return {
    async queryOSV(queries) {
      const started = clock(), responses = [], errors = [], results = [];
      if (!Array.isArray(queries) || !queries.length || queries.length > INTELLIGENCE_LIMITS.batch)
        return { source: 'OSV', fetched_at: started, hash: null, source_revision: null, complete: false, health: 'partial', errors: ['INVALID_BATCH'], results };
      const valid = [];
      for (let index = 0; index < queries.length; index++) {
        try {
          const query = publicQuery(queries[index]);
          const result = { index, query, complete: true, health: 'fresh', errors: [], advisories: [], version_match: 'unknown' };
          results.push(result); valid.push(result);
        } catch (error) { results.push({ index, query: null, complete: false, health: 'partial', errors: [code(error)], advisories: [], version_match: 'unknown' }); }
      }
      if (valid.length) {
        let batch;
        try {
          const response = await request(`${OSV_ORIGIN}/v1/querybatch`, { queries: valid.map(v => v.query) }); responses.push(response.hash);
          if (!record(response.body) || !Array.isArray(response.body.results) || response.body.results.length !== valid.length) fail('INVALID_OSV_BATCH');
          batch = response.body.results;
        } catch (error) {
          const reason = code(error); errors.push(reason);
          for (const result of valid) { result.complete = false; result.health = responses.length ? 'partial' : 'unavailable'; result.errors.push(reason); }
        }
        const details = new Map();
        if (batch) for (let index = 0; index < valid.length; index++) {
          const result = valid[index], stubs = new Map(), tokens = new Set();
          try {
            let page = batch[index], pageCount = 0;
            for (;;) {
              const { vulnerabilities, token } = validatePage(page); pageCount++;
              for (const item of vulnerabilities) {
                if (stubs.has(item.id) && stubs.get(item.id).modified !== item.modified) fail('OSV_REVISION_CHANGED');
                stubs.set(item.id, item);
                if (stubs.size > INTELLIGENCE_LIMITS.advisories) fail('OSV_RESULT_LIMIT');
              }
              if (!token) break;
              if (tokens.has(token)) fail('OSV_CURSOR_LOOP');
              if (pageCount >= INTELLIGENCE_LIMITS.pages) fail('OSV_PAGE_LIMIT');
              tokens.add(token);
              const response = await request(`${OSV_ORIGIN}/v1/query`, { ...result.query, page_token: token });
              responses.push(response.hash); page = response.body;
            }
          } catch (error) { result.complete = false; result.errors.push(code(error)); }
          for (const expected of stubs.values()) {
            try {
              const cacheKey = `${expected.id}\n${expected.modified}`;
              if (!details.has(cacheKey)) {
                const response = await request(`${OSV_ORIGIN}/v1/vulns/${expected.id}`); responses.push(response.hash);
                const advisory = validateAdvisory(response.body, expected);
                details.set(cacheKey, { id: advisory.id, modified: advisory.modified, withdrawn: advisory.withdrawn ?? null,
                  aliases: normalizeAliases(advisory.id, advisory.aliases), hash: response.hash, fetched_at: response.fetched_at, record: advisory });
              }
              result.advisories.push(details.get(cacheKey));
            } catch (error) { result.complete = false; result.errors.push(code(error)); }
          }
          result.health = result.complete ? 'fresh' : 'partial';
          result.version_match = !result.complete ? 'unknown' : result.advisories.length ? 'candidate' : 'not_affected';
        }
      }
      const complete = results.every(v => v.complete), hash = responses.length ? await digest(JSON.stringify(responses)) : null;
      return { source: 'OSV', fetched_at: clock(), hash, source_revision: hash ? `sha256:${hash}` : null, complete,
        health: complete ? 'fresh' : results.every(v => v.health === 'unavailable') ? 'unavailable' : 'partial', errors, results };
    },
    async fetchKEV() {
      let response;
      try {
        response = await request(KEV_URL); const catalog = validateKEV(response.body, clock());
        return { source: 'CISA_KEV', fetched_at: response.fetched_at, hash: response.hash, source_revision: catalog.catalogVersion,
          complete: true, health: 'fresh', errors: [], catalog_version: catalog.catalogVersion, date_released: catalog.dateReleased, vulnerabilities: catalog.vulnerabilities };
      } catch (error) {
        return { source: 'CISA_KEV', fetched_at: response?.fetched_at ?? clock(), hash: response?.hash ?? null, source_revision: null, complete: false,
          health: response ? 'partial' : 'unavailable', errors: [code(error)], catalog_version: null, date_released: null, vulnerabilities: [] };
      }
    },
  };
}

export function assessAdvisory(query, advisory, kev, now = Date.now()) {
  const aliases = normalizeAliases(advisory.id, advisory.aliases), body = advisory.record;
  const exactVersion = !query.commit && body?.affected?.some(a => a.package?.name === query.package?.name &&
    a.package?.ecosystem === query.package?.ecosystem && a.versions?.includes(query.version));
  // OSV's version query is fuzzy; ranges require an ecosystem adapter, never a home-grown parser.
  const version_match = advisory.withdrawn ? 'not_affected' : query.commit || exactVersion ? 'affected' : 'candidate';
  const kevHealth = intelligenceHealth(kev, now), known = kevHealth === 'fresh' && kev.vulnerabilities.some(v => aliases.includes(v.cveID));
  return { source: 'OSV', source_id: advisory.id, source_revision: advisory.modified, source_hash: advisory.hash,
    aliases, withdrawn: advisory.withdrawn, package: query.package ?? null, version: query.version ?? null, commit: query.commit ?? null,
    version_match, exposure: 'unknown', intel_health: intelligenceHealth({ complete: true, fetched_at: advisory.fetched_at }, now),
    kev_health: kevHealth, known_exploited: known ? true : kevHealth === 'fresh' ? false : null,
    resolution: advisory.withdrawn ? 'withdrawn' : 'open' };
}

// Findings remain source-specific: aliases never merge two records through a third one.
export function reconcileFindings(previous, incoming, { inventory, osv, now = Date.now(), runtimeVerified = false } = {}) {
  const key = finding => JSON.stringify([finding.source, finding.source_id, finding.package?.ecosystem, finding.package?.name, finding.version, finding.commit]);
  const merged = new Map(previous.map(finding => [key(finding), { ...finding }]));
  for (const finding of incoming) {
    const old = merged.get(key(finding));
    merged.set(key(finding), { ...finding, ...(finding.resolution === 'open' && ['accepted_risk', 'mitigated'].includes(old?.resolution) ? { resolution: old.resolution } : {}) });
  }
  const inventoryFresh = inventory?.complete === true && intelligenceHealth(inventory, now) === 'fresh' &&
    (typeof inventory.runtime === 'string' && !!inventory.runtime || record(inventory.runtime) && Object.keys(inventory.runtime).length > 0) &&
    typeof inventory.hash === 'string' && !!inventory.hash && typeof inventory.source_revision === 'string' && !!inventory.source_revision;
  const complete = inventoryFresh && osv?.complete === true && intelligenceHealth(osv, now) === 'fresh';
  const incomingKeys = new Set(incoming.map(key)), vanished = previous.filter(finding => !incomingKeys.has(key(finding)));
  const abnormalEmpty = previous.some(finding => finding.resolution === 'open') && incoming.length === 0;
  for (const old of vanished) {
    const item = merged.get(key(old));
    const components = inventory?.packages?.filter(p => p.public === true && p.ecosystem === old.package?.ecosystem && p.name === old.package?.name) ?? [];
    const oldAliases = normalizeAliases(old.source_id, old.aliases);
    const covered = components.length > 0 && components.every(p => osv?.results?.some(result => result.complete &&
      result.query?.package?.ecosystem === p.ecosystem && result.query?.package?.name === p.name && result.query?.version === p.version &&
      !result.advisories.some(a => normalizeAliases(a.id, a.aliases).some(alias => oldAliases.includes(alias)))));
    if (complete && covered && !abnormalEmpty && runtimeVerified && item.resolution === 'open') {
      item.resolution = 'fixed_verified'; item.version_match = 'not_affected';
    } else if (!complete || abnormalEmpty) item.intel_health = 'partial';
  }
  return { findings: [...merged.values()], complete: complete && !abnormalEmpty, health: complete && !abnormalEmpty ? 'fresh' : 'partial',
    errors: abnormalEmpty ? ['ANOMALOUS_FINDING_DISAPPEARANCE'] : complete ? [] : ['INCOMPLETE_EVALUATION'] };
}
