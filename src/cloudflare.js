import { normalizeIP, strictJSON } from './security.js';

const BASE = 'https://api.cloudflare.com/client/v4';
const id = value => {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(value)) throw new Error('INVALID_PROVIDER_ID');
  return value;
};

export class CloudflareLists {
  constructor(token, fetcher = fetch) {
    this.token = token; this.fetcher = fetcher;
    // R7 must establish these provider/operational guarantees before live mutations.
    this.capabilities = Object.freeze({ exclusiveWriter: false, authoritativeAbsence: false, stableItemIds: false });
  }
  async request(path, method = 'GET', body) {
    if (!this.token) throw new Error('PROVIDER_UNCONFIGURED');
    const response = await this.fetcher(BASE + path, {
      // Workers rejects redirect:'error'; 'manual' plus the !response.ok check refuses every 3xx.
      method, redirect: 'manual', signal: AbortSignal.timeout(10000),
      headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!response.ok || !response.body) throw new Error('PROVIDER_UNAVAILABLE');
    const reader = response.body.getReader(); const chunks = []; let size = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read(); if (done) break;
        size += value.length;
        if (size > 1024 * 1024) { await reader.cancel(); throw new Error('PROVIDER_TOO_LARGE'); }
        chunks.push(value);
      }
    } finally { reader.releaseLock(); }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    const result = strictJSON(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (result.success !== true || !Object.hasOwn(result, 'result')) throw new Error('PROVIDER_REJECTED');
    return result;
  }
  async find(account, list, ip) {
    const normalized = normalizeIP(ip);
    const items = []; const seen = new Set(); let cursor = '';
    for (let page = 0; page < 20; page++) {
      // Cloudflare search is textual prefix matching; full enumeration avoids IPv6 omissions.
      const query = new URLSearchParams({ per_page: '100' });
      if (cursor) query.set('cursor', cursor);
      const body = await this.request(`/accounts/${id(account)}/rules/lists/${id(list)}/items?${query}`);
      if (!Array.isArray(body.result) || !body.result_info?.cursors || body.result.length > 100)
        return { items, complete: false, authoritative: false };
      for (const item of body.result) {
        if (!item || typeof item.ip !== 'string') throw new Error('INVALID_PROVIDER_ITEM');
        // A range is not an exact owned host item, and cannot establish its absence.
        if (item.ip.includes('/')) return { items, complete: false, authoritative: false };
        if (normalizeIP(item.ip) === normalized) {
          id(item.id);
          items.push({ id: item.id, ip: normalizeIP(item.ip), comment: item.comment ?? '' });
        }
      }
      const next = body.result_info.cursors.after;
      if (next === undefined || next === null || next === '')
        return { items, complete: true, authoritative: this.capabilities.authoritativeAbsence };
      if (typeof next !== 'string' || next.length > 512 || seen.has(next)) return { items, complete: false, authoritative: false };
      seen.add(next); cursor = next;
    }
    return { items, complete: false, authoritative: false };
  }
  async add(account, list, ip, comment) {
    if (!this.capabilities.exclusiveWriter) throw new Error('UNVERIFIED_WRITER_SCOPE');
    const body = await this.request(`/accounts/${id(account)}/rules/lists/${id(list)}/items`, 'POST', [{ ip: normalizeIP(ip), comment }]);
    return body.result?.operation_id;
  }
  async remove(account, list, itemId) {
    if (!this.capabilities.exclusiveWriter || !this.capabilities.stableItemIds) throw new Error('UNVERIFIED_WRITER_SCOPE');
    const body = await this.request(`/accounts/${id(account)}/rules/lists/${id(list)}/items`, 'DELETE', { items: [{ id: id(itemId) }] });
    return body.result?.operation_id;
  }
  async operation(account, operationId) {
    const body = await this.request(`/accounts/${id(account)}/rules/lists/bulk_operations/${id(operationId)}`);
    const status = body.result?.status;
    if (!['pending', 'running', 'completed', 'failed'].includes(status)) throw new Error('INVALID_OPERATION_STATUS');
    return status;
  }
}
