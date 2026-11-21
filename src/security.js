const encoder = new TextEncoder();
export const MAX_BODY = 16 * 1024;

export class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}

export function strictJSON(text, maxDepth = 8) {
  let i = 0;
  const fail = () => { throw new HttpError(400, 'INVALID_JSON'); };
  const ws = () => { while (/[\x20\t\r\n]/.test(text[i] ?? '') && i < text.length) i++; };
  function string() {
    const start = i++;
    while (i < text.length) {
      const c = text[i++];
      if (c === '"') {
        try { return JSON.parse(text.slice(start, i)); } catch { fail(); }
      }
      if (c === '\\') i++;
      else if (c.charCodeAt(0) < 32) fail();
    }
    fail();
  }
  function value(depth) {
    ws();
    if (depth > maxDepth) fail();
    if (text[i] === '"') return string();
    if (text[i] === '{' || text[i] === '[') {
      const object = text[i++] === '{';
      const out = object ? Object.create(null) : [];
      const seen = new Set();
      ws();
      const end = object ? '}' : ']';
      if (text[i] === end) { i++; return out; }
      while (i < text.length) {
        ws();
        let key;
        if (object) {
          if (text[i] !== '"') fail();
          key = string();
          if (seen.has(key)) fail();
          seen.add(key); ws();
          if (text[i++] !== ':') fail();
        }
        const entry = value(depth + 1);
        if (object) out[key] = entry; else out.push(entry);
        ws();
        if (text[i] === end) { i++; return out; }
        if (text[i++] !== ',') fail();
      }
      fail();
    }
    const match = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(i));
    if (!match) fail();
    i += match[0].length;
    const out = JSON.parse(match[0]);
    if (typeof out === 'number' && !Number.isFinite(out)) fail();
    return out;
  }
  const out = value(0); ws();
  if (i !== text.length) fail();
  return out;
}

export async function readJSON(request) {
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(request.headers.get('content-type') ?? ''))
    throw new HttpError(415, 'UNSUPPORTED_MEDIA');
  const encoding = request.headers.get('content-encoding');
  if (encoding !== null && encoding.toLowerCase() !== 'identity')
    throw new HttpError(415, 'UNSUPPORTED_ENCODING');
  if (!request.body) throw new HttpError(400, 'EMPTY_BODY');
  const reader = request.body.getReader();
  const chunks = []; let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > MAX_BODY) { reader.cancel().catch(() => {}); throw new HttpError(413, 'BODY_TOO_LARGE'); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const raw = new Uint8Array(length); let offset = 0;
  for (const chunk of chunks) { raw.set(chunk, offset); offset += chunk.length; }
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(raw); }
  catch { throw new HttpError(400, 'INVALID_UTF8'); }
  // A leading BOM is valid UTF-8 payload framing, not JSON content.
  if (text.startsWith('\uFEFF')) text = text.slice(1);
  return { raw, body: strictJSON(text) };
}

export function exactFields(value, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== fields.length || fields.some(k => !Object.hasOwn(value, k)))
    throw new HttpError(400, 'INVALID_FIELDS');
}

export function normalizeIP(value) {
  if (typeof value !== 'string' || value.length > 45) throw new HttpError(400, 'INVALID_IP');
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)) {
    const parts = value.split('.');
    if (parts.some(p => Number(p) > 255 || String(Number(p)) !== p)) throw new HttpError(400, 'INVALID_IP');
    if (value === '0.0.0.0') throw new HttpError(400, 'INVALID_IP');
    return value;
  }
  if (!value.includes(':') || !/^[0-9a-f:.]+$/i.test(value)) throw new HttpError(400, 'INVALID_IP');
  try {
    const out = new URL(`http://[${value}]/`).hostname.slice(1, -1);
    // Unspecified and IPv4-mapped forms are not usable lease subjects.
    if (out === '::' || out.startsWith('::ffff:')) throw new HttpError(400, 'INVALID_IP');
    return out;
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, 'INVALID_IP');
  }
}

export const hex = bytes => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
export const digest = async value => hex(await crypto.subtle.digest('SHA-256', typeof value === 'string' ? encoder.encode(value) : value));

function keyBytes(key) {
  if (!/^[0-9a-f]{64}$/i.test(key)) throw new HttpError(503, 'AUTH_UNAVAILABLE');
  return Uint8Array.from(key.match(/../g), b => Number.parseInt(b, 16));
}

export async function hmac(keyHex, text) {
  const key = await crypto.subtle.importKey('raw', keyBytes(keyHex), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, encoder.encode(text)));
}

export function v1Canonical(source, time, nonce, bodyHash) {
  return `CFAD-v1\n${source}\nPOST\n/v1/events\n${time}\n${nonce}\n${bodyHash}`;
}

export async function authenticateV1(request, raw, keyHex, now) {
  const source = request.headers.get('x-cfad-source');
  const time = request.headers.get('x-cfad-time');
  const nonce = request.headers.get('x-cfad-nonce');
  const signature = request.headers.get('x-cfad-signature');
  if (!/^[a-z0-9_-]{1,64}$/.test(source ?? '') || !/^\d{10}$/.test(time ?? '') ||
      !/^[0-9a-f]{32}$/.test(nonce ?? '') || !/^[0-9a-f]{64}$/.test(signature ?? '') ||
      Math.abs(now - Number(time) * 1000) > 300000 || !keyHex)
    throw new HttpError(401, 'UNAUTHENTICATED');
  const bodyHash = await digest(raw);
  const canonical = v1Canonical(source, time, nonce, bodyHash);
  const key = await crypto.subtle.importKey('raw', keyBytes(keyHex), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  if (!await crypto.subtle.verify('HMAC', key, Uint8Array.from(signature.match(/../g), b => Number.parseInt(b, 16)), encoder.encode(canonical)))
    throw new HttpError(401, 'UNAUTHENTICATED');
  return { source, nonce, bodyHash, requestHash: await digest(canonical) };
}

export function jsonResponse(status, code, requestId) {
  return Response.json({ code, request_id: requestId }, { status, headers: {
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
  } });
}
