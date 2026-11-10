import { HttpError, strictJSON } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { AUTO_LIMITS, AUTO_PURPOSES, AUTO_PURPOSE_DEFINITIONS, parseAutoInput, validateAutoValue } from './contracts.js';

// v3署名envelope。message規則は既存プリミティブと同じ SDC-SIGNED-v1\npurpose\nkid\ncanonical(payload)。
// pinは中央が保持する {kid(sha256hex),purposes,spki,not_before,expires_at} の閉じた一覧。
const encoder = new TextEncoder();
const fail = (code = 'SIGNATURE_INVALID', status = 401) => { throw new HttpError(status, code); };
const check = (ok, code, status) => { if (!ok) fail(code, status); };
const keyID = kid => typeof kid === 'string' && /^[0-9a-f]{64}$/.test(kid);
const base64 = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

function decode(value, limit) {
  check(typeof value === 'string' && value.length <= Math.ceil(limit * 4 / 3) && /^[A-Za-z0-9_-]+$/.test(value));
  let bytes;
  try { bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0)); } catch { fail(); }
  check(bytes.byteLength <= limit && base64(bytes) === value); return bytes;
}
function parseConfig(value, limit = AUTO_LIMITS.input_bytes) {
  if (typeof value === 'string' || value instanceof Uint8Array) {
    check((typeof value === 'string' ? encoder.encode(value).length : value.byteLength) <= limit);
    try { value = strictJSON(typeof value === 'string' ? value : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(value), AUTO_LIMITS.depth); } catch { fail(); }
  }
  try { check(canonical(value).length <= limit); return strictJSON(canonical(value), AUTO_LIMITS.depth); } catch { fail(); }
}
function rsa(key, type) {
  const a = key.algorithm, e = a.publicExponent;
  check(key.type === type && a.name === 'RSA-PSS' && a.hash?.name === 'SHA-256' && a.modulusLength === 3072 && e?.length === 3 && e[0] === 1 && e[1] === 0 && e[2] === 1);
}
function pin(keys, kid, purpose, payload, now, allowExpired) {
  keys = parseConfig(keys); check(Array.isArray(keys) && keys.length > 0 && keys.length <= 16);
  const seen = new Set();
  for (const key of keys) {
    check(key && typeof key === 'object' && !Array.isArray(key)
      && Object.keys(key).sort().join(',') === 'expires_at,kid,not_before,purposes,spki');
    check(keyID(key.kid) && !seen.has(key.kid)); seen.add(key.kid);
    check(Array.isArray(key.purposes) && key.purposes.length > 0 && key.purposes.length <= AUTO_PURPOSES.length
      && new Set(key.purposes).size === key.purposes.length && key.purposes.every(p => AUTO_PURPOSES.includes(p)));
    check(Number.isSafeInteger(key.not_before) && key.not_before >= 0 && Number.isSafeInteger(key.expires_at) && key.expires_at > key.not_before);
    decode(key.spki, 2048);
  }
  const selected = keys.find(key => key.kid === kid);
  check(selected && selected.purposes.includes(purpose));
  const issued = Number.isSafeInteger(payload?.issued_at) ? payload.issued_at : now;
  const expires = Number.isSafeInteger(payload?.expires_at) ? payload.expires_at : null;
  check(selected.not_before <= issued && (expires === null || expires <= selected.expires_at) && (allowExpired || now < selected.expires_at));
  return selected;
}
async function publicKey(key) {
  let result;
  try { result = await crypto.subtle.importKey('spki', decode(key.spki, 2048), { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']); } catch { fail(); }
  rsa(result, 'public'); return result;
}
// SEM01: expectedは呼出側の独立記録。payload自身や空を渡さない。
function expectedFields(expected, payload) {
  check(expected && typeof expected === 'object' && !Array.isArray(expected) && !(expected instanceof Uint8Array), 'SCOPE_MISMATCH', 403);
  const entries = Object.entries(expected);
  check(entries.length > 0, 'SCOPE_MISMATCH', 403);
  for (const [key, value] of entries) {
    check(Object.hasOwn(payload, key), 'SCOPE_MISMATCH', 403);
    let same = false;
    try { same = canonical(value) === canonical(payload[key]); } catch { /* fallthrough */ }
    check(same, 'SCOPE_MISMATCH', 403);
  }
}
const signingText = (purpose, kid, json) => `SDC-SIGNED-v1\n${purpose}\n${kid}\n${json}`;
const codecValidate = (purpose, payload) => {
  const definition = AUTO_PURPOSE_DEFINITIONS[purpose];
  check(definition !== undefined);
  validateAutoValue(payload, { definition }); // CONTRACT_INVALID(422)はそのまま伝播
  if (Number.isSafeInteger(payload.issued_at) && Number.isSafeInteger(payload.not_before) && Number.isSafeInteger(payload.expires_at)) {
    check(payload.issued_at <= payload.not_before && payload.not_before < payload.expires_at, 'CONTRACT_INVALID', 422);
  }
  return payload;
};

/** Typed internal signer only; caller must authorize and durably commit its current CAS before releasing bytes. */
export async function signAutoPayload(payload, { purpose, kid, privateKey, pins, now = Date.now() } = {}) {
  check(AUTO_PURPOSES.includes(purpose) && keyID(kid) && Array.isArray(pins));
  const fixed = parseConfig(payload, AUTO_LIMITS.payload_bytes), pinned = parseConfig(pins);
  codecValidate(purpose, fixed);
  let json;
  try { json = canonical(fixed); check(json.length <= AUTO_LIMITS.payload_bytes, 'CONTRACT_INVALID', 422); } catch { fail(); }
  const key = pin(pinned, kid, purpose, fixed, now, false), pub = await publicKey(key);
  let secret;
  try { secret = await crypto.subtle.importKey('pkcs8', decode(privateKey, 8192), { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign']); } catch { fail(); }
  rsa(secret, 'private');
  const bytes = encoder.encode(signingText(purpose, kid, json)); let signature;
  try { signature = new Uint8Array(await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, secret, bytes)); } catch { fail(); }
  check(signature.byteLength === 384 && await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 32 }, pub, signature, bytes));
  return { alg: 'PS256', kid, purpose, payload: base64(encoder.encode(json)), signature: base64(signature) };
}

/** No key discovery. expected bindings come from independently retained central records, never the payload itself. */
export async function verifyAutoEnvelope(envelope, { purpose, pins, now = Date.now(), expected, allowExpired = false } = {}) {
  check(AUTO_PURPOSES.includes(purpose) && typeof allowExpired === 'boolean' && Array.isArray(pins));
  const fixed = parseAutoInput(envelope, { definition: 'SignedEnvelope', maxBytes: AUTO_LIMITS.input_bytes });
  check(fixed.purpose === purpose);
  let json;
  try { json = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(decode(fixed.payload, AUTO_LIMITS.payload_bytes)); } catch { fail(); }
  let payload;
  try {
    check(json.length <= AUTO_LIMITS.payload_bytes);
    payload = strictJSON(json, AUTO_LIMITS.depth);
    check(canonical(payload) === json, 'CONTRACT_INVALID', 422);
    codecValidate(purpose, payload);
    check(canonical(payload) === json, 'CONTRACT_INVALID', 422);
  } catch (e) { if (e instanceof HttpError) throw e; fail(); }
  expectedFields(parseConfig(expected, AUTO_LIMITS.payload_bytes), payload);
  const key = pin(parseConfig(pins), fixed.kid, purpose, payload, now, allowExpired), pub = await publicKey(key), signature = decode(fixed.signature, 384);
  check(signature.byteLength === 384);
  let valid = false;
  try { valid = await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 32 }, pub, signature, encoder.encode(signingText(purpose, fixed.kid, json))); } catch { fail(); }
  check(valid);
  return payload;
}
