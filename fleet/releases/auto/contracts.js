import { HttpError, digest, strictJSON } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import SCHEMA from './contracts-schema.js';

// mcs-auto v3 contract layer (C1). Schema正本は contracts/mcs-auto/v3/、
// ここでは閉じたJSON Schema subsetだけを評価し、context依存のSEMは各機能moduleが担う。
const DEFS = SCHEMA.$defs;
const encoder = new TextEncoder();
const UINT64_MAX = 18446744073709551615n;

export const AUTO_LIMITS = Object.freeze({ input_bytes: 16384, depth: 32, nodes: 10000, payload_bytes: 8192 });
export const AUTO_ERROR_SCHEMA = 'mcs.release-error.v3';

// Signed purposes (ENC04 + 管理/公開面)。payloadのschema_versionはdefinition側が固定する。
export const AUTO_PURPOSES = Object.freeze([
  'mcs-auto-offer-v3', 'mcs-auto-compatibility-v3', 'mcs-auto-grant-v3', 'mcs-auto-ack-v3',
  'mcs-auto-status-v3', 'mcs-publication-plan-v3', 'mcs-release-acceptance-v3',
  'mcs-auto-health-ack-v3', 'mcs-auto-consent-preview-v3', 'mcs-auto-consent-receipt-v3',
  'mcs-rollout-policy-v3',
]);
export const AUTO_PURPOSE_DEFINITIONS = Object.freeze({
  'mcs-auto-offer-v3': 'Offer', 'mcs-auto-compatibility-v3': 'Compatibility',
  'mcs-auto-grant-v3': 'StartGrant', 'mcs-auto-ack-v3': 'OutcomeAck',
  'mcs-auto-status-v3': 'OperationStatus', 'mcs-publication-plan-v3': 'PublishPlan',
  'mcs-release-acceptance-v3': 'ReleaseAcceptance', 'mcs-auto-health-ack-v3': 'HealthAck',
  'mcs-auto-consent-preview-v3': 'ConsentPreview', 'mcs-auto-consent-receipt-v3': 'ConsentReceipt',
  'mcs-rollout-policy-v3': 'RolloutPolicy',
});

const fail = (code = 'CONTRACT_INVALID') => { throw new HttpError(422, code); };
const check = (ok, code) => { if (!ok) fail(code); };
const opts = v => { check(v === undefined || (v !== null && typeof v === 'object' && !Array.isArray(v))); return v ?? {}; };

function typeOk(t, v) {
  switch (t) {
    case 'object': return v !== null && typeof v === 'object' && !Array.isArray(v);
    case 'array': return Array.isArray(v);
    case 'string': return typeof v === 'string';
    case 'integer': return Number.isSafeInteger(v);
    case 'boolean': return typeof v === 'boolean';
    case 'null': return v === null;
    default: return false;
  }
}
const sameJson = (a, b) => { try { return canonical(a) === canonical(b); } catch { return false; } };

// JSON Schema subset used by contracts-v3.schema.json: $ref/type/const/enum/pattern/
// min*/max*/properties/required/additionalProperties/items/prefixItems/anyOf/allOf/oneOf.
function matchNode(d, v) {
  if (d === true) return true;
  if (d === false) return false;
  if (d.$ref !== undefined) {
    const name = d.$ref.slice(d.$ref.lastIndexOf('/') + 1);
    check(Object.hasOwn(DEFS, name));
    // UInt64Decimalは末尾改行等を含まない厳密な10進数字列のみ受理する
    // (Python側re.searchの$は末尾LF直前にも一致するため、型契約の共通経路で閉じる)。
    if (name === 'UInt64Decimal' && (typeof v !== 'string' || /[^0-9]/.test(v))) return false;
    return matchNode(DEFS[name], v);
  }
  if (Array.isArray(d.allOf) && !d.allOf.every(x => matchNode(x, v))) return false;
  if (Array.isArray(d.anyOf) && !d.anyOf.some(x => matchNode(x, v))) return false;
  if (Array.isArray(d.oneOf) && d.oneOf.filter(x => matchNode(x, v)).length !== 1) return false;
  if (Object.hasOwn(d, 'const') && !sameJson(d.const, v)) return false;
  if (Array.isArray(d.enum) && !d.enum.some(e => sameJson(e, v))) return false;
  if (d.type !== undefined) {
    const ok = Array.isArray(d.type) ? d.type.some(t => typeOk(t, v)) : typeOk(d.type, v);
    if (!ok) return false;
  }
  if (typeof v === 'string') {
    if (d.pattern !== undefined && !new RegExp(d.pattern).test(v)) return false;
    const chars = [...v].length;
    if (d.minLength !== undefined && chars < d.minLength) return false;
    if (d.maxLength !== undefined && chars > d.maxLength) return false;
  }
  if (typeof v === 'number') {
    if (d.minimum !== undefined && v < d.minimum) return false;
    if (d.maximum !== undefined && v > d.maximum) return false;
  }
  if (Array.isArray(v)) {
    if (d.minItems !== undefined && v.length < d.minItems) return false;
    if (d.maxItems !== undefined && v.length > d.maxItems) return false;
    if (Array.isArray(d.prefixItems)) {
      if (v.length < d.prefixItems.length) return false;
      for (let i = 0; i < d.prefixItems.length; i++) if (!matchNode(d.prefixItems[i], v[i])) return false;
      const rest = v.slice(d.prefixItems.length);
      if (d.items !== undefined) { if (!rest.every(x => matchNode(d.items, x))) return false; }
      else if (rest.length > 0) return false;
    } else if (d.items !== undefined && !v.every(x => matchNode(d.items, x))) return false;
  }
  if (v !== null && typeof v === 'object' && !Array.isArray(v)) {
    const props = d.properties ?? {};
    if (Array.isArray(d.required) && d.required.some(k => !Object.hasOwn(v, k))) return false;
    if (d.additionalProperties === false && Object.keys(v).some(k => !Object.hasOwn(props, k))) return false;
    for (const [k, pd] of Object.entries(props)) if (Object.hasOwn(v, k) && !matchNode(pd, v[k])) return false;
    if (d.additionalProperties && typeof d.additionalProperties === 'object') {
      for (const [k, pv] of Object.entries(v)) if (!Object.hasOwn(props, k) && !matchNode(d.additionalProperties, pv)) return false;
    }
  }
  return true;
}

// ENC01: 深さ32・node 10000・全numberはsafe integer(−0/float/unsafe拒否)。
function scanValue(v, depth, nodes) {
  check(depth <= AUTO_LIMITS.depth && ++nodes.n <= AUTO_LIMITS.nodes);
  if (v === null || typeof v !== 'object') {
    if (typeof v === 'number') check(Number.isSafeInteger(v) && !Object.is(v, -0));
    return;
  }
  const proto = Object.getPrototypeOf(v);
  check(Array.isArray(v) || proto === Object.prototype || proto === null);
  for (const x of Array.isArray(v) ? v : Object.values(v)) scanValue(x, depth + 1, nodes);
}

const timesOrdered = (v, maxTtl) => {
  check(v.issued_at <= v.not_before && v.not_before < v.expires_at);
  if (maxTtl !== undefined) check(v.expires_at - v.issued_at <= maxTtl);
};

// context非依存のSEMのみ。SEM02–11,14–17,19–23,27–34は各機能moduleが照合する。
function semanticPure(definition, v) {
  switch (definition) {
    case 'Offer': // SEM12/13
      if (v.status === 'candidate') check(v.selected !== null && v.reason === 'ELIGIBLE');
      else check(v.selected === null && v.reason !== 'ELIGIBLE');
      timesOrdered(v, 600000);
      return;
    case 'StartGrant': // SEM18の時刻部: TTL30秒・window非退化・grant期限はwindow終了以内
      timesOrdered(v, 30000);
      check(v.window.starts_at < v.window.ends_at && v.expires_at <= v.window.ends_at);
      return;
    case 'Outcome': { // SEM24–26
      if (v.state === 'verified') {
        check(v.readiness === 'ready' && v.error_code === 'NONE' && v.verified_at !== null
          && sameJson(v.installed, v.verified_installed) && sameJson(v.installed, v.target)
          && v.started_at <= v.verified_at && v.verified_at <= v.observed_at);
      } else if (v.state === 'unknown') {
        check(v.readiness === 'unknown' && v.verified_at === null && v.error_code !== 'NONE');
      } else if (v.state === 'cancelled_no_effect') {
        check(v.readiness === 'not_started' && v.error_code === 'NO_EFFECT_CONFIRMED' && v.verified_at === null);
      }
      return;
    }
    case 'MaintenanceWindow': check(v.start_minute < v.end_minute); return; // SEM11の窓順序
    case 'RolloutPolicy': { // 03_CONTRACTS §7: stage厳密順序/bp/health関係/時刻
      const ORDER = ['self', 'pilot', 'pct10', 'pct50', 'general'];
      const BPS = [0, 0, 1000, 5000, 10000];
      v.stages.forEach((s, i) => check(s.stage === ORDER[i] && s.cumulative_basis_points === BPS[i]));
      check(v.max_health_gap_ms >= v.health_interval_ms
        && v.max_health_observation_age_ms <= v.max_health_gap_ms
        && v.issued_at < v.expires_at);
      return;
    }
    case 'FileIdentity': // SEM16のUInt64範囲とinode非零(ENC02)
      for (const k of ['device', 'inode', 'mtime_ns', 'ctime_ns']) check(BigInt(v[k]) <= UINT64_MAX);
      check(BigInt(v.inode) !== 0n);
      return;
  }
  // SEM11: windows配列内のweekday一意とstart<end(StandingConsent/ConsentPreview/EnrollmentProposalRequest)。
  if (Array.isArray(v?.windows) && v.windows.every(w => w !== null && typeof w === 'object' && !Array.isArray(w) && Object.hasOwn(w, 'weekday'))) {
    const days = new Set();
    for (const w of v.windows) {
      check(!days.has(w.weekday)); days.add(w.weekday);
      check(w.start_minute < w.end_minute);
    }
  }
}

// context非依存semanticを持つdef。$refで入れ子になるdef(PrivateFileWitness内の
// FileIdentity、ConsentConfirmRequest/OwnerState内のStandingConsent等)にも同じ検査を
// 再帰適用する。適用はmatchNode通過時のみで、combinator循環は(node,value)対で打ち切る。
const SEMANTIC_DEFS = new Set(['Offer', 'StartGrant', 'Outcome', 'FileIdentity', 'MaintenanceWindow',
  'RolloutPolicy', 'StandingConsent', 'ConsentPreview', 'EnrollmentProposalRequest']);

function semanticDeep(node, v, seen = new Map()) {
  if (node === null || typeof node !== 'object' || v === null || typeof v !== 'object') return;
  let vs = seen.get(node);
  if (vs !== undefined && vs.has(v)) return;
  if (vs === undefined) { vs = new Set(); seen.set(node, vs); }
  vs.add(v);
  if (node.$ref !== undefined) {
    const name = node.$ref.slice(node.$ref.lastIndexOf('/') + 1);
    if (!Object.hasOwn(DEFS, name)) return;
    const d = DEFS[name];
    if (SEMANTIC_DEFS.has(name) && matchNode(d, v)) semanticPure(name, v);
    semanticDeep(d, v, seen);
    return;
  }
  const props = node.properties;
  if (props !== null && typeof props === 'object' && !Array.isArray(v)) {
    for (const [k, sub] of Object.entries(props)) if (Object.hasOwn(v, k)) semanticDeep(sub, v[k], seen);
  }
  if (Array.isArray(v)) {
    const items = node.items, prefix = node.prefixItems;
    if (Array.isArray(prefix)) {
      prefix.forEach((sub, i) => { if (i < v.length) semanticDeep(sub, v[i], seen); });
      if (items !== null && typeof items === 'object') for (const x of v.slice(prefix.length)) semanticDeep(items, x, seen);
    } else if (items !== null && typeof items === 'object') {
      for (const x of v) semanticDeep(items, x, seen);
    }
  }
  for (const key of ['allOf', 'anyOf', 'oneOf']) {
    const branches = node[key];
    if (Array.isArray(branches)) for (const sub of branches) semanticDeep(sub, v, seen);
  }
}

export function autoDefinition(name) {
  check(typeof name === 'string' && Object.hasOwn(DEFS, name), 'CONTRACT_INVALID');
  return DEFS[name];
}

/** Parse 済み値の構造+context非依存semanticを検証する。 */
export function validateAutoValue(value, { definition } = {}) {
  const o = opts(arguments[1]);
  autoDefinition(o.definition);
  const nodes = { n: 0 };
  scanValue(value, 0, nodes);
  check(matchNode(autoDefinition(o.definition), value), 'CONTRACT_INVALID');
  semanticPure(o.definition, value);
  semanticDeep(autoDefinition(o.definition), value);
  return value;
}

/** Wire入力(string/Uint8Array)またはparse済み値をdefinitionへ照合する。 */
export function parseAutoInput(raw, { definition, maxBytes = AUTO_LIMITS.input_bytes } = {}) {
  const o = opts(arguments[1]);
  check(Number.isSafeInteger(maxBytes) && maxBytes > 0 && maxBytes <= AUTO_LIMITS.input_bytes);
  let v = raw;
  if (typeof v === 'string' || v instanceof Uint8Array) {
    check((typeof v === 'string' ? encoder.encode(v).length : v.byteLength) <= maxBytes);
    let text;
    try { text = typeof v === 'string' ? v : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(v); } catch { fail(); }
    try { v = strictJSON(text, AUTO_LIMITS.depth); } catch { fail(); }
  }
  return validateAutoValue(v, { definition: o.definition, maxBytes: o.maxBytes });
}

/** canonical CJSONを返す。payloadBytesで署名payload上限(既定はwire上限)を絞れる。 */
export function canonicalAuto(value, { definition, payloadBytes = AUTO_LIMITS.input_bytes } = {}) {
  const o = opts(arguments[1]);
  check(Number.isSafeInteger(payloadBytes) && payloadBytes > 0 && payloadBytes <= AUTO_LIMITS.input_bytes);
  validateAutoValue(value, { definition: o.definition });
  let c;
  try { c = canonical(value); } catch { fail(); }
  check(c.length <= payloadBytes, 'CONTRACT_INVALID');
  return c;
}

/** H(kind,payload)=sha256("MCS-AUTO-v3\n"+kind+"\n"+canonical(payload))。kindはlowercase slug相当。 */
export async function hashAutoV3(kind, value) {
  check(typeof kind === 'string' && /^[a-z0-9][a-z0-9._-]{0,62}$/.test(kind), 'CONTRACT_INVALID');
  let c;
  try { c = canonical(value); } catch { fail(); }
  return digest('MCS-AUTO-v3\n' + kind + '\n' + c);
}
