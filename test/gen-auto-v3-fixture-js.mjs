// I1相互運用fixture生成: JS側(central)が署名したenvelopeを出力する。
// 秘密鍵はfixtureへ含めない。実行: node test/gen-auto-v3-fixture-js.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { canonical } from '../fleet/support/contracts.js';
import { digest } from '../src/security.js';
import { signAutoPayload } from '../fleet/releases/auto/signatures.js';

const EXAMPLES = process.env.V3_EXAMPLES;
const OUT = process.env.V3_OUT;
if (!EXAMPLES || !OUT) throw new Error('V3_EXAMPLES/V3_OUT required');
const load = name => JSON.parse(readFileSync(`${EXAMPLES}/${name}`, 'utf8')).data;

const b64u = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

async function makeKey() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const kid = await digest(canonical({ e: 'AQAB', kty: 'RSA', n: jwk.n }));
  return { pair, spki, kid };
}

const key = await makeKey();
const offer = load('offer.json');
const pin = { kid: key.kid, purposes: ['mcs-auto-offer-v3'], spki: b64u(key.spki), not_before: 0, expires_at: 4102444800000 };
const envelope = await signAutoPayload(offer, {
  purpose: 'mcs-auto-offer-v3', kid: key.kid,
  privateJwk: await crypto.subtle.exportKey('jwk', key.pair.privateKey),
  pins: [pin], now: offer.issued_at + 1000,
});
const vector = {
  name: 'offer-js-signed', purpose: 'mcs-auto-offer-v3',
  now_ms: offer.issued_at + 1000,
  pins: [pin],
  expected: { request_id: offer.request_id, status: offer.status, reason: offer.reason },
  envelope,
};
writeFileSync(OUT, JSON.stringify(vector));
console.log('wrote', OUT, 'kid', key.kid);
