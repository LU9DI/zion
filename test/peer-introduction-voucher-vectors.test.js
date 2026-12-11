import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, verify } from 'node:crypto';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerIntroductionVoucher, verifyPeerIntroductionVouchers } from '../src/peer-introduction-vouchers.js';

// Strict v1 conformance + public vector for introduction vouchers:
// docs/WHITEPAPER.md section 12 (limit extensions, keep public test
// vectors), docs/BITCOIN_SECURITY_PRINCIPLES.md (canonical serialisation
// requires test vectors before interoperability) and
// pesquisa/auditorias/AUDIT_CURRENT_ZION.md P2-17. Seeds in the vector file
// are public test-only values.
const vector = JSON.parse(readFileSync(new URL('../docs/peer-introduction-voucher-v1-test-vectors.json', import.meta.url), 'utf8'));

function identityFromSeed(seedHex) {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seedHex, 'hex')]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  return {
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    nodeId: createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex'),
  };
}
const check = (vouchers, extra = {}) => verifyPeerIntroductionVouchers({
  subjectNodeId: vector.voucher.subjectNodeId, vouchers,
  trustedIssuerNodeIds: [vector.voucher.issuerNodeId], threshold: 1,
  now: vector.voucher.issuedAt + 1000, ...extra,
});

test('voucher v1 vector reproduces byte for byte and verifies', () => {
  const { voucher } = vector;
  assert.equal(createHash('sha256').update(vector.canonicalPayload).digest('hex'), vector.canonicalPayloadSha256);
  assert.equal(verify(null, Buffer.from(vector.canonicalPayload), voucher.issuerPublicKeyPem,
    Buffer.from(voucher.signature, 'base64')), true);
  const reproduced = createPeerIntroductionVoucher({
    issuerIdentity: identityFromSeed(vector.issuerSeedHex),
    subjectNodeId: identityFromSeed(vector.subjectSeedHex).nodeId,
    issuedAt: voucher.issuedAt, expiresAt: voucher.expiresAt, nonce: voucher.nonce,
  });
  assert.deepEqual({ ...reproduced }, voucher);
  assert.deepEqual(check([voucher]), { ok: true, reason: 'trusted-introductions-met', trustedIntroductions: 1 });
});

test('strict conformance rejects unknown fields and non-canonical encodings', () => {
  const { voucher } = vector;
  for (const bad of [
    { ...voucher, admin: true },
    { ...voucher, signature: `${voucher.signature.replace(/=+$/, '')} \n` },
    { ...voucher, signature: 'A'.repeat(500) },
    { ...voucher, issuerPublicKeyPem: `${'\n'.repeat(7000)}${voucher.issuerPublicKeyPem}` },
  ]) {
    assert.equal(check([bad]).ok, false);
  }
  assert.equal(check([voucher], { maxVouchers: 'x' }).reason, 'invalid-input');
  assert.equal(check(Array(100).fill(voucher)).reason, 'invalid-input');
});

test('create refuses vouchers its own verifier would reject', () => {
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const base = { issuerIdentity: issuer, subjectNodeId: subject.nodeId };
  assert.throws(() => createPeerIntroductionVoucher({ ...base, nonce: 'not-hex' }), /Invalid introduction voucher fields/);
  assert.throws(() => createPeerIntroductionVoucher({ ...base, issuedAt: -1000, expiresAt: 1000 }), /Invalid introduction voucher fields/);
  const other = createNodeIdentity();
  assert.throws(() => createPeerIntroductionVoucher({
    ...base, issuerIdentity: { ...issuer, privateKey: other.privateKey },
  }), /key mismatch/);
});

test('seeded adversarial mutations of the voucher never verify', () => {
  const { voucher } = vector;
  let state = 0x51ab3;
  const next = () => { state = (state * 1664525 + 1013904223) >>> 0; return state; };
  const fields = Object.keys(voucher);
  for (let i = 0; i < 300; i += 1) {
    const mutated = { ...voucher };
    const field = fields[next() % fields.length];
    const value = mutated[field];
    if (typeof value === 'string' && value.length > 0) {
      const at = next() % value.length;
      mutated[field] = value.slice(0, at) + (value[at] === 'A' ? 'B' : 'A') + value.slice(at + 1);
    } else if (typeof value === 'number') {
      mutated[field] = value + 1 + (next() % 1000);
    }
    assert.equal(check([mutated]).ok, false, `mutation ${i} on ${field}`);
  }
});
