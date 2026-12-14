import test from 'node:test';
import { mlDsaSupported, skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import {
  createDualNodeIdentity, createNodeIdentity, isMlDsaSupported, requireMlDsaSupport,
  signPeerMessage, signPeerMessageDual, verifyPeerMessage, verifyPeerMessageDual,
} from '../src/peer-security.js';

const median = xs => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const flipB64 = (msg, field) => {
  const b = Buffer.from(msg[field], 'base64'); b[0] ^= 1;
  return { ...msg, [field]: b.toString('base64') };
};

test('cycle2: dual roundtrip 50/50, overhead measured', skipWithoutMlDsa, () => {
  assert.equal(isMlDsaSupported(), mlDsaSupported);
  let ok = 0;
  for (let i = 0; i < 50; i++) {
    const identity = createDualNodeIdentity();
    const now = Date.now();
    const msg = signPeerMessageDual(identity, { type: 'PING', i }, { now });
    assert.equal(msg.version, 2);
    assert.equal(Buffer.from(msg.mlDsaSignature, 'base64').length, 3309);
    assert.equal(Buffer.from(msg.signature, 'base64').length, 64);
    const checked = verifyPeerMessageDual(msg, { now, expectedMlDsaKeyId: identity.mlDsaKeyId });
    assert.equal(checked.ok, true, checked.reason);
    assert.equal(checked.nodeId, identity.nodeId);
    assert.deepEqual(checked.payload, { type: 'PING', i });
    ok++;
  }
  assert.equal(ok, 50);
  const identity = createDualNodeIdentity();
  const now = Date.now();
  const dual = signPeerMessageDual(identity, { type: 'PING' }, { now });
  const classical = signPeerMessage(identity, { type: 'PING' }, { now });
  const t = fn => { const xs = []; for (let i = 0; i < 21; i++) {
    const t0 = performance.now(); fn(); xs.push(performance.now() - t0); } return median(xs); };
  const signDual = t(() => signPeerMessageDual(identity, { type: 'PING' }, { now }));
  const verifyDual = t(() => verifyPeerMessageDual(dual, { now }));
  const signV1 = t(() => signPeerMessage(identity, { type: 'PING' }, { now }));
  const verifyV1 = t(() => verifyPeerMessage(classical, { now }));
  console.log(`peer JSON v1=${JSON.stringify(classical).length}B dual=${JSON.stringify(dual).length}B ` +
    `median ms sign v1=${signV1.toFixed(3)} dual=${signDual.toFixed(3)} ` +
    `verify v1=${verifyV1.toFixed(3)} dual=${verifyDual.toFixed(3)}`);
  assert.ok(signDual < 50 && verifyDual < 50);
});

test('cycle2: tamper and downgrade rejected 100%, classical intact', skipWithoutMlDsa, () => {
  const identity = createDualNodeIdentity();
  const other = createDualNodeIdentity();
  const now = Date.now();
  const msg = signPeerMessageDual(identity, { type: 'PING', v: 1 }, { now });
  const variants = [
    { ...msg, payload: { type: 'PING', v: 2 } },
    { ...msg, timestamp: now + 1000 },
    { ...msg, nonce: '00'.repeat(16) },
    flipB64(msg, 'signature'),
    flipB64(msg, 'mlDsaSignature'),
    { ...msg, publicKeyPem: other.publicKeyPem },
    { ...msg, mlDsaPublicKeyPem: other.mlDsaPublicKeyPem },
    { ...msg, mlDsaKeyId: other.mlDsaKeyId },
    { ...msg, nodeId: other.nodeId },
  ];
  for (const v of variants) assert.equal(verifyPeerMessageDual(v, { now }).ok, false);
  assert.equal(verifyPeerMessageDual(msg, { now, expectedMlDsaKeyId: other.mlDsaKeyId }).ok, false);
  // Downgrade both directions + stripped fields.
  const classicalIdentity = createNodeIdentity();
  const v1 = signPeerMessage(classicalIdentity, { type: 'PING' }, { now });
  assert.equal(verifyPeerMessage(v1, { now }).ok, true);
  assert.equal(verifyPeerMessageDual(v1, { now }).ok, false);
  assert.equal(verifyPeerMessage(msg, { now }).ok, false);
  const { mlDsaPublicKeyPem: _a, mlDsaKeyId: _b, mlDsaSignature: _c, ...strippedMlDsa } = msg;
  assert.equal(verifyPeerMessageDual(strippedMlDsa, { now }).ok, false);
  assert.equal(verifyPeerMessageDual({ ...strippedMlDsa, version: 1 }, { now }).ok, false);
  const { signature: _s, ...strippedEd } = msg;
  assert.equal(verifyPeerMessageDual(strippedEd, { now }).ok, false);
  assert.equal(verifyPeerMessageDual({ ...msg, version: 1 }, { now }).ok, false);
  assert.equal(verifyPeerMessageDual({ ...msg, extra: 1 }, { now }).ok, false);
  assert.throws(() => requireMlDsaSupport(() => { throw new Error('absent'); }),
    err => err.code === 'ZION_MLDSA_UNSUPPORTED');
  assert.throws(() => signPeerMessageDual(classicalIdentity, { type: 'PING' }, { now }), /dual/);
});

test('dual feature-detect: opt-in fails closed without ML-DSA runtime', () => {
  assert.throws(() => requireMlDsaSupport(() => false),
    (e) => e?.code === 'ZION_MLDSA_UNSUPPORTED');
  if (!mlDsaSupported) {
    assert.throws(() => requireMlDsaSupport(),
      (e) => e?.code === 'ZION_MLDSA_UNSUPPORTED');
    assert.throws(() => createDualNodeIdentity(),
      (e) => e?.code === 'ZION_MLDSA_UNSUPPORTED');
  }
});
