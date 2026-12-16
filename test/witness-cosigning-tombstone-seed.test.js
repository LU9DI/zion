import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import {
  WitnessCosigner, countCosigningQuorum, countDualCosigningQuorum,
  leafHash, merkleRoot, verifyCosigningQuorum, verifyDualCosigningQuorum,
} from '../src/witness-cosigning.js';

const leaves = Array.from({ length: 8 }, (_, i) => leafHash(`leaf-${i}`));
const cp = { size: 8, root: merkleRoot(leaves) };
const keyId = key => createHash('sha256')
  .update(key.export({ type: 'spki', format: 'der' })).digest('hex');
const witness = () => new WitnessCosigner(generateKeyPairSync('ed25519'));

test('revoked witness never counts toward single quorum; absent = previous', () => {
  const ws = [witness(), witness(), witness()];
  const sigs = ws.map(w => w.cosign(cp, []));
  const pubs = ws.map(w => w.publicKey);
  assert.equal(countCosigningQuorum(cp, sigs, pubs), 3);
  const seed = [keyId(pubs[0])];
  assert.equal(countCosigningQuorum(cp, sigs, pubs,
    { revokedWitnessKeyIds: seed }), 2);
  assert.equal(verifyCosigningQuorum(cp, sigs, pubs, 3,
    { revokedWitnessKeyIds: seed }), false);
  assert.equal(verifyCosigningQuorum(cp, sigs, pubs, 2,
    { revokedWitnessKeyIds: seed }), true);
  // Live Set: adds between calls take effect.
  const live = new Set();
  assert.equal(countCosigningQuorum(cp, sigs, pubs,
    { revokedWitnessKeyIds: live }), 3);
  live.add(keyId(pubs[1]));
  assert.equal(countCosigningQuorum(cp, sigs, pubs,
    { revokedWitnessKeyIds: live }), 2);
});

test('malformed tombstone seed fails closed, never ignored', () => {
  const w = witness();
  const sig = w.cosign(cp, []);
  for (const bad of ['x', 42, ['zz'], [keyId(w.publicKey).toUpperCase()],
    Array(4097).fill(keyId(w.publicKey)), new Set(['nope'])])
    assert.throws(() => countCosigningQuorum(cp, [sig], [w.publicKey],
      { revokedWitnessKeyIds: bad }), /invalid quorum inputs/);
  assert.throws(() => countCosigningQuorum(cp, [sig], [w.publicKey],
    { revokedWitnessKeyIds: [], bogus: 1 }), /invalid quorum inputs/);
});

test('revoked Ed25519 or ML-DSA half never counts toward dual quorum',
  skipWithoutMlDsa, () => {
    const dual = () => {
      const ed = generateKeyPairSync('ed25519');
      const ml = generateKeyPairSync('ml-dsa-65');
      return { cosigner: new WitnessCosigner({ ...ed,
          mlDsaPrivateKey: ml.privateKey, mlDsaPublicKey: ml.publicKey }),
        pinned: { publicKey: ed.publicKey, mlDsaPublicKey: ml.publicKey },
        ed, ml };
    };
    const ws = [dual(), dual()];
    const sigs = ws.map(w => w.cosigner.cosignDual(cp, []));
    const pinned = ws.map(w => w.pinned);
    assert.equal(countDualCosigningQuorum(cp, sigs, pinned), 2);
    assert.equal(countDualCosigningQuorum(cp, sigs, pinned,
      { revokedWitnessKeyIds: [keyId(ws[0].ed.publicKey)] }), 1);
    assert.equal(countDualCosigningQuorum(cp, sigs, pinned,
      { revokedWitnessKeyIds: [keyId(ws[0].ml.publicKey)] }), 1);
    assert.equal(verifyDualCosigningQuorum(cp, sigs, pinned, 2,
      { revokedWitnessKeyIds: [keyId(ws[1].ml.publicKey)] }), false);
  });
