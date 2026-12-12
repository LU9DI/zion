import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import {
  WitnessCosigner, consistencyProof, leafHash, merkleRoot,
  verifyCosigningQuorum,
} from '../src/witness-cosigning.js';

const leaves = Array.from({ length: 8 }, (_, i) => leafHash(`leaf-${i}`));
const cp = (n) => ({ size: n, root: merkleRoot(leaves.slice(0, n)) });
const witness = () => new WitnessCosigner(generateKeyPairSync('ed25519'));

test('cosigns consistent extensions and refuses rollback and fork', () => {
  const w = witness();
  w.cosign(cp(3), []);
  const sig = w.cosign(cp(8), consistencyProof(3, leaves.slice(0, 8)));
  assert.ok(sig.length > 0);
  assert.throws(() => w.cosign(cp(5), consistencyProof(5, leaves.slice(0, 5))), /rollback/);
  const forkLeaves = [...leaves.slice(0, 7), leafHash('evil')];
  assert.throws(
    () => w.cosign({ size: 8, root: merkleRoot(forkLeaves) }, []),
    /fork/);
});

test('restored last checkpoint still refuses rollback', () => {
  const keys = generateKeyPairSync('ed25519');
  const w = new WitnessCosigner({ ...keys, last: cp(8) });
  assert.throws(() => w.cosign(cp(3), []), /rollback/);
});

test('quorum needs k distinct witnesses', () => {
  const ws = [witness(), witness(), witness()];
  const sigs = ws.map((w) => w.cosign(cp(8), []));
  const pubs = ws.map((w) => w.publicKey);
  assert.equal(verifyCosigningQuorum(cp(8), sigs, pubs, 2), true);
  // Same key repeated must not fill the quorum.
  assert.equal(
    verifyCosigningQuorum(cp(8), [sigs[0], sigs[0]], [pubs[0], pubs[0]], 2), false);
  assert.equal(verifyCosigningQuorum(cp(8), [sigs[0], null, null], pubs, 2), false);
});

test('malformed checkpoints and proofs fail closed', () => {
  const w = witness();
  assert.throws(() => w.cosign({ size: -1, root: cp(1).root }, []), /size/);
  assert.throws(() => w.cosign({ size: 1, root: Buffer.alloc(16) }, []), /root/);
  assert.throws(() => w.cosign(cp(1), [Buffer.alloc(16)]), /proof/);
  assert.throws(() => w.cosign(cp(1), Array(65).fill(cp(1).root)), /proof/);
});
