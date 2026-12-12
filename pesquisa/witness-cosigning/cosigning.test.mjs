import { test } from 'node:test';
import assert from 'node:assert/strict';
import { leafHash, merkleRoot, consistencyProof, verifyConsistency, Witness, verifyQuorum } from './cosigning.mjs';

const leaves = Array.from({ length: 13 }, (_, i) => leafHash(`event-${i}`));
const cp = (n) => ({ size: n, root: merkleRoot(leaves.slice(0, n)) });

test('consistency proofs verify for all size pairs', () => {
  for (let m = 1; m <= 13; m++) for (let n = m; n <= 13; n++)
    assert.ok(verifyConsistency(m, cp(m).root, n, cp(n).root, consistencyProof(m, leaves.slice(0, n))), `${m}->${n}`);
});

test('witness cosigns extension, refuses fork and rollback', () => {
  const w = new Witness();
  assert.ok(w.cosign(cp(5), []));
  assert.ok(w.cosign(cp(9), consistencyProof(5, leaves.slice(0, 9))));
  const forkLeaves = [...leaves.slice(0, 5), leafHash('evil'), ...leaves.slice(6, 10)];
  const fork = { size: 10, root: merkleRoot(forkLeaves) };
  assert.throws(() => w.cosign(fork, consistencyProof(9, forkLeaves)), /refused/);
  assert.throws(() => w.cosign(cp(5), []), /rollback/);
});

test('k-of-n quorum', () => {
  const ws = [new Witness(), new Witness(), new Witness()];
  const sigs = ws.map((w) => w.cosign(cp(3), []));
  assert.ok(verifyQuorum(cp(3), sigs, ws, 2));
  assert.ok(!verifyQuorum(cp(3), [sigs[0], null, null], ws, 2));
  assert.ok(!verifyQuorum(cp(4), sigs, ws, 2));
});
