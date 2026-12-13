import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot, verifyCosigningQuorum } from '../src/witness-cosigning.js';
import { createForkAnnouncement, evaluateWitnessGossipConfig,
  runWitnessQuorumRound } from '../src/witness-gossip-quorum-experimental.js';

const mk = (n) => Array.from({ length: n }, () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { cosigner: new WitnessCosigner({ privateKey, publicKey }), optedIn: true };
});
const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });

test('guard: N=13,k=8 baseline passes but is fragile and refused by default', () => {
  const g = evaluateWitnessGossipConfig({ n: 13, k: 8, optIn: 1, malicious: 0.25 });
  assert.equal(g.status, 'fragile'); assert.equal(g.qualified, false);
  assert.ok(Math.abs(g.base.pHonestQuorum - 0.9198) < 1e-3);
  assert.ok(Math.abs(g.base.pConflictingQuorums - 0.0056) < 1e-3);
  assert.ok(g.neighborhood.optInMinus5pp.pHonestQuorum <= 0.90);
  assert.ok(g.neighborhood.plusOneMalicious.pConflictingQuorums >= 0.01);
  assert.ok(g.neighborhood.abstain2pct.pHonestQuorum <= 0.90);
  const r = runWitnessQuorumRound({ checkpoint: cp('a'), witnesses: mk(13),
    config: { k: 8, optIn: 1, malicious: 0.25 } });
  assert.equal(r.status, 'refused-by-guard'); assert.equal(r.cosignatures.length, 0);
});

test('integration: qualified config, single fork reaches real quorum; opt-outs excluded', () => {
  const witnesses = mk(16); witnesses[15].optedIn = false;
  const checkpoint = cp('honest');
  const r = runWitnessQuorumRound({ checkpoint, witnesses,
    announcements: [createForkAnnouncement(witnesses[0].cosigner, checkpoint)],
    config: { k: 9, optIn: 1, malicious: 0.1 } });
  assert.equal(r.guard.status, 'qualified');
  assert.equal(r.status, 'quorum'); assert.equal(r.count, 15); assert.equal(r.optedOut, 1);
  assert.ok(verifyCosigningQuorum(checkpoint, r.cosignatures,
    witnesses.map((w) => w.cosigner.publicKey), 9));
});

test('integration: split view gossip -> all honest abstain, neither fork certifies', () => {
  for (const label of ['fork-a', 'fork-b']) {
    const witnesses = mk(16);
    const other = cp(label === 'fork-a' ? 'fork-b' : 'fork-a');
    const r = runWitnessQuorumRound({ checkpoint: cp(label), witnesses,
      announcements: [createForkAnnouncement(witnesses[0].cosigner, other)],
      config: { k: 9, optIn: 1, malicious: 0.1 } });
    assert.equal(r.status, 'abstained-split');
    assert.equal(r.count, 0); assert.equal(r.abstentions, 16);
  }
});

test('abstention attack measured: 1 conflicting announcement kills liveness; forged one ignored', () => {
  const witnesses = mk(16); const checkpoint = cp('honest');
  const forged = { ...createForkAnnouncement(witnesses[0].cosigner, cp('fork')),
    signature: Buffer.alloc(64, 7) };
  const ok = runWitnessQuorumRound({ checkpoint, witnesses: mk(16),
    announcements: [forged], config: { k: 9, optIn: 1, malicious: 0.1 } });
  assert.equal(ok.status, 'quorum'); assert.equal(ok.invalidAnnouncements, 1);
});
