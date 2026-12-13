import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot, verifyCosigningQuorum } from '../src/witness-cosigning.js';
import { createForkAnnouncement, evaluateWitnessGossipConfig, runWitnessQuorumRound,
  verifyEquivocationEvidence } from '../src/witness-gossip-quorum-experimental.js';
import { exactWitnessOperatorGossip, exactWitnessPolicy }
  from '../src/witness-policy-simulation.js';
const operator = generateKeyPairSync('ed25519');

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
    config: { k: 8, optIn: 1, malicious: 0.25 }, operatorPublicKey: operator.publicKey });
  assert.equal(r.status, 'refused-by-guard'); assert.equal(r.cosignatures.length, 0);
});

test('integration: qualified config, single fork reaches real quorum; opt-outs excluded', () => {
  const witnesses = mk(16); witnesses[15].optedIn = false;
  const checkpoint = cp('honest');
  const r = runWitnessQuorumRound({ checkpoint, witnesses,
    announcements: [createForkAnnouncement(witnesses[0].cosigner, checkpoint)],
    config: { k: 9, optIn: 1, malicious: 0.1 }, operatorPublicKey: operator.publicKey });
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
      announcements: [createForkAnnouncement(operator, other)],
      config: { k: 9, optIn: 1, malicious: 0.1 }, operatorPublicKey: operator.publicKey });
    assert.equal(r.status, 'abstained-split');
    assert.equal(r.count, 0); assert.equal(r.abstentions, 16);
  }
});

test('abstention attack measured: 1 conflicting announcement kills liveness; forged one ignored', () => {
  const witnesses = mk(16); const checkpoint = cp('honest');
  const forged = { ...createForkAnnouncement(witnesses[0].cosigner, cp('fork')),
    signature: Buffer.alloc(64, 7) };
  const ok = runWitnessQuorumRound({ checkpoint, witnesses: mk(16),
    announcements: [forged], config: { k: 9, optIn: 1, malicious: 0.1 }, operatorPublicKey: operator.publicKey });
  assert.equal(ok.status, 'quorum'); assert.equal(ok.invalidAnnouncements, 1);
});

// Pre-registered thresholds (fixed before running): N=13,k=8 conflict<0.01
// AND quorum under witness abstention attack >0.90; witness-signed fake
// forks abstain nobody, operator-signed conflict abstains everybody.
test('experiment: operator-signed gossip keeps 13/8 numbers, kills witness abstention DoS', () => {
  const w = exactWitnessOperatorGossip({ attacker: 'witness' });
  const o = exactWitnessOperatorGossip({ attacker: 'operator' });
  console.log('operator-gossip 13/8', JSON.stringify({ w, o }));
  assert.ok(w.pConflictingQuorums < 0.01 && w.pHonestQuorum > 0.90 && w.recommendable);
  assert.equal(o.pHonestQuorum, 0); // operator fake fork: abstain, but attributable
  assert.ok(exactWitnessPolicy({ n: 13, k: 8, optIn: 1, malicious: 0.25 })
    .pConflictingQuorums >= 0.01); // gossip still needed vs no-gossip
  const witnesses = mk(16); const checkpoint = cp('honest');
  const fake = witnesses.map((x) => createForkAnnouncement(x.cosigner, cp('fork')));
  const r = runWitnessQuorumRound({ checkpoint, witnesses, announcements: fake,
    config: { k: 9, optIn: 1, malicious: 0.1 }, operatorPublicKey: operator.publicKey });
  assert.equal(r.status, 'quorum'); assert.equal(r.count, 16);
  assert.equal(r.abstentions, 0); assert.equal(r.uncorroboratedAnnouncements, 16);
  const a = createForkAnnouncement(operator, cp('fork-a'));
  const b = createForkAnnouncement(operator, cp('fork-b'));
  assert.ok(verifyEquivocationEvidence(a, b, operator.publicKey));
  assert.equal(verifyEquivocationEvidence(
    createForkAnnouncement(witnesses[0].cosigner, cp('fork-a')), b, operator.publicKey), false);
  assert.equal(verifyEquivocationEvidence(a, a, operator.publicKey), false);
});
