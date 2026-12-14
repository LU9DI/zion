import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip }
  from '../src/witness-gossip-protocol-experimental.js';

const operator = generateKeyPairSync('ed25519');
const keypairs = Array.from({ length: 21 }, () => generateKeyPairSync('ed25519'));
const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
const mkNodes = (specs) => specs.map((s, i) => new ExperimentalWitnessNode({
  cosigner: new WitnessCosigner(keypairs[i]),
  operatorPublicKey: operator.publicKey, ...s }));
const config = { k: 12, optIn: 1, malicious: 0.25 };

test('whole B side churns during heal; rejoin re-heal repairs both sides', () => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const run = (rejoinSync) => {
    const nodes = mkNodes(Array.from({ length: 21 }, () => ({})));
    const r = runExperimentalWitnessGossip({ nodes,
      views: nodes.map((_, i) => (i < 11 ? a : b)), checkpoints: [a, b],
      operatorKeyPair: operator, fanout: 2, rounds: 6, seed: 5,
      config, acknowledgeExperimental: true,
      partitionIndices: Array.from({ length: 11 }, (_, i) => i),
      healBeforeDecision: true, healFanout: 2,
      healChurnIndices: Array.from({ length: 10 }, (_, i) => i + 11),
      rejoinSyncBeforeDecision: rejoinSync });
    return { nodes, r };
  };
  const stale = run(false); // healed A side never saw B; rejoiners stale
  assert.equal(stale.r.rejoined, 10);
  assert.equal(stale.r.detectedSplit, 0);
  assert.deepEqual(stale.r.certificates.map((c) => c.quorum), [false, false]);
  const fixed = run(true);
  assert.ok(fixed.r.rejoinContacts > 0 && fixed.r.rejoinFailClosed === 0);
  assert.equal(fixed.r.detectedSplit, 21);
  assert.deepEqual(fixed.r.certificates.map((c) => c.honestCosignatures), [0, 0]);
  assert.ok(fixed.r.equivocationEvidence);
  const bad = { nodes: mkNodes([{}, {}]), views: [a, b], checkpoints: [a],
    operatorKeyPair: operator, config: { k: 2, optIn: 1, malicious: 0.25 },
    acknowledgeExperimental: true };
  assert.throws(() => runExperimentalWitnessGossip(
    { ...bad, healChurnIndices: [2] }), /invalid protocol inputs/);
});

test('isolated rejoiner fail-closed: syncs nobody, does not cosign stale', () => {
  const a = cp('fork-a');
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i < 20 })));
  const r = runExperimentalWitnessGossip({ nodes, views: nodes.map(() => a),
    checkpoints: [a], operatorKeyPair: operator, fanout: 0, rounds: 0,
    seed: 1, config,
    acknowledgeExperimental: true, healBeforeDecision: true,
    healChurnIndices: [20], rejoinSyncBeforeDecision: true });
  assert.equal(r.rejoinFailClosed, 1);
  assert.equal(r.certificates[0].honestCosignatures, 0);
  assert.equal(r.certificates[0].unavailable, 1);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running):
// partition+heal regime + honest heal-churn w.p. 0.40, rejoin re-heal.
// PASS iff P(honest quorum)>0.90, P(conflicting quorums)<0.01, mean
// detection>=0.95; no-re-heal control detection<=0.75 and mean honest
// split cosignatures>=2.
test('experiment: heal churn + late rejoin at 21/12', () => {
  const rand = (() => { let s = 20261217 >>> 0;
    return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
  const a = cp('fork-a'), b = cp('fork-b');
  const trial = (split, rejoinSync) => {
    const specs = Array.from({ length: 21 }, () => ({ malicious: rand() < 0.25 }));
    const nodes = mkNodes(specs);
    const partitionIndices = nodes.flatMap((_, i) => (rand() < 0.5 ? [i] : []));
    const sideA = new Set(partitionIndices);
    const unavailableIndices = nodes.flatMap((n, i) =>
      !n.malicious && rand() < 0.30 ? [i] : []);
    const healChurnIndices = nodes.flatMap((n, i) =>
      !n.malicious && rand() < 0.40 ? [i] : []);
    const views = nodes.map((n, i) =>
      (!split || n.malicious ? a : sideA.has(i) ? a : b));
    const r = runExperimentalWitnessGossip({ nodes, views,
      checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
      fanout: 2, rounds: 6, seed: Math.floor(rand() * 2 ** 31),
      config, acknowledgeExperimental: true, unavailableIndices,
      recoverBeforeDecision: true, recoveryFanout: 2,
      partitionIndices, healBeforeDecision: true, healFanout: 2,
      healChurnIndices, rejoinSyncBeforeDecision: rejoinSync });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let quorum = 0; const SINGLE = 1000;
  for (let t = 0; t < SINGLE; t++)
    if (trial(false, true).r.certificates[0].honestCosignatures >= 12) quorum++;
  let conflict = 0, det = 0; const SPLIT = 3000;
  for (let t = 0; t < SPLIT; t++) { const { r, detection } = trial(true, true);
    if (r.certificates.every((c) => c.quorum)) conflict++;
    det += detection; }
  let cDet = 0, cCosig = 0; const CONTROL = 500;
  for (let t = 0; t < CONTROL; t++) { const { r, detection } = trial(true, false);
    cDet += detection;
    cCosig += r.certificates.reduce((s, c) => s + c.honestCosignatures, 0); }
  const result = { pHonestQuorum: quorum / SINGLE,
    pConflictingQuorums: conflict / SPLIT, meanDetection: det / SPLIT,
    controlDetection: cDet / CONTROL, controlHonestCosignatures: cCosig / CONTROL };
  console.log('witness-heal-churn 21/12', JSON.stringify(result));
  assert.ok(result.pHonestQuorum > 0.90, `quorum ${result.pHonestQuorum}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
  assert.ok(result.controlDetection <= 0.75, `control detection ${result.controlDetection}`);
  assert.ok(result.controlHonestCosignatures >= 2,
    `control cosignatures ${result.controlHonestCosignatures}`);
});
