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

test('adversarial arcs: contiguous blind fanout=4 blocked by runs of 4, dispersed jumps', () => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const malicious = new Set([7, 8, 9, 10, 17, 18, 19, 20]); // runs of 4 = healFanout
  const run = (healDispersedPeers) => {
    const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
      ({ malicious: malicious.has(i) })));
    return runExperimentalWitnessGossip({ nodes,
      views: nodes.map((_, i) => (i <= 10 ? a : b)), checkpoints: [a, b],
      operatorKeyPair: operator, fanout: 0, rounds: 0, seed: 5,
      config, acknowledgeExperimental: true,
      partitionIndices: Array.from({ length: 11 }, (_, i) => i),
      healBeforeDecision: true, healFanout: 4, healBlindPeers: true,
      healDispersedPeers });
  };
  assert.equal(run(false).detectedSplit, 0); // runs>=fanout block contiguous blind heal
  const fixed = run(true);
  assert.equal(fixed.detectedSplit, 13); // all honest; runs of 4 jumped, same fanout
  assert.deepEqual(fixed.certificates.map((c) => c.honestCosignatures), [0, 0]);
  assert.ok(fixed.equivocationEvidence);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running):
// heal-churn regime + dispersed blind heal/re-heal fanout=4 (no oracle).
// PASS iff P(honest quorum)>0.90, P(conflicting quorums)<0.01, mean
// detection>=0.95.
test('experiment: dispersed blind heal + churn/rejoin at 21/12', () => {
  const rand = (() => { let s = 20261219 >>> 0;
    return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
  const a = cp('fork-a'), b = cp('fork-b');
  const trial = (split) => {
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
      partitionIndices, healBeforeDecision: true, healFanout: 4,
      healBlindPeers: true, healDispersedPeers: true,
      healChurnIndices, rejoinSyncBeforeDecision: true });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let quorum = 0; const SINGLE = 1000;
  for (let t = 0; t < SINGLE; t++)
    if (trial(false).r.certificates[0].honestCosignatures >= 12) quorum++;
  let conflict = 0, det = 0; const SPLIT = 3000;
  for (let t = 0; t < SPLIT; t++) { const { r, detection } = trial(true);
    if (r.certificates.every((c) => c.quorum)) conflict++;
    det += detection; }
  const result = { pHonestQuorum: quorum / SINGLE,
    pConflictingQuorums: conflict / SPLIT, meanDetection: det / SPLIT };
  console.log('witness-dispersed-heal 21/12', JSON.stringify(result));
  assert.ok(result.pHonestQuorum > 0.90, `quorum ${result.pHonestQuorum}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
});
