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

test('partition blocks cross gossip; heal syncs across -> abstain + evidence', () => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const run = (heal) => {
    const nodes = mkNodes(Array.from({ length: 21 }, () => ({})));
    const r = runExperimentalWitnessGossip({ nodes,
      views: nodes.map((_, i) => (i < 11 ? a : b)), checkpoints: [a, b],
      operatorKeyPair: operator, fanout: 2, rounds: 6, seed: 5,
      config, acknowledgeExperimental: true,
      partitionIndices: Array.from({ length: 11 }, (_, i) => i),
      healBeforeDecision: heal, healFanout: 2 });
    return { nodes, r };
  };
  const noHeal = run(false);
  assert.ok(noHeal.r.blockedContacts > 0);
  assert.equal(noHeal.r.detectedSplit, 0); // aligned split invisible intra-partition
  assert.equal(noHeal.r.equivocationEvidence, null);
  const healed = run(true);
  assert.ok(healed.r.healContacts > 0 && healed.r.healed === 21);
  assert.equal(healed.r.detectedSplit, 21);
  assert.deepEqual(healed.r.certificates.map((c) => c.quorum), [false, false]);
  assert.ok(healed.r.equivocationEvidence);
  assert.equal(healed.nodes[0].decide(a).decision, 'abstained-split');
  const bad = { nodes: mkNodes([{}, {}]), views: [a, b], checkpoints: [a],
    operatorKeyPair: operator, config: { k: 2, optIn: 1, malicious: 0.25 },
    acknowledgeExperimental: true };
  assert.throws(() => runExperimentalWitnessGossip(
    { ...bad, partitionIndices: [2] }), /invalid protocol inputs/);
  assert.throws(() => runExperimentalWitnessGossip(
    { ...bad, healFanout: 17 }), /invalid protocol inputs/);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running):
// 21/12, fanout=2, rounds=6, malicious=0.25, partition w.p. 0.5/node,
// honest unavailable w.p. 0.30, recovery (partition-respecting) + heal
// fanout=2 before deciding. PASS iff P(honest quorum)>0.90,
// P(conflicting quorums, partition-aligned split)<0.01, mean honest
// detection>=0.95; no-heal/no-recovery control conflict>0.05,
// detection<=0.05.
test('experiment: partition + disconnect + heal at 21/12', () => {
  const rand = (() => { let s = 20261216 >>> 0;
    return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
  const a = cp('fork-a'), b = cp('fork-b');
  const trial = (split, heal) => {
    const specs = Array.from({ length: 21 }, () => ({ malicious: rand() < 0.25 }));
    const nodes = mkNodes(specs);
    const partitionIndices = nodes.flatMap((_, i) => (rand() < 0.5 ? [i] : []));
    const sideA = new Set(partitionIndices);
    const unavailableIndices = nodes.flatMap((n, i) =>
      !n.malicious && rand() < 0.30 ? [i] : []);
    const views = nodes.map((n, i) =>
      (!split || n.malicious ? a : sideA.has(i) ? a : b));
    const r = runExperimentalWitnessGossip({ nodes, views,
      checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
      fanout: 2, rounds: 6, seed: Math.floor(rand() * 2 ** 31),
      config, acknowledgeExperimental: true, unavailableIndices,
      recoverBeforeDecision: heal, recoveryFanout: 2,
      partitionIndices, healBeforeDecision: heal, healFanout: 2 });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let quorum = 0; const SINGLE = 1500;
  for (let t = 0; t < SINGLE; t++)
    if (trial(false, true).r.certificates[0].honestCosignatures >= 12) quorum++;
  let conflict = 0, det = 0; const SPLIT = 4000;
  for (let t = 0; t < SPLIT; t++) { const { r, detection } = trial(true, true);
    if (r.certificates.every((c) => c.quorum)) conflict++;
    det += detection; }
  let cConflict = 0, cDet = 0; const CONTROL = 500;
  for (let t = 0; t < CONTROL; t++) { const { r, detection } = trial(true, false);
    if (r.certificates.every((c) => c.quorum)) cConflict++;
    cDet += detection; }
  const result = { pHonestQuorum: quorum / SINGLE,
    pConflictingQuorums: conflict / SPLIT, meanDetection: det / SPLIT,
    controlConflict: cConflict / CONTROL, controlDetection: cDet / CONTROL };
  console.log('witness-partition-heal 21/12', JSON.stringify(result));
  assert.ok(result.pHonestQuorum > 0.90, `quorum ${result.pHonestQuorum}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
  assert.ok(result.controlConflict > 0.05, `control conflict ${result.controlConflict}`);
  assert.ok(result.controlDetection <= 0.05, `control detection ${result.controlDetection}`);
});
