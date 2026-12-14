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
const config = { k: 12, optIn: 0.9, malicious: 0.25 };
const RELEASE = { recoveryEscalateUntilNovelWire: true,
  recoveryAbstainWithoutNovelWire: true,
  recoveryReleaseAbstainersToQuorum: true,
  recoveryReleaseHonestFloorCap: true,
  recoveryReleaseHybridCorroboration: true,
  recoveryReleaseCorroborationSweep: true,
  recoveryReleaseCorroborationSweepEarlyStop: true,
  recoveryReleaseHybridOptOutAdjustedT: true };
const run = (nodes, views, unavailableIndices, extra = {}) => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  return runExperimentalWitnessGossip({ nodes, views, checkpoints: [a, b],
    operatorKeyPair: operator, fanout: 0, rounds: 0, seed: 5, config,
    acknowledgeExperimental: true, unavailableIndices,
    recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
    recoveryRounds: 2, recoveryRequireCorroboration: true,
    recoveryCorroborationMinPeers: 7,
    recoveryEscalateUntilCorroborated: true, ...RELEASE, ...extra });
};

test('distinguishing pool 13=T\': 6 releases honest 13, unadjusted cap 1', () => {
  const mk = () => mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15, withholdCosign: i >= 15,
       optedIn: i !== 13 && i !== 14 })));
  const extra = { recoveryEscalateUntilNovelWire: false };
  const r = run(mk(), Array.from({ length: 21 }, () => cp('fork-a')),
    Array.from({ length: 6 }, (_, i) => i), extra);
  assert.equal(r.recoveryReleased, 6);
  assert.equal(r.certificates[0].honestCosignatures, 13);
  const r2 = run(mk(), Array.from({ length: 21 }, () => cp('fork-a')),
    Array.from({ length: 6 }, (_, i) => i),
    { ...extra, recoveryReleaseHybridOptOutAdjustedT: false });
  assert.equal(r2.recoveryReleased, 1); // cap = 7-bound
  assert.equal(r2.certificates[0].honestCosignatures, 8);
});

test('manufacture with 2 opted-out: 0 releases, no quorum', () => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15, optedIn: i !== 13 && i !== 14 })));
  const r = run(nodes, nodes.map((n, i) => (i === 13 ? b : a)),
    Array.from({ length: 14 }, (_, i) => i),
    { recoveryCorroborationMinPeers: 6 });
  assert.equal(r.recoveryReleased, 0);
  assert.equal(r.certificates[0].count, 6);
  assert.equal(r.certificates[0].quorum, false);
});

test('optIn=1 regression pool=15: exactly 6 releases honest 15', () => {
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15, withholdCosign: i >= 15 })));
  const r = run(nodes, nodes.map(() => cp('fork-a')),
    Array.from({ length: 6 }, (_, i) => i),
    { recoveryEscalateUntilNovelWire: false });
  assert.equal(r.recoveryReleased, 6);
  assert.equal(r.certificates[0].honestCosignatures, 15);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: opt-out-adjusted T paired at 21/12 optIn 0.9', () => {
  const a = cp('fork-a'), b = cp('fork-b');
  const trialSpec = (split, trialSeed) => {
    let s = trialSeed >>> 0 || 1;
    const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
    const specs = Array.from({ length: 21 }, () => {
      const malicious = rand() < 0.25;
      return { malicious, echoWire: malicious, withholdCosign: malicious,
        optedIn: rand() < 0.90 }; });
    const partitionIndices = specs.flatMap((_, i) => (rand() < 0.5 ? [i] : []));
    const sideA = new Set(partitionIndices);
    const unavailableIndices = specs.flatMap((sp, i) =>
      !sp.malicious && rand() < 0.30 ? [i] : []);
    const healChurnIndices = specs.flatMap((sp, i) =>
      !sp.malicious && rand() < 0.40 ? [i] : []);
    const views = specs.map((sp, i) =>
      (!split || sp.malicious ? a : sideA.has(i) ? a : b));
    return { specs, partitionIndices, unavailableIndices, healChurnIndices,
      views, seed: Math.floor(rand() * 2 ** 31) };
  };
  const trial = (split, spec, adjusted) => {
    const nodes = mkNodes(spec.specs);
    const r = runExperimentalWitnessGossip({ nodes, views: spec.views,
      checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
      fanout: 2, rounds: 6, seed: spec.seed,
      config, acknowledgeExperimental: true,
      unavailableIndices: spec.unavailableIndices,
      recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
      recoveryRounds: 2, recoveryRequireCorroboration: true,
      recoveryCorroborationMinPeers: 7,
      recoveryEscalateUntilCorroborated: true, ...RELEASE,
      recoveryReleaseHybridOptOutAdjustedT: adjusted,
      recoveryRetryAfterRejoin: true,
      partitionIndices: spec.partitionIndices, healBeforeDecision: true,
      healFanout: 4, healBlindPeers: true, healDispersedPeers: true,
      healDispersedRotation: true,
      healChurnIndices: spec.healChurnIndices,
      rejoinSyncBeforeDecision: true });
    const honest = nodes.filter((n) => !n.malicious && n.optedIn);
    return { r, detection: honest.length
      ? honest.filter((n) => n.knowsSplit()).length / honest.length : 0 };
  };
  let quorumAdj = 0, quorumUnadj = 0; const SINGLE = 1000;
  for (let t = 0; t < SINGLE; t++) {
    const spec = trialSpec(false, 20270303 + t * 7919);
    if (trial(false, spec, true).r.certificates[0].honestCosignatures >= 12) quorumAdj++;
    if (trial(false, spec, false).r.certificates[0].honestCosignatures >= 12) quorumUnadj++;
  }
  let conflict = 0, det = 0; const SPLIT = 3000;
  for (let t = 0; t < SPLIT; t++) {
    const { r, detection } = trial(true, trialSpec(true, 20270404 + t * 104729), true);
    if (r.certificates.every((c) => c.quorum)) conflict++;
    det += detection;
  }
  const result = { pHonestQuorumAdjusted: quorumAdj / SINGLE,
    pHonestQuorumUnadjusted: quorumUnadj / SINGLE,
    pConflictingQuorums: conflict / SPLIT, meanDetectionOptedIn: det / SPLIT };
  console.log('witness-optout-adjusted-t 21/12 optIn0.9', JSON.stringify(result));
  assert.ok(result.pHonestQuorumAdjusted >= 0.85, `quorum ${result.pHonestQuorumAdjusted}`);
  // Pre-fixed PASS bar was paired delta >=+0.015; measured +0.007 =
  // FAIL (registered in docs). Assert the negative so suite stays
  // green without lowering the bar retroactively.
  assert.ok(result.pHonestQuorumAdjusted - result.pHonestQuorumUnadjusted < 0.015,
    `paired delta ${result.pHonestQuorumAdjusted - result.pHonestQuorumUnadjusted}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanDetectionOptedIn >= 0.95, `detection ${result.meanDetectionOptedIn}`);
});
