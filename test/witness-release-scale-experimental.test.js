import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  witnessReleaseParameters }
  from '../src/witness-gossip-protocol-experimental.js';

const operator = generateKeyPairSync('ed25519');
const keypairs = Array.from({ length: 31 }, () => generateKeyPairSync('ed25519'));
const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
const mkNodes = (specs) => specs.map((s, i) => new ExperimentalWitnessNode({
  cosigner: new WitnessCosigner(keypairs[i]),
  operatorPublicKey: operator.publicKey, ...s }));
const config = { k: 18, optIn: 1, malicious: 0.25 };
const RELEASE = { recoveryEscalateUntilNovelWire: true,
  recoveryAbstainWithoutNovelWire: true,
  recoveryReleaseAbstainersToQuorum: true,
  recoveryReleaseHonestFloorCap: true,
  recoveryReleaseHybridCorroboration: true,
  recoveryReleaseCorroborationSweep: true,
  recoveryReleaseCorroborationSweepEarlyStop: true };
const run = (nodes, views, unavailableIndices, extra = {}) => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  return runExperimentalWitnessGossip({ nodes, views, checkpoints: [a, b],
    operatorKeyPair: operator, fanout: 0, rounds: 0, seed: 5, config,
    acknowledgeExperimental: true, unavailableIndices,
    recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
    recoveryRounds: 2, recoveryRequireCorroboration: true,
    recoveryCorroborationMinPeers: 11,
    recoveryEscalateUntilCorroborated: true, ...RELEASE, ...extra });
};

test('helper exact at 21/12 and 31/18, invalid throws', () => {
  assert.deepEqual({ ...witnessReleaseParameters(21, 12) },
    { n: 21, k: 12, bound: 6, target: 18, floor: 6, hybridT: 15,
      optOutAdjustedT: 15 });
  assert.deepEqual({ ...witnessReleaseParameters(31, 18, 2) },
    { n: 31, k: 18, bound: 10, target: 28, floor: 8, hybridT: 23,
      optOutAdjustedT: 21 });
  for (const bad of [[1, 1], [21, 22], [21, 0], [21.5, 12], [21, 12, -1],
    [21, 12, 22]]) assert.throws(() => witnessReleaseParameters(...bad));
});

test('manufacture at 31/18: cap 0, 0 releases, total 10, no quorum', () => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const nodes = mkNodes(Array.from({ length: 31 }, (_, i) =>
    ({ malicious: i >= 21, echoWire: i >= 21 })));
  const r = run(nodes, nodes.map((n, i) => (i === 20 ? b : a)),
    Array.from({ length: 21 }, (_, i) => i),
    { recoveryCorroborationMinPeers: 10 });
  assert.equal(r.recoveryReleased, 0);
  assert.equal(r.certificates[0].count, 10);
  assert.equal(r.certificates[0].quorum, false);
});

test('distinguishing pool=23=T at 31/18: sweep 8 releases honest 21, no sweep cap 3 honest 16', () => {
  const mk = () => mkNodes(Array.from({ length: 31 }, (_, i) =>
    ({ malicious: i >= 21, echoWire: i >= 21, withholdCosign: i >= 21 })));
  const views = () => Array.from({ length: 31 }, () => cp('fork-a'));
  const unavail = Array.from({ length: 8 }, (_, i) => i);
  const extra = { recoveryEscalateUntilNovelWire: false };
  const swept = run(mk(), views(), unavail, extra);
  assert.equal(swept.recoveryReleased, 8);
  assert.equal(swept.certificates[0].honestCosignatures, 21);
  const unswept = run(mk(), views(), unavail,
    { ...extra, recoveryReleaseCorroborationSweep: false });
  assert.equal(unswept.recoveryReleased, 3);
  assert.equal(unswept.certificates[0].honestCosignatures, 16);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: release scale 31/18 sweep+early-stop', () => {
  const a = cp('fork-a'), b = cp('fork-b');
  const trialSpec = (split, trialSeed) => {
    let s = trialSeed >>> 0 || 1;
    const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
    const specs = Array.from({ length: 31 }, () => {
      const malicious = rand() < 0.25;
      return { malicious, echoWire: malicious, withholdCosign: malicious }; });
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
  const trial = (split, spec) => {
    const nodes = mkNodes(spec.specs);
    const r = runExperimentalWitnessGossip({ nodes, views: spec.views,
      checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
      fanout: 2, rounds: 6, seed: spec.seed,
      config, acknowledgeExperimental: true,
      unavailableIndices: spec.unavailableIndices,
      recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
      recoveryRounds: 2, recoveryRequireCorroboration: true,
      recoveryCorroborationMinPeers: 11,
      recoveryEscalateUntilCorroborated: true, ...RELEASE,
      recoveryRetryAfterRejoin: true,
      partitionIndices: spec.partitionIndices, healBeforeDecision: true,
      healFanout: 4, healBlindPeers: true, healDispersedPeers: true,
      healDispersedRotation: true,
      healChurnIndices: spec.healChurnIndices,
      rejoinSyncBeforeDecision: true });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let quorum = 0; const SINGLE = 500;
  for (let t = 0; t < SINGLE; t++) {
    const { r } = trial(false, trialSpec(false, 20270707 + t * 7919));
    if (r.certificates[0].honestCosignatures >= 18) quorum++;
  }
  let conflict = 0, det = 0, released = 0; const SPLIT = 1500;
  for (let t = 0; t < SPLIT; t++) {
    const { r, detection } = trial(true, trialSpec(true, 20270808 + t * 104729));
    if (r.certificates.every((c) => c.quorum)) conflict++;
    det += detection; released += r.recoveryReleased;
  }
  const result = { quorum: quorum / SINGLE, conflict: conflict / SPLIT,
    meanDetection: det / SPLIT, meanReleasedSplit: released / SPLIT };
  console.log('witness-release-scale 31/18', JSON.stringify(result));
  assert.ok(result.quorum >= 0.90, `quorum ${result.quorum}`);
  assert.ok(result.conflict < 0.01, `conflict ${result.conflict}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
});
