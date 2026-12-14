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
const RELEASE = { recoveryEscalateUntilNovelWire: true,
  recoveryAbstainWithoutNovelWire: true,
  recoveryReleaseAbstainersToQuorum: true,
  recoveryReleaseHonestFloorCap: true,
  recoveryReleaseHybridCorroboration: true,
  recoveryReleaseCorroborationSweep: true,
  recoveryReleaseCorroborationSweepEarlyStop: true,
  recoveryReleaseAudit: true };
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

test('distinguishing pool=15: 6 released records wirePeers>=T, honest 15', () => {
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15, withholdCosign: i >= 15 })));
  const r = run(nodes, nodes.map(() => cp('fork-a')),
    Array.from({ length: 6 }, (_, i) => i),
    { recoveryEscalateUntilNovelWire: false });
  const released = r.releaseAudit.filter((x) => x.decision === 'released');
  assert.equal(released.length, 6);
  assert.ok(released.every((x) => x.wirePeers >= 15 && x.hybridT === 15));
  assert.equal(r.certificates[0].honestCosignatures, 15);
});

test('manufacture: 0 released records, >=14 candidate records, no quorum', () => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15 })));
  const r = run(nodes, nodes.map((n, i) => (i === 14 ? b : a)),
    Array.from({ length: 15 }, (_, i) => i),
    { recoveryCorroborationMinPeers: 6 });
  assert.equal(r.releaseAudit.filter((x) => x.decision === 'released').length, 0);
  assert.ok(new Set(r.releaseAudit.map((x) => x.witness)).size >= 14);
  assert.equal(r.certificates[0].count, 6);
  assert.equal(r.certificates[0].quorum, false);
});

test('audit off by default: empty audit, releases unchanged', () => {
  const mk = () => mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15, withholdCosign: i >= 15 })));
  const extra = { recoveryEscalateUntilNovelWire: false };
  const on = run(mk(), Array.from({ length: 21 }, () => cp('fork-a')),
    Array.from({ length: 6 }, (_, i) => i), extra);
  const off = run(mk(), Array.from({ length: 21 }, () => cp('fork-a')),
    Array.from({ length: 6 }, (_, i) => i),
    { ...extra, recoveryReleaseAudit: false });
  assert.equal(off.releaseAudit.length, 0);
  assert.equal(off.recoveryReleased, on.recoveryReleased);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: release audit paired on/off at 21/12', () => {
  const a = cp('fork-a'), b = cp('fork-b');
  const trialSpec = (split, trialSeed) => {
    let s = trialSeed >>> 0 || 1;
    const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
    const specs = Array.from({ length: 21 }, () => {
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
  const trial = (split, spec, audit) => {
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
      recoveryReleaseAudit: audit,
      recoveryRetryAfterRejoin: true,
      partitionIndices: spec.partitionIndices, healBeforeDecision: true,
      healFanout: 4, healBlindPeers: true, healDispersedPeers: true,
      healDispersedRotation: true,
      healChurnIndices: spec.healChurnIndices,
      rejoinSyncBeforeDecision: true });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let quorumOn = 0, quorumOff = 0, complete = 0, candidates = 0;
  let releasedMatch = true, bounded = true; const SINGLE = 300;
  const checkAudit = (r, checkpoints) => {
    const uniq = new Set(r.releaseAudit.map((x) => x.witness)).size;
    complete += uniq; candidates += r.corroborationSweepCandidates;
    if (r.releaseAudit.filter((x) => x.decision === 'released').length
        !== r.recoveryReleased) releasedMatch = false;
    if (r.releaseAudit.length > r.corroborationSweepCandidates * checkpoints)
      bounded = false;
  };
  for (let t = 0; t < SINGLE; t++) {
    const spec = trialSpec(false, 20270505 + t * 7919);
    const on = trial(false, spec, true), off = trial(false, spec, false);
    if (on.r.certificates[0].honestCosignatures >= 12) quorumOn++;
    if (off.r.certificates[0].honestCosignatures >= 12) quorumOff++;
    checkAudit(on.r, 1);
  }
  let conflictOn = 0, conflictOff = 0, det = 0; const SPLIT = 1000;
  for (let t = 0; t < SPLIT; t++) {
    const spec = trialSpec(true, 20270606 + t * 104729);
    const on = trial(true, spec, true), off = trial(true, spec, false);
    if (on.r.certificates.every((c) => c.quorum)) conflictOn++;
    if (off.r.certificates.every((c) => c.quorum)) conflictOff++;
    det += on.detection;
    checkAudit(on.r, 2);
  }
  const result = { quorumOn: quorumOn / SINGLE, quorumOff: quorumOff / SINGLE,
    conflictOn: conflictOn / SPLIT, conflictOff: conflictOff / SPLIT,
    meanDetection: det / SPLIT,
    auditCompleteness: candidates ? complete / candidates : 1,
    releasedMatch, bounded };
  console.log('witness-release-audit 21/12', JSON.stringify(result));
  assert.equal(quorumOn, quorumOff);
  assert.equal(conflictOn, conflictOff);
  assert.equal(result.auditCompleteness, 1);
  assert.ok(releasedMatch && bounded);
  assert.ok(result.conflictOn < 0.01, `conflict ${result.conflictOn}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
});
