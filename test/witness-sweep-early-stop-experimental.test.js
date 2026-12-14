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
  recoveryReleaseCorroborationSweepEarlyStop: true };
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

test('publish-exactly-floor manufacture: 0 releases, no quorum', () => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15 })));
  const r = run(nodes, nodes.map((n, i) => (i === 14 ? b : a)),
    Array.from({ length: 15 }, (_, i) => i),
    { recoveryCorroborationMinPeers: 6 });
  assert.equal(r.recoveryReleased, 0);
  assert.equal(r.certificates[0].count, 6);
  assert.equal(r.certificates[0].quorum, false);
});

test('distinguishing pool=15=T: exactly 6 releases, honest 15', () => {
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15, withholdCosign: i >= 15 })));
  const r = run(nodes, nodes.map(() => cp('fork-a')),
    Array.from({ length: 6 }, (_, i) => i),
    { recoveryEscalateUntilNovelWire: false });
  assert.equal(r.recoveryReleased, 6);
  assert.equal(r.certificates[0].honestCosignatures, 15);
});

test('pool>T honest single: same release as full sweep, fewer contacts', () => {
  const mk = () => mkNodes(Array.from({ length: 21 }, () => ({})));
  const extra = { recoveryEscalateUntilNovelWire: false };
  // 4 candidates, 17 available: pool 17>T=15 (6 candidates would cap
  // pool at exactly T, early-stop saving nothing -- corrected control).
  const early = run(mk(), Array.from({ length: 21 }, () => cp('fork-a')),
    Array.from({ length: 4 }, (_, i) => i), extra);
  const full = run(mk(), Array.from({ length: 21 }, () => cp('fork-a')),
    Array.from({ length: 4 }, (_, i) => i),
    { ...extra, recoveryReleaseCorroborationSweepEarlyStop: false });
  assert.equal(early.recoveryReleased, full.recoveryReleased);
  assert.equal(early.certificates[0].honestCosignatures,
    full.certificates[0].honestCosignatures);
  assert.ok(early.corroborationSweepContacts < full.corroborationSweepContacts,
    `${early.corroborationSweepContacts} !< ${full.corroborationSweepContacts}`);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: sweep early-stop paired vs full sweep at 21/12', () => {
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
  const trial = (split, spec, earlyStop) => {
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
      recoveryReleaseCorroborationSweepEarlyStop: earlyStop,
      recoveryRetryAfterRejoin: true,
      partitionIndices: spec.partitionIndices, healBeforeDecision: true,
      healFanout: 4, healBlindPeers: true, healDispersedPeers: true,
      healDispersedRotation: true,
      healChurnIndices: spec.healChurnIndices,
      rejoinSyncBeforeDecision: true });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let quorumEarly = 0, quorumFull = 0; const SINGLE = 1000;
  let contactsEarly = 0, contactsFull = 0, candidates = 0;
  for (let t = 0; t < SINGLE; t++) {
    const spec = trialSpec(false, 20270101 + t * 7919);
    const e = trial(false, spec, true), f = trial(false, spec, false);
    if (e.r.certificates[0].honestCosignatures >= 12) quorumEarly++;
    if (f.r.certificates[0].honestCosignatures >= 12) quorumFull++;
    contactsEarly += e.r.corroborationSweepContacts;
    contactsFull += f.r.corroborationSweepContacts;
    candidates += e.r.corroborationSweepCandidates;
  }
  let conflict = 0, det = 0; const SPLIT = 3000;
  for (let t = 0; t < SPLIT; t++) {
    const spec = trialSpec(true, 20270202 + t * 104729);
    const e = trial(true, spec, true), f = trial(true, spec, false);
    if (e.r.certificates.every((c) => c.quorum)) conflict++;
    det += e.detection;
    contactsEarly += e.r.corroborationSweepContacts;
    contactsFull += f.r.corroborationSweepContacts;
    candidates += e.r.corroborationSweepCandidates;
  }
  const result = { pHonestQuorumEarly: quorumEarly / SINGLE,
    pHonestQuorumFull: quorumFull / SINGLE,
    pConflictingQuorums: conflict / SPLIT, meanDetection: det / SPLIT,
    sweepContactsPerCandidateEarly: contactsEarly / candidates,
    sweepContactsPerCandidateFull: contactsFull / candidates,
    contactReduction: 1 - contactsEarly / contactsFull };
  console.log('witness-sweep-early-stop 21/12', JSON.stringify(result));
  assert.ok(result.pHonestQuorumEarly >= 0.95, `quorum ${result.pHonestQuorumEarly}`);
  assert.ok(result.pHonestQuorumEarly - result.pHonestQuorumFull >= -0.005,
    `paired delta ${result.pHonestQuorumEarly - result.pHonestQuorumFull}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
  assert.ok(result.contactReduction >= 0.25, `reduction ${result.contactReduction}`);
});
