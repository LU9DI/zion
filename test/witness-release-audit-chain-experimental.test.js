import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditChain }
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
  recoveryReleaseAudit: true, recoveryReleaseAuditChain: true };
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
const distinguishing = (extra = {}) => run(
  mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: i >= 15, echoWire: i >= 15, withholdCosign: i >= 15 }))),
  Array.from({ length: 21 }, () => cp('fork-a')),
  Array.from({ length: 6 }, (_, i) => i),
  { recoveryEscalateUntilNovelWire: false, ...extra });

test('distinguishing pool=15: chain valid, head matches, 6 released', () => {
  const r = distinguishing();
  const v = verifyReleaseAuditChain(r.releaseAudit, r.releaseAuditHead);
  assert.equal(v.valid, true);
  assert.equal(r.releaseAuditHead.count, r.releaseAudit.length);
  assert.equal(r.releaseAudit.filter((x) => x.decision === 'released').length, 6);
});

test('tamper suite: flip/swap/forge invalid, truncation needs head', () => {
  const r = distinguishing();
  const clone = () => r.releaseAudit.map((x) =>
    ({ ...x, checkpoint: { ...x.checkpoint } }));
  const flipped = clone();
  flipped[0].decision = flipped[0].decision === 'released'
    ? 'cap-blocked' : 'released';
  assert.equal(verifyReleaseAuditChain(flipped, r.releaseAuditHead).valid, false);
  const swapped = clone();
  [swapped[0], swapped[1]] = [swapped[1], swapped[0]];
  assert.equal(verifyReleaseAuditChain(swapped, r.releaseAuditHead).valid, false);
  const forged = clone();
  forged[0].hash = '0'.repeat(64);
  assert.equal(verifyReleaseAuditChain(forged, r.releaseAuditHead).valid, false);
  const truncated = clone().slice(0, -1);
  assert.equal(verifyReleaseAuditChain(truncated, r.releaseAuditHead).valid, false);
  assert.equal(verifyReleaseAuditChain(truncated).valid, true); // bare prefix
  const empty = verifyReleaseAuditChain([]);
  assert.equal(empty.valid, true);
  assert.equal(verifyReleaseAuditChain([],
    { count: 0, hash: empty.headHash }).valid, true);
});

test('chain off by default: no hash fields, head null, releases unchanged', () => {
  const on = distinguishing();
  const off = distinguishing({ recoveryReleaseAuditChain: false });
  assert.equal(off.releaseAuditHead, null);
  assert.ok(off.releaseAudit.every((x) => x.hash === undefined &&
    x.seq === undefined && x.prevHash === undefined));
  assert.equal(off.recoveryReleased, on.recoveryReleased);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: release audit chain paired on/off at 21/12', () => {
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
  const trial = (split, spec, chain) => {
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
      recoveryReleaseAuditChain: chain,
      recoveryRetryAfterRejoin: true,
      partitionIndices: spec.partitionIndices, healBeforeDecision: true,
      healFanout: 4, healBlindPeers: true, healDispersedPeers: true,
      healDispersedRotation: true,
      healChurnIndices: spec.healChurnIndices,
      rejoinSyncBeforeDecision: true });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let quorumOn = 0, quorumOff = 0, chainValid = 0, trials = 0;
  let releasedMatch = true, bytes = 0, records = 0; const SINGLE = 300;
  const check = (r) => { trials++;
    if (verifyReleaseAuditChain(r.releaseAudit, r.releaseAuditHead).valid)
      chainValid++;
    if (r.releaseAudit.filter((x) => x.decision === 'released').length
        !== r.recoveryReleased) releasedMatch = false;
    bytes += JSON.stringify(r.releaseAudit).length;
    records += r.releaseAudit.length; };
  for (let t = 0; t < SINGLE; t++) {
    const spec = trialSpec(false, 20270909 + t * 7919);
    const on = trial(false, spec, true), off = trial(false, spec, false);
    if (on.r.certificates[0].honestCosignatures >= 12) quorumOn++;
    if (off.r.certificates[0].honestCosignatures >= 12) quorumOff++;
    check(on.r);
  }
  let conflictOn = 0, conflictOff = 0, det = 0; const SPLIT = 1000;
  for (let t = 0; t < SPLIT; t++) {
    const spec = trialSpec(true, 20271010 + t * 104729);
    const on = trial(true, spec, true), off = trial(true, spec, false);
    if (on.r.certificates.every((c) => c.quorum)) conflictOn++;
    if (off.r.certificates.every((c) => c.quorum)) conflictOff++;
    det += on.detection; check(on.r);
  }
  const result = { quorumOn: quorumOn / SINGLE, quorumOff: quorumOff / SINGLE,
    conflictOn: conflictOn / SPLIT, conflictOff: conflictOff / SPLIT,
    meanDetection: det / SPLIT, chainValidRate: chainValid / trials,
    releasedMatch, meanBytesPerRecord: records ? bytes / records : 0 };
  console.log('witness-release-audit-chain 21/12', JSON.stringify(result));
  assert.equal(quorumOn, quorumOff);
  assert.equal(conflictOn, conflictOff);
  assert.equal(chainValid, trials);
  assert.ok(releasedMatch);
  assert.ok(result.conflictOn < 0.01, `conflict ${result.conflictOn}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
});
