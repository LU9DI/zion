import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditChain, verifyReleaseAuditHeadQuorum }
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
  recoveryReleaseAudit: true, recoveryReleaseAuditChain: true,
  recoveryReleaseAuditQuorumSign: true };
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

const roster = () => keypairs.map((kp) => kp.publicKey);
test('distinguishing pool=15: head quorum true, signers>=12, chain valid', () => {
  const r = distinguishing();
  assert.equal(verifyReleaseAuditChain(r.releaseAudit, r.releaseAuditHead).valid, true);
  const v = verifyReleaseAuditHeadQuorum(r.releaseAuditHead,
    r.releaseAuditHeadSignatures, roster(), 12);
  assert.equal(v.quorum, true); assert.ok(v.count >= 12);
});

test('tampered head count 0, duplicate once, non-roster ignored', () => {
  const r = distinguishing();
  const tampered = { ...r.releaseAuditHead, hash: '0'.repeat(64) };
  assert.equal(verifyReleaseAuditHeadQuorum(tampered,
    r.releaseAuditHeadSignatures, roster(), 12).count, 0);
  const base = verifyReleaseAuditHeadQuorum(r.releaseAuditHead,
    r.releaseAuditHeadSignatures, roster(), 12).count;
  const dup = [...r.releaseAuditHeadSignatures,
    r.releaseAuditHeadSignatures[0]];
  assert.equal(verifyReleaseAuditHeadQuorum(r.releaseAuditHead, dup,
    roster(), 12).count, base);
  const outsider = generateKeyPairSync('ed25519');
  const forged = [...r.releaseAuditHeadSignatures,
    { witness: outsider.publicKey.export({ type: 'spki', format: 'der' })
        .toString('base64'),
      signature: r.releaseAuditHeadSignatures[0].signature }];
  assert.equal(verifyReleaseAuditHeadQuorum(r.releaseAuditHead, forged,
    roster(), 12).count, base);
});

test('sign off by default: signatures empty, releases unchanged', () => {
  const on = distinguishing();
  const off = distinguishing({ recoveryReleaseAuditQuorumSign: false });
  assert.equal(off.releaseAuditHeadSignatures.length, 0);
  assert.equal(off.recoveryReleased, on.recoveryReleased);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: quorum-signed audit head paired on/off at 21/12', () => {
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
      recoveryReleaseAuditQuorumSign: chain,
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
  let headQuorumSingle = 0, headQuorumSplit = 0, certQuorumTrials = 0,
    headGivenCert = 0;
  let releasedMatch = true, bytes = 0, records = 0; const SINGLE = 300;
  const check = (r) => { trials++;
    if (verifyReleaseAuditChain(r.releaseAudit, r.releaseAuditHead).valid)
      chainValid++;
    if (r.releaseAudit.filter((x) => x.decision === 'released').length
        !== r.recoveryReleased) releasedMatch = false;
    bytes += JSON.stringify(r.releaseAudit).length;
    records += r.releaseAudit.length;
    const hq = verifyReleaseAuditHeadQuorum(r.releaseAuditHead,
      r.releaseAuditHeadSignatures, roster(), 12).quorum;
    if (r.certificates.length === 1) { if (hq) headQuorumSingle++; }
    else if (hq) headQuorumSplit++;
    if (r.certificates.some((c) => c.quorum)) { certQuorumTrials++;
      if (hq) headGivenCert++; } };
  for (let t = 0; t < SINGLE; t++) {
    const spec = trialSpec(false, 20271111 + t * 7919);
    const on = trial(false, spec, true), off = trial(false, spec, false);
    if (on.r.certificates[0].honestCosignatures >= 12) quorumOn++;
    if (off.r.certificates[0].honestCosignatures >= 12) quorumOff++;
    check(on.r);
  }
  let conflictOn = 0, conflictOff = 0, det = 0; const SPLIT = 1000;
  for (let t = 0; t < SPLIT; t++) {
    const spec = trialSpec(true, 20271212 + t * 104729);
    const on = trial(true, spec, true), off = trial(true, spec, false);
    if (on.r.certificates.every((c) => c.quorum)) conflictOn++;
    if (off.r.certificates.every((c) => c.quorum)) conflictOff++;
    det += on.detection; check(on.r);
  }
  const result = { quorumOn: quorumOn / SINGLE, quorumOff: quorumOff / SINGLE,
    conflictOn: conflictOn / SPLIT, conflictOff: conflictOff / SPLIT,
    meanDetection: det / SPLIT, chainValidRate: chainValid / trials,
    releasedMatch, meanBytesPerRecord: records ? bytes / records : 0,
    headQuorumSingle: headQuorumSingle / SINGLE,
    headQuorumSplit: headQuorumSplit / SPLIT,
    headGivenCert: certQuorumTrials ? headGivenCert / certQuorumTrials : 1 };
  console.log('witness-release-audit-quorum-sign 21/12', JSON.stringify(result));
  assert.equal(quorumOn, quorumOff);
  assert.equal(conflictOn, conflictOff);
  assert.equal(chainValid, trials);
  assert.ok(releasedMatch);
  assert.ok(result.conflictOn < 0.01, `conflict ${result.conflictOn}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
  assert.ok(result.headQuorumSingle >= 0.95, `headSingle ${result.headQuorumSingle}`);
  assert.ok(result.headQuorumSplit >= 0.95, `headSplit ${result.headQuorumSplit}`);
  assert.equal(result.headGivenCert, 1);
});
