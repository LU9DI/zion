import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditChain, verifyReleaseAuditHeadQuorum,
  releaseAuditContextHash, attestReleaseAuditHead }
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
  recoveryReleaseAuditQuorumSign: true,
  recoveryReleaseAuditContextBind: true,
  recoveryReleaseAuditVerifiedAttest: true };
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
const verifyCtx = (r, ctx = r.releaseAuditContext) =>
  verifyReleaseAuditHeadQuorum(r.releaseAuditHead,
    r.releaseAuditHeadSignatures, roster(), 12, ctx);

test('distinguishing pool=15: verified head quorum, refusals 0', () => {
  const r = distinguishing();
  assert.equal(r.releaseAuditAttestRefusals, 0);
  assert.equal(verifyReleaseAuditChain(r.releaseAudit, r.releaseAuditHead).valid, true);
  const v = verifyCtx(r);
  assert.equal(v.quorum, true); assert.ok(v.count >= 12);
});

test('attest: genuine signs; forged/truncated/context-mismatch refuse', () => {
  const r = distinguishing();
  const cosigner = new WitnessCosigner(keypairs[0]);
  const genuine = attestReleaseAuditHead({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext, cosigner });
  assert.ok(genuine?.signature);
  const flipped = r.releaseAudit.map((x, i) => i === 0
    ? { ...x, decision: x.decision === 'released' ? 'cap-blocked' : 'released' }
    : x);
  assert.equal(attestReleaseAuditHead({ records: flipped,
    head: r.releaseAuditHead, context: r.releaseAuditContext, cosigner }), null);
  assert.equal(attestReleaseAuditHead({
    records: r.releaseAudit.slice(0, -1), head: r.releaseAuditHead,
    context: r.releaseAuditContext, cosigner }), null);
  assert.equal(attestReleaseAuditHead({ records: r.releaseAudit,
    head: r.releaseAuditHead,
    context: { ...r.releaseAuditContext, k: 11 }, cosigner }), null);
  assert.equal(attestReleaseAuditHead({ records: r.releaseAudit,
    head: r.releaseAuditHead, cosigner }), null); // bound head, no context
  assert.equal(attestReleaseAuditHead({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext }), null);
});

test('verified off: blind signatures, refusals 0, releases unchanged', () => {
  const on = distinguishing();
  const off = distinguishing({ recoveryReleaseAuditVerifiedAttest: false });
  assert.ok(off.releaseAuditHeadSignatures.length >= 12);
  assert.equal(off.releaseAuditAttestRefusals, 0);
  assert.equal(off.recoveryReleased, on.recoveryReleased);
  assert.equal(verifyCtx(off).quorum, true);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: verified attestation paired vs blind at 21/12', () => {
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
  const trial = (split, spec, bind) => {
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
      recoveryReleaseAuditVerifiedAttest: bind,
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
  let headSingle = 0, headSplit = 0, replayZero = 0, refusals = 0;
  const SINGLE = 100, SPLIT = 300;
  const check = (r, split) => { trials++;
    if (verifyReleaseAuditChain(r.releaseAudit, r.releaseAuditHead).valid)
      chainValid++;
    if (verifyCtx(r).quorum) { if (split) headSplit++; else headSingle++; }
    const mutated = { ...r.releaseAuditContext,
      checkpoints: r.releaseAuditContext.checkpoints.map((c) => ({
        ...c, root: cp('fork-c').root.toString('base64') })) };
    if (verifyCtx(r, mutated).count === 0) replayZero++;
    refusals += r.releaseAuditAttestRefusals; };
  for (let t = 0; t < SINGLE; t++) {
    const spec = trialSpec(false, 20280303 + t * 7919);
    const on = trial(false, spec, true), off = trial(false, spec, false);
    if (on.r.certificates[0].honestCosignatures >= 12) quorumOn++;
    if (off.r.certificates[0].honestCosignatures >= 12) quorumOff++;
    check(on.r, false);
  }
  let conflictOn = 0, conflictOff = 0, det = 0;
  for (let t = 0; t < SPLIT; t++) {
    const spec = trialSpec(true, 20280404 + t * 104729);
    const on = trial(true, spec, true), off = trial(true, spec, false);
    if (on.r.certificates.every((c) => c.quorum)) conflictOn++;
    if (off.r.certificates.every((c) => c.quorum)) conflictOff++;
    det += on.detection; check(on.r, true);
  }
  const result = { quorumOn: quorumOn / SINGLE, quorumOff: quorumOff / SINGLE,
    conflictOn: conflictOn / SPLIT, conflictOff: conflictOff / SPLIT,
    meanDetection: det / SPLIT, chainValidRate: chainValid / trials,
    headQuorumSingle: headSingle / SINGLE, headQuorumSplit: headSplit / SPLIT,
    replayZeroRate: replayZero / trials, refusals };
  console.log('witness-release-audit-verified-attest 21/12', JSON.stringify(result));
  assert.equal(quorumOn, quorumOff);
  assert.equal(conflictOn, conflictOff);
  assert.equal(chainValid, trials);
  assert.equal(replayZero, trials);
  assert.equal(refusals, 0);
  assert.ok(result.conflictOn < 0.01, `conflict ${result.conflictOn}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
  assert.ok(result.headQuorumSingle >= 0.95, `headSingle ${result.headQuorumSingle}`);
  assert.ok(result.headQuorumSplit >= 0.95, `headSplit ${result.headQuorumSplit}`);
});
