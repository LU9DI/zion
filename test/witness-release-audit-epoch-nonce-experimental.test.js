import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditBundle, releaseAuditContextHash }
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
  recoveryReleaseCorroborationSweepEarlyStop: true,
  recoveryReleaseAudit: true, recoveryReleaseAuditChain: true,
  recoveryReleaseAuditQuorumSign: true,
  recoveryReleaseAuditContextBind: true,
  recoveryReleaseAuditVerifiedAttest: true,
  recoveryReleaseAuditBundle: true };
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

const roster = () => keypairs.map((kp) => kp.publicKey);
const distinguishing = (extra = {}) => run(
  mkNodes(Array.from({ length: 31 }, (_, i) =>
    ({ malicious: i >= 21, echoWire: i >= 21, withholdCosign: i >= 21 }))),
  Array.from({ length: 31 }, () => cp('fork-a')),
  Array.from({ length: 8 }, (_, i) => i),
  { recoveryEscalateUntilNovelWire: false, ...extra });

const EPOCH = { recoveryReleaseAuditEpochNonce: true,
  releaseAuditEpoch: 7, releaseAuditNonce: '0123456789abcdef0123456789abcdef' };

test('distinguishing pool=23=T: 8 releases honest 21 epoch bundle valid', () => {
  const r = distinguishing(EPOCH);
  assert.equal(r.recoveryReleased, 8);
  assert.equal(r.certificates[0].honestCosignatures, 21);
  assert.equal(r.releaseAuditAttestRefusals, 0);
  assert.equal(r.releaseAuditContext.epoch, 7);
  assert.equal(r.releaseAuditContext.nonce, EPOCH.releaseAuditNonce);
  const rt = JSON.parse(JSON.stringify(r.releaseAuditBundle));
  const v = verifyReleaseAuditBundle(rt, roster(), r.releaseAuditContext);
  assert.equal(v.valid, true, v.error); assert.equal(v.released, 8);
  // replay against a later epoch / different nonce is invalid
  assert.equal(verifyReleaseAuditBundle(rt, roster(),
    { ...r.releaseAuditContext, epoch: 8 }).valid, false);
  assert.equal(verifyReleaseAuditBundle(rt, roster(),
    { ...r.releaseAuditContext,
      nonce: 'fedcba9876543210fedcba9876543210' }).valid, false);
});

test('tamper/malformed epoch-nonce invalid; flag-on missing throws', () => {
  const r = distinguishing(EPOCH);
  const b = JSON.parse(JSON.stringify(r.releaseAuditBundle));
  const clone = () => JSON.parse(JSON.stringify(b));
  const e = clone(); e.context.epoch = 8;
  assert.equal(verifyReleaseAuditBundle(e, roster()).valid, false);
  const n = clone(); n.context.nonce = 'fedcba9876543210fedcba9876543210';
  assert.equal(verifyReleaseAuditBundle(n, roster()).valid, false);
  const ctx = r.releaseAuditContext;
  const { nonce, ...epochOnly } = ctx;
  const { epoch, ...nonceOnly } = ctx;
  assert.equal(releaseAuditContextHash(epochOnly), null);
  assert.equal(releaseAuditContextHash(nonceOnly), null);
  assert.equal(releaseAuditContextHash({ ...ctx, nonce: 'xyz' }), null);
  assert.equal(releaseAuditContextHash({ ...ctx, epoch: -1 }), null);
  assert.equal(releaseAuditContextHash({ ...ctx, epoch: 1.5 }), null);
  assert.throws(() => distinguishing(
    { recoveryReleaseAuditEpochNonce: true }));
  assert.throws(() => distinguishing({ ...EPOCH, releaseAuditNonce: 'zz' }));
  assert.throws(() => distinguishing({ ...EPOCH, releaseAuditEpoch: -1 }));
});

test('epoch off by default: no epoch/nonce, bundle valid, releases same', () => {
  const on = distinguishing(EPOCH);
  const off = distinguishing();
  assert.equal(off.releaseAuditContext.epoch, undefined);
  assert.equal(off.releaseAuditContext.nonce, undefined);
  assert.equal(off.recoveryReleased, on.recoveryReleased);
  const v = verifyReleaseAuditBundle(
    JSON.parse(JSON.stringify(off.releaseAuditBundle)), roster(),
    off.releaseAuditContext);
  assert.equal(v.valid, true, v.error);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: epoch/nonce-bound audit context at 31/18 paired', () => {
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
  const trial = (split, spec, extra) => {
    const nodes = mkNodes(spec.specs);
    const r = runExperimentalWitnessGossip({ nodes, views: spec.views,
      checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
      fanout: 2, rounds: 6, seed: spec.seed,
      config, acknowledgeExperimental: true,
      unavailableIndices: spec.unavailableIndices,
      recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
      recoveryRounds: 2, recoveryRequireCorroboration: true,
      recoveryCorroborationMinPeers: 11,
      recoveryEscalateUntilCorroborated: true, ...RELEASE, ...extra,
      recoveryRetryAfterRejoin: true,
      partitionIndices: spec.partitionIndices, healBeforeDecision: true,
      healFanout: 4, healBlindPeers: true, healDispersedPeers: true,
      healDispersedRotation: true,
      healChurnIndices: spec.healChurnIndices,
      rejoinSyncBeforeDecision: true });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let qOn = 0, qOff = 0, cOn = 0, cOff = 0, det = 0;
  let bundleValid = 0, replayRejected = 0, trials = 0, refusals = 0;
  const SINGLE = 40, SPLIT = 120;
  const check = (r) => { trials++;
    const rt = JSON.parse(JSON.stringify(r.releaseAuditBundle));
    if (verifyReleaseAuditBundle(rt, roster(), r.releaseAuditContext).valid)
      bundleValid++;
    if (!verifyReleaseAuditBundle(rt, roster(),
        { ...r.releaseAuditContext, epoch: r.releaseAuditContext.epoch + 1 }).valid &&
        !verifyReleaseAuditBundle(rt, roster(),
        { ...r.releaseAuditContext,
          nonce: 'fedcba9876543210fedcba9876543210' }).valid)
      replayRejected++;
    refusals += r.releaseAuditAttestRefusals; };
  for (let t = 0; t < SINGLE; t++) {
    const spec = trialSpec(false, 20280707 + t * 7919);
    const on = trial(false, spec, EPOCH).r; check(on);
    const off = trial(false, spec, {}).r;
    if (on.certificates[0].honestCosignatures >= 18) qOn++;
    if (off.certificates[0].honestCosignatures >= 18) qOff++;
  }
  for (let t = 0; t < SPLIT; t++) {
    const spec = trialSpec(true, 20280808 + t * 104729);
    const { r: on, detection } = trial(true, spec, EPOCH); check(on);
    const off = trial(true, spec, {}).r;
    if (on.certificates.every((c) => c.quorum)) cOn++;
    if (off.certificates.every((c) => c.quorum)) cOff++;
    det += detection;
  }
  const result = { quorumOn: qOn / SINGLE, quorumOff: qOff / SINGLE,
    conflictOn: cOn / SPLIT, conflictOff: cOff / SPLIT,
    meanDetection: det / SPLIT, bundleValid, replayRejected, trials,
    refusals };
  console.log('witness-release-audit-epoch-nonce 31/18', JSON.stringify(result));
  assert.equal(qOn, qOff); assert.equal(cOn, cOff);
  assert.ok(cOn / SPLIT < 0.01); assert.ok(det / SPLIT >= 0.95);
  assert.equal(bundleValid, trials); assert.equal(replayRejected, trials);
  assert.equal(refusals, 0);
});
