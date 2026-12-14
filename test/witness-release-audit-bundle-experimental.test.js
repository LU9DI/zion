import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditBundle }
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

test('distinguishing pool=23=T at 31/18: 8 releases honest 21 bundle valid', () => {
  const r = distinguishing();
  assert.equal(r.recoveryReleased, 8);
  assert.equal(r.certificates[0].honestCosignatures, 21);
  assert.equal(r.releaseAuditAttestRefusals, 0);
  const roundTripped = JSON.parse(JSON.stringify(r.releaseAuditBundle));
  const v = verifyReleaseAuditBundle(roundTripped, roster(),
    r.releaseAuditContext);
  assert.equal(v.valid, true, v.error);
  assert.ok(v.count >= 18); assert.equal(v.released, 8);
});

test('bundle tamper suite: flip/drop/strip/context/roster/expected invalid', () => {
  const r = distinguishing();
  const b = JSON.parse(JSON.stringify(r.releaseAuditBundle));
  const clone = () => JSON.parse(JSON.stringify(b));
  const flipped = clone();
  flipped.records[0].decision = flipped.records[0].decision === 'released'
    ? 'cap-blocked' : 'released';
  assert.equal(verifyReleaseAuditBundle(flipped, roster()).valid, false);
  const dropped = clone(); dropped.records = dropped.records.slice(0, -1);
  assert.equal(verifyReleaseAuditBundle(dropped, roster()).valid, false);
  const stripped = clone(); stripped.signatures = stripped.signatures.slice(0, 17);
  const sv = verifyReleaseAuditBundle(stripped, roster());
  assert.equal(sv.valid, false); assert.equal(sv.error, 'head-quorum');
  const ctxMutated = clone(); ctxMutated.context.k = 17;
  assert.equal(verifyReleaseAuditBundle(ctxMutated, roster()).valid, false);
  assert.equal(verifyReleaseAuditBundle(clone(),
    roster().slice(0, 30)).valid, false);
  assert.equal(verifyReleaseAuditBundle(clone(), roster(),
    { ...r.releaseAuditContext, k: 17 }).valid, false);
  assert.equal(verifyReleaseAuditBundle(null, roster()).valid, false);
});

test('bundle off by default: bundle null, releases unchanged', () => {
  const on = distinguishing();
  const off = distinguishing({ recoveryReleaseAuditBundle: false,
    recoveryReleaseAuditContextBind: false,
    recoveryReleaseAuditVerifiedAttest: false,
    recoveryReleaseAuditQuorumSign: false,
    recoveryReleaseAuditChain: false, recoveryReleaseAudit: false });
  assert.equal(off.releaseAuditBundle, null);
  assert.equal(off.recoveryReleased, on.recoveryReleased);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: offline audit bundle at 31/18', () => {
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
  let quorum = 0, bundleValid = 0, trials = 0, refusals = 0, bytes = 0;
  const check = (r) => { trials++;
    const rt = JSON.parse(JSON.stringify(r.releaseAuditBundle));
    bytes += JSON.stringify(rt).length;
    const v = verifyReleaseAuditBundle(rt, roster(), r.releaseAuditContext);
    if (v.valid && v.released === r.recoveryReleased) bundleValid++;
    refusals += r.releaseAuditAttestRefusals; }; const SINGLE = 80;
  for (let t = 0; t < SINGLE; t++) {
    const { r } = trial(false, trialSpec(false, 20280505 + t * 7919)); check(r);
    if (r.certificates[0].honestCosignatures >= 18) quorum++;
  }
  let conflict = 0, det = 0, released = 0; const SPLIT = 240;
  for (let t = 0; t < SPLIT; t++) {
    const { r, detection } = trial(true, trialSpec(true, 20280606 + t * 104729));
    if (r.certificates.every((c) => c.quorum)) conflict++;
    det += detection; released += r.recoveryReleased; check(r);
  }
  const result = { quorum: quorum / SINGLE, conflict: conflict / SPLIT,
    meanDetection: det / SPLIT, meanReleasedSplit: released / SPLIT,
    bundleValidRate: bundleValid / trials, refusals,
    meanBundleBytes: Math.round(bytes / trials) };
  console.log('witness-release-audit-bundle 31/18', JSON.stringify(result));
  assert.ok(result.quorum >= 0.90, `quorum ${result.quorum}`);
  assert.ok(result.conflict < 0.01, `conflict ${result.conflict}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
  assert.equal(bundleValid, trials);
  assert.equal(refusals, 0);
});
