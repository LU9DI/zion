import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditBundle, createReleaseAuditAttester }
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

const nonceFor = (i) => i.toString(16).padStart(32, '0');
const epochExtra = (epoch, extra = {}) => ({
  recoveryReleaseAuditEpochNonce: true, releaseAuditEpoch: epoch,
  releaseAuditNonce: nonceFor(epoch), ...extra });
const bundleOf = (r) => JSON.parse(JSON.stringify(r.releaseAuditBundle));
// One attester per honest witness (first 21 keypairs), reused across runs.
const honestAttesters = () => new Map(
  mkNodes(Array.from({ length: 21 }, () => ({})))
    .map((n) => [n.id, createReleaseAuditAttester(n.cosigner)]));

test('distinguishing: epoch7 valid, stale epoch6 honest signatures withheld', () => {
  const attesters = honestAttesters();
  const r7 = distinguishing(epochExtra(7, { releaseAuditAttesters: attesters }));
  assert.equal(r7.recoveryReleased, 8);
  assert.equal(r7.releaseAuditAttestRefusals, 0);
  assert.equal(verifyReleaseAuditBundle(bundleOf(r7), roster()).valid, true);
  const r6 = distinguishing(epochExtra(6, { releaseAuditAttesters: attesters }));
  assert.equal(r6.releaseAuditAttestRefusals, 21);
  assert.equal(r6.releaseAuditHeadSignatures.length, 10);
  const v6 = verifyReleaseAuditBundle(bundleOf(r6), roster());
  assert.equal(v6.valid, false); assert.equal(v6.error, 'head-quorum');
  const r8 = distinguishing(epochExtra(8, { releaseAuditAttesters: attesters }));
  assert.equal(r8.releaseAuditAttestRefusals, 0);
  assert.equal(verifyReleaseAuditBundle(bundleOf(r8), roster()).valid, true);
});

test('unit attester: idempotent, equivocation/stale/unbound refused', () => {
  const node = mkNodes([{}])[0];
  const attester = createReleaseAuditAttester(node.cosigner);
  const r7 = distinguishing(epochExtra(7));
  const args = { records: r7.releaseAudit, head: r7.releaseAuditHead,
    context: r7.releaseAuditContext };
  assert.ok(attester.attest(args));
  assert.ok(attester.attest(args)); // idempotent same head
  // different head under same epoch+nonce: different unavailable pool
  const other = run(
    mkNodes(Array.from({ length: 31 }, (_, i) =>
      ({ malicious: i >= 21, echoWire: i >= 21, withholdCosign: i >= 21 }))),
    Array.from({ length: 31 }, () => cp('fork-a')),
    Array.from({ length: 4 }, (_, i) => i),
    { recoveryEscalateUntilNovelWire: false, ...epochExtra(7) });
  assert.notEqual(other.releaseAuditHead.hash, r7.releaseAuditHead.hash);
  assert.equal(attester.attest({ records: other.releaseAudit,
    head: other.releaseAuditHead, context: other.releaseAuditContext }), null);
  const r6 = distinguishing(epochExtra(6));
  assert.equal(attester.attest({ records: r6.releaseAudit,
    head: r6.releaseAuditHead, context: r6.releaseAuditContext }), null);
  const legacy = distinguishing();
  assert.equal(attester.attest({ records: legacy.releaseAudit,
    head: legacy.releaseAuditHead, context: legacy.releaseAuditContext }),
    null);
  const lax = createReleaseAuditAttester(node.cosigner,
    { requireEpochNonce: false });
  assert.ok(lax.attest({ records: legacy.releaseAudit,
    head: legacy.releaseAuditHead, context: legacy.releaseAuditContext }));
  assert.deepEqual(attester.snapshot(), { epoch: 7, attested: 1 });
});

test('no attesters: releases and bundle unchanged', () => {
  const plain = distinguishing(epochExtra(7));
  const withAtt = distinguishing(epochExtra(7,
    { releaseAuditAttesters: honestAttesters() }));
  assert.equal(withAtt.recoveryReleased, plain.recoveryReleased);
  assert.equal(verifyReleaseAuditBundle(bundleOf(plain), roster()).valid, true);
  assert.throws(() => distinguishing(epochExtra(7,
    { releaseAuditAttesters: {} })));
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: anti-rollback attester sequences at 31/18', () => {
  const a = cp('fork-a'), b = cp('fork-b');
  const specFor = (t) => {
    let s = (20281010 + t * 7919) >>> 0 || 1;
    const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
    const specs = Array.from({ length: 31 }, () => {
      const malicious = rand() < 0.25;
      return { malicious, echoWire: malicious, withholdCosign: malicious }; });
    return { specs,
      partitionIndices: specs.flatMap((_, i) => (rand() < 0.5 ? [i] : [])),
      unavailableIndices: specs.flatMap((sp, i) =>
        !sp.malicious && rand() < 0.30 ? [i] : []),
      healChurnIndices: specs.flatMap((sp, i) =>
        !sp.malicious && rand() < 0.40 ? [i] : []),
      seed: Math.floor(rand() * 2 ** 31) };
  };
  const trial = (spec, epoch, attesters) => {
    const nodes = mkNodes(spec.specs);
    return runExperimentalWitnessGossip({ nodes,
      views: spec.specs.map(() => a), checkpoints: [a, b],
      operatorKeyPair: operator, fanout: 2, rounds: 6, seed: spec.seed,
      config, acknowledgeExperimental: true,
      unavailableIndices: spec.unavailableIndices,
      recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
      recoveryRounds: 2, recoveryRequireCorroboration: true,
      recoveryCorroborationMinPeers: 11,
      recoveryEscalateUntilCorroborated: true, ...RELEASE,
      ...epochExtra(epoch, { releaseAuditAttesters: attesters }),
      recoveryRetryAfterRejoin: true,
      partitionIndices: spec.partitionIndices,
      healBeforeDecision: true, healFanout: 4, healBlindPeers: true,
      healDispersedPeers: true, healDispersedRotation: true,
      healChurnIndices: spec.healChurnIndices,
      rejoinSyncBeforeDecision: true });
  };
  let valid7 = 0, staleBlocked = 0, valid8 = 0, quorum = 0;
  let staleRefusals = 0; const T = 20;
  for (let t = 0; t < T; t++) {
    const spec = specFor(t);
    // attesters for every witness; malicious nodes simply never use
    // theirs in-model only if listed -- list honest ones only, as an
    // honest witness would run its own attester.
    const attesters = new Map(mkNodes(spec.specs)
      .filter((n) => !n.malicious)
      .map((n) => [n.id, createReleaseAuditAttester(n.cosigner)]));
    const r7 = trial(spec, 7, attesters);
    if (verifyReleaseAuditBundle(bundleOf(r7), roster()).valid) valid7++;
    if (r7.certificates[0].honestCosignatures >= 18) quorum++;
    const r6 = trial(spec, 6, attesters);
    const v6 = verifyReleaseAuditBundle(bundleOf(r6), roster());
    if (!v6.valid && v6.error === 'head-quorum' &&
        r6.releaseAuditAttestRefusals > 0) staleBlocked++;
    staleRefusals += r6.releaseAuditAttestRefusals;
    const r8 = trial(spec, 8, attesters);
    if (verifyReleaseAuditBundle(bundleOf(r8), roster()).valid) valid8++;
  }
  const result = { valid7, staleBlocked, valid8, quorum: quorum / T,
    meanStaleRefusals: staleRefusals / T };
  console.log('witness-release-audit-attester 31/18', JSON.stringify(result));
  assert.equal(valid7, T); assert.equal(staleBlocked, T);
  assert.equal(valid8, T); assert.ok(quorum / T >= 0.90);
});
