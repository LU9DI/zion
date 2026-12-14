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

const json = (x) => JSON.parse(JSON.stringify(x));
// Simulated witness restart: export every attester, restore into new ones.
const restart = (attesters) => new Map(mkNodes(
  Array.from({ length: 31 }, () => ({})))
  .filter((n) => attesters.has(n.id))
  .map((n) => [n.id, createReleaseAuditAttester(n.cosigner,
    { state: json(attesters.get(n.id).exportState()) })]));

test('controls: distinguishing epoch7, restart, stale6 withheld, epoch8', () => {
  let attesters = honestAttesters();
  const r7 = distinguishing(epochExtra(7, { releaseAuditAttesters: attesters }));
  assert.equal(r7.releaseAuditAttestRefusals, 0);
  assert.equal(verifyReleaseAuditBundle(bundleOf(r7), roster()).valid, true);
  attesters = restart(attesters);
  const r6 = distinguishing(epochExtra(6, { releaseAuditAttesters: attesters }));
  assert.equal(r6.releaseAuditAttestRefusals, 21);
  assert.equal(r6.releaseAuditHeadSignatures.length, 10);
  const v6 = verifyReleaseAuditBundle(bundleOf(r6), roster());
  assert.equal(v6.valid, false); assert.equal(v6.error, 'head-quorum');
  const r8 = distinguishing(epochExtra(8, { releaseAuditAttesters: attesters }));
  assert.equal(r8.releaseAuditAttestRefusals, 0);
  assert.equal(verifyReleaseAuditBundle(bundleOf(r8), roster()).valid, true);
});

test('controls: unit restore refuses equivocation/stale, idempotent', () => {
  const node = mkNodes([{}])[0];
  const attester = createReleaseAuditAttester(node.cosigner);
  const r7 = distinguishing(epochExtra(7));
  const args = { records: r7.releaseAudit, head: r7.releaseAuditHead,
    context: r7.releaseAuditContext };
  assert.ok(attester.attest(args));
  const restored = createReleaseAuditAttester(node.cosigner,
    { state: json(attester.exportState()) });
  assert.deepEqual(restored.snapshot(), { epoch: 7, attested: 1 });
  assert.ok(restored.attest(args)); // idempotent same head
  const other = run(
    mkNodes(Array.from({ length: 31 }, (_, i) =>
      ({ malicious: i >= 21, echoWire: i >= 21, withholdCosign: i >= 21 }))),
    Array.from({ length: 31 }, () => cp('fork-a')),
    Array.from({ length: 4 }, (_, i) => i),
    { recoveryEscalateUntilNovelWire: false, ...epochExtra(7) });
  assert.equal(restored.attest({ records: other.releaseAudit,
    head: other.releaseAuditHead, context: other.releaseAuditContext }), null);
  const r6 = distinguishing(epochExtra(6));
  assert.equal(restored.attest({ records: r6.releaseAudit,
    head: r6.releaseAuditHead, context: r6.releaseAuditContext }), null);
  // empty state round-trips
  const empty = createReleaseAuditAttester(node.cosigner,
    { state: json(createReleaseAuditAttester(node.cosigner).exportState()) });
  assert.deepEqual(empty.snapshot(), { epoch: null, attested: 0 });
  assert.ok(empty.attest(args));
});

test('controls: tampered/foreign/malformed state throws fail-closed', () => {
  const node = mkNodes([{}])[0];
  const attester = createReleaseAuditAttester(node.cosigner);
  const r7 = distinguishing(epochExtra(7));
  attester.attest({ records: r7.releaseAudit, head: r7.releaseAuditHead,
    context: r7.releaseAuditContext });
  const good = json(attester.exportState());
  const bad = (mut, opts = {}) => {
    const s = json(good); mut(s);
    assert.throws(() => createReleaseAuditAttester(node.cosigner,
      { state: s, ...opts }), /invalid release audit attester state/);
  };
  bad((s) => { s.epoch = 0; }); // tamper breaks signature
  bad((s) => { s.heads[0][1] = '0'.repeat(64); });
  bad((s) => { s.v = 2; });
  bad((s) => { s.kind = 'other'; });
  bad((s) => { s.heads[0][0] = 'zz'; });
  bad((s) => { s.heads[0][1] = 'xyz'; });
  bad((s) => { s.heads.push(s.heads[0]); }); // duplicate nonce
  bad((s) => { s.epoch = null; }); // epoch null with heads
  // foreign witness: another cosigner cannot restore this state
  const otherNode = mkNodes([{}, {}])[1];
  assert.throws(() => createReleaseAuditAttester(otherNode.cosigner,
    { state: good }), /invalid release audit attester state/);
  // over-cap: two heads, cap 1 (signature valid, cap still enforced)
  const nonce = (i) => i.toString(16).padStart(32, '0');
  const two = createReleaseAuditAttester(node.cosigner);
  two.attest({ records: r7.releaseAudit, head: r7.releaseAuditHead,
    context: r7.releaseAuditContext });
  const r7b = distinguishing({ recoveryReleaseAuditEpochNonce: true,
    releaseAuditEpoch: 7, releaseAuditNonce: nonce(99) });
  two.attest({ records: r7b.releaseAudit, head: r7b.releaseAuditHead,
    context: r7b.releaseAuditContext });
  assert.equal(two.snapshot().attested, 2);
  assert.throws(() => createReleaseAuditAttester(node.cosigner,
    { state: json(two.exportState()), maxHeadsPerEpoch: 1 }),
    /invalid release audit attester state/);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: attester restart persistence at 31/18', () => {
  const a = cp('fork-a'), b = cp('fork-b');
  const specFor = (t) => {
    let s = (20281212 + t * 15485863) >>> 0 || 1;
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
  const trial = (spec, epoch, attesters) => runExperimentalWitnessGossip({
    nodes: mkNodes(spec.specs), views: spec.specs.map(() => a),
    checkpoints: [a, b], operatorKeyPair: operator, fanout: 2, rounds: 6,
    seed: spec.seed, config, acknowledgeExperimental: true,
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
  let valid7 = 0, staleBlocked = 0, valid8 = 0, quorum = 0;
  let staleRefusals = 0; const T = 20;
  for (let t = 0; t < T; t++) {
    const spec = specFor(t);
    let attesters = new Map(mkNodes(spec.specs)
      .filter((n) => !n.malicious)
      .map((n) => [n.id, createReleaseAuditAttester(n.cosigner)]));
    const r7 = trial(spec, 7, attesters);
    if (verifyReleaseAuditBundle(bundleOf(r7), roster()).valid) valid7++;
    if (r7.certificates[0].honestCosignatures >= 18) quorum++;
    attesters = restart(attesters); // simulated witness restart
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
  console.log('witness-release-audit-attester-persistence 31/18',
    JSON.stringify(result));
  assert.equal(valid7, T); assert.equal(staleBlocked, T);
  assert.equal(valid8, T); assert.ok(quorum / T >= 0.90);
});
