import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditBundle, createReleaseAuditFreshnessGuard }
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
const epochRun = (epoch, nonceIdx = epoch) => distinguishing({
  recoveryReleaseAuditEpochNonce: true, releaseAuditEpoch: epoch,
  releaseAuditNonce: nonceFor(nonceIdx) });
const bundleOf = (r) => JSON.parse(JSON.stringify(r.releaseAuditBundle));

test('guard: fresh accepted, replay/stale rejected, epoch advance resets', () => {
  const g = createReleaseAuditFreshnessGuard();
  const b7 = bundleOf(epochRun(7));
  const v = g.verify(b7, roster());
  assert.equal(v.valid, true, v.error); assert.equal(v.fresh, true);
  assert.equal(v.epoch, 7); assert.equal(v.released, 8);
  const replay = g.verify(b7, roster());
  assert.equal(replay.valid, false); assert.equal(replay.error, 'replay-nonce');
  const stale = g.verify(bundleOf(epochRun(6)), roster());
  assert.equal(stale.valid, false); assert.equal(stale.error, 'stale-epoch');
  // same nonce at a newer epoch is a new window: accepted
  const b8 = bundleOf(epochRun(8, 7));
  assert.equal(g.verify(b8, roster()).valid, true);
  // now epoch 7 is stale even with a fresh nonce
  const late = g.verify(bundleOf(epochRun(7, 99)), roster());
  assert.equal(late.error, 'stale-epoch');
  assert.deepEqual(g.snapshot().map(({ epoch, nonces }) => ({ epoch, nonces })),
    [{ epoch: 8, nonces: 1 }]);
});

test('guard: tampered future bundle does not advance state; unbound rejected', () => {
  const g = createReleaseAuditFreshnessGuard();
  assert.equal(g.verify(bundleOf(epochRun(7)), roster()).valid, true);
  const tampered = bundleOf(epochRun(99));
  tampered.records[0].decision = tampered.records[0].decision === 'released'
    ? 'cap-blocked' : 'released';
  assert.equal(g.verify(tampered, roster()).valid, false);
  // genuine epoch 8 still accepted: state was not poisoned to 99
  assert.equal(g.verify(bundleOf(epochRun(8)), roster()).valid, true);
  const unbound = bundleOf(distinguishing());
  const u = createReleaseAuditFreshnessGuard().verify(unbound, roster());
  assert.equal(u.valid, false); assert.equal(u.error, 'epoch-nonce-required');
});

test('guard: nonce window and operator cap fail closed', () => {
  const g = createReleaseAuditFreshnessGuard({ maxNoncesPerEpoch: 2 });
  assert.equal(g.verify(bundleOf(epochRun(7, 1)), roster()).valid, true);
  assert.equal(g.verify(bundleOf(epochRun(7, 2)), roster()).valid, true);
  const full = g.verify(bundleOf(epochRun(7, 3)), roster());
  assert.equal(full.valid, false); assert.equal(full.error, 'nonce-window-full');
  assert.equal(g.verify(bundleOf(epochRun(8, 3)), roster()).valid, true);
  assert.throws(() => createReleaseAuditFreshnessGuard({ maxNoncesPerEpoch: 0 }));
  assert.throws(() => createReleaseAuditFreshnessGuard({ maxOperators: 0 }));
});

test('guard: operator cap rejects second operator', () => {
  const operator2 = generateKeyPairSync('ed25519');
  const nodes = Array.from({ length: 31 }, (_, i) =>
    new ExperimentalWitnessNode({
      cosigner: new WitnessCosigner(keypairs[i]),
      operatorPublicKey: operator2.publicKey,
      malicious: i >= 21, echoWire: i >= 21, withholdCosign: i >= 21 }));
  const r2 = runExperimentalWitnessGossip({ nodes,
    views: Array.from({ length: 31 }, () => cp('fork-a')),
    checkpoints: [cp('fork-a'), cp('fork-b')],
    operatorKeyPair: operator2, fanout: 0, rounds: 0, seed: 5, config,
    acknowledgeExperimental: true,
    unavailableIndices: Array.from({ length: 8 }, (_, i) => i),
    recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
    recoveryRounds: 2, recoveryRequireCorroboration: true,
    recoveryCorroborationMinPeers: 11,
    recoveryEscalateUntilCorroborated: true, ...RELEASE,
    recoveryEscalateUntilNovelWire: false,
    recoveryReleaseAuditEpochNonce: true, releaseAuditEpoch: 7,
    releaseAuditNonce: nonceFor(7) });
  const g = createReleaseAuditFreshnessGuard({ maxOperators: 1 });
  assert.equal(g.verify(bundleOf(epochRun(7)), roster()).valid, true);
  const second = g.verify(bundleOf(r2), roster());
  assert.equal(second.valid, false);
  assert.equal(second.error, 'operator-window-full');
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: freshness guard sequence at 31/18', () => {
  const a = cp('fork-a'), b = cp('fork-b');
  const trial = (t) => {
    let s = (20280909 + t * 7919) >>> 0 || 1;
    const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
    const specs = Array.from({ length: 31 }, () => {
      const malicious = rand() < 0.25;
      return { malicious, echoWire: malicious, withholdCosign: malicious }; });
    const partitionIndices = specs.flatMap((_, i) => (rand() < 0.5 ? [i] : []));
    const unavailableIndices = specs.flatMap((sp, i) =>
      !sp.malicious && rand() < 0.30 ? [i] : []);
    const healChurnIndices = specs.flatMap((sp, i) =>
      !sp.malicious && rand() < 0.40 ? [i] : []);
    const nodes = mkNodes(specs);
    return runExperimentalWitnessGossip({ nodes,
      views: specs.map(() => a), checkpoints: [a, b],
      operatorKeyPair: operator, fanout: 2, rounds: 6,
      seed: Math.floor(rand() * 2 ** 31),
      config, acknowledgeExperimental: true, unavailableIndices,
      recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
      recoveryRounds: 2, recoveryRequireCorroboration: true,
      recoveryCorroborationMinPeers: 11,
      recoveryEscalateUntilCorroborated: true, ...RELEASE,
      recoveryReleaseAuditEpochNonce: true,
      releaseAuditEpoch: 100 + t, releaseAuditNonce: nonceFor(100 + t),
      recoveryRetryAfterRejoin: true, partitionIndices,
      healBeforeDecision: true, healFanout: 4, healBlindPeers: true,
      healDispersedPeers: true, healDispersedRotation: true,
      healChurnIndices, rejoinSyncBeforeDecision: true });
  };
  const guard = createReleaseAuditFreshnessGuard();
  let fresh = 0, replayRejected = 0, staleRejected = 0, quorum = 0;
  let refusals = 0, prev = null; const T = 30;
  for (let t = 0; t < T; t++) {
    const r = trial(t);
    const bundle = bundleOf(r);
    if (guard.verify(bundle, roster()).valid) fresh++;
    const replay = guard.verify(bundle, roster());
    if (!replay.valid && replay.error === 'replay-nonce') replayRejected++;
    if (prev) {
      const stale = guard.verify(prev, roster());
      if (!stale.valid && stale.error === 'stale-epoch') staleRejected++;
    }
    prev = bundle;
    if (r.certificates[0].honestCosignatures >= 18) quorum++;
    refusals += r.releaseAuditAttestRefusals;
  }
  const result = { fresh, replayRejected, staleRejected,
    quorum: quorum / T, refusals, snapshot: guard.snapshot()
      .map(({ epoch, nonces }) => ({ epoch, nonces })) };
  console.log('witness-release-audit-freshness-guard 31/18', JSON.stringify(result));
  assert.equal(fresh, T); assert.equal(replayRejected, T);
  assert.equal(staleRejected, T - 1);
  assert.ok(quorum / T >= 0.90); assert.equal(refusals, 0);
});
