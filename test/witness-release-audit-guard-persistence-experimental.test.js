import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  createReleaseAuditFreshnessGuard }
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

const json = (x) => JSON.parse(JSON.stringify(x));
const epochBundle = (epoch) => bundleOf(distinguishing(epochExtra(epoch)));

test('controls: export/restore survives restart, snapshot preserved', () => {
  const g = createReleaseAuditFreshnessGuard();
  const b7 = epochBundle(7);
  assert.equal(g.verify(b7, roster()).fresh, true);
  const restored = createReleaseAuditFreshnessGuard(
    { state: json(g.exportState()) });
  assert.deepEqual(restored.snapshot(), g.snapshot());
  const replay = restored.verify(b7, roster());
  assert.equal(replay.valid, false); assert.equal(replay.error, 'replay-nonce');
  const stale = restored.verify(epochBundle(6), roster());
  assert.equal(stale.valid, false); assert.equal(stale.error, 'stale-epoch');
  assert.equal(restored.verify(epochBundle(8), roster()).fresh, true);
  // empty state round-trips
  const empty = createReleaseAuditFreshnessGuard(
    { state: json(createReleaseAuditFreshnessGuard().exportState()) });
  assert.deepEqual(empty.snapshot(), []);
  assert.equal(empty.verify(b7, roster()).fresh, true);
});

test('controls: malformed state throws fail-closed, never starts fresh', () => {
  const g = createReleaseAuditFreshnessGuard();
  g.verify(epochBundle(7), roster());
  const good = json(g.exportState());
  const bad = (mut, opts = {}) => {
    const s = json(good); mut(s);
    assert.throws(() => createReleaseAuditFreshnessGuard(
      { state: s, ...opts }), /invalid freshness guard state/);
  };
  bad((s) => { s.v = 2; });
  bad((s) => { s.kind = 'other'; });
  bad((s) => { s.operators = {}; });
  bad((s) => { s.operators.push(s.operators[0]); }); // duplicate operator
  bad((s) => { s.operators[0].nonces.push(s.operators[0].nonces[0]); });
  bad((s) => { s.operators[0].nonces = ['zz']; });
  bad((s) => { s.operators[0].epoch = -1; });
  bad((s) => { s.operators[0].nonces = []; });
});

test('controls: over-cap state throws', () => {
  const nonce = (i) => i.toString(16).padStart(32, '0');
  const state = { v: 1, kind: 'zion-release-audit-freshness-guard',
    operators: [{ operator: 'op-a', epoch: 1, nonces: [nonce(1), nonce(2)] },
      { operator: 'op-b', epoch: 1, nonces: [nonce(3)] }] };
  assert.throws(() => createReleaseAuditFreshnessGuard(
    { state, maxOperators: 1 }), /invalid freshness guard state/);
  assert.throws(() => createReleaseAuditFreshnessGuard(
    { state, maxNoncesPerEpoch: 1 }), /invalid freshness guard state/);
  assert.ok(createReleaseAuditFreshnessGuard({ state }));
});

test('controls: signed state requires signer, tamper throws', () => {
  const signer = generateKeyPairSync('ed25519');
  const g = createReleaseAuditFreshnessGuard({ stateSigner: signer });
  const b7 = epochBundle(7);
  assert.equal(g.verify(b7, roster()).fresh, true);
  const signed = json(g.exportState());
  assert.ok(signed.signature && signed.signer);
  const restored = createReleaseAuditFreshnessGuard(
    { state: signed, stateSigner: signer });
  assert.equal(restored.verify(b7, roster()).error, 'replay-nonce');
  const tampered = json(signed); tampered.operators[0].epoch = 0;
  assert.throws(() => createReleaseAuditFreshnessGuard(
    { state: tampered, stateSigner: signer }),
    /invalid freshness guard state/);
  // unsigned state rejected when signer configured
  const unsigned = json(createReleaseAuditFreshnessGuard().exportState());
  assert.throws(() => createReleaseAuditFreshnessGuard(
    { state: unsigned, stateSigner: signer }),
    /invalid freshness guard state/);
  // signed state rejected without signer
  assert.throws(() => createReleaseAuditFreshnessGuard({ state: signed }),
    /invalid freshness guard state/);
  // wrong signer rejected
  assert.throws(() => createReleaseAuditFreshnessGuard(
    { state: signed, stateSigner: generateKeyPairSync('ed25519') }),
    /invalid freshness guard state/);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: guard restart persistence at 31/18', () => {
  const a = cp('fork-a'), b = cp('fork-b');
  const specFor = (t) => {
    let s = (20281111 + t * 104729) >>> 0 || 1;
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
  const trialBundle = (spec, epoch) => bundleOf(
    runExperimentalWitnessGossip({ nodes: mkNodes(spec.specs),
      views: spec.specs.map(() => a), checkpoints: [a, b],
      operatorKeyPair: operator, fanout: 2, rounds: 6, seed: spec.seed,
      config, acknowledgeExperimental: true,
      unavailableIndices: spec.unavailableIndices,
      recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
      recoveryRounds: 2, recoveryRequireCorroboration: true,
      recoveryCorroborationMinPeers: 11,
      recoveryEscalateUntilCorroborated: true, ...RELEASE,
      ...epochExtra(epoch),
      recoveryRetryAfterRejoin: true,
      partitionIndices: spec.partitionIndices,
      healBeforeDecision: true, healFanout: 4, healBlindPeers: true,
      healDispersedPeers: true, healDispersedRotation: true,
      healChurnIndices: spec.healChurnIndices,
      rejoinSyncBeforeDecision: true }));
  let fresh7 = 0, replayBlocked = 0, staleBlocked = 0, fresh8 = 0;
  const T = 20;
  for (let t = 0; t < T; t++) {
    const spec = specFor(t);
    const b7 = trialBundle(spec, 7), b6 = trialBundle(spec, 6);
    const b8 = trialBundle(spec, 8);
    const g = createReleaseAuditFreshnessGuard();
    if (g.verify(b7, roster()).fresh) fresh7++;
    const restored = createReleaseAuditFreshnessGuard(
      { state: json(g.exportState()) }); // simulated restart
    if (restored.verify(b7, roster()).error === 'replay-nonce')
      replayBlocked++;
    if (restored.verify(b6, roster()).error === 'stale-epoch') staleBlocked++;
    if (restored.verify(b8, roster()).fresh) fresh8++;
  }
  const result = { fresh7, replayBlocked, staleBlocked, fresh8 };
  console.log('witness-release-audit-guard-persistence 31/18',
    JSON.stringify(result));
  assert.equal(fresh7, T); assert.equal(replayBlocked, T);
  assert.equal(staleBlocked, T); assert.equal(fresh8, T);
});
