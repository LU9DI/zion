import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditBundle, createReleaseAuditAttester,
  createReleaseAuditFreshnessGuard,
  createReleaseAuditEpochAnchorCheckpoint,
  verifyReleaseAuditEpochAnchorCheckpoint }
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
const epochBundle = (epoch, nonceIdx = epoch) => bundleOf(distinguishing(
  { recoveryReleaseAuditEpochNonce: true, releaseAuditEpoch: epoch,
    releaseAuditNonce: nonceFor(nonceIdx) }));

const anchor = generateKeyPairSync('ed25519');
const operatorId = () => epochBundle(7).context.operator;
const floorFor = (subject, epoch, count) =>
  createReleaseAuditEpochAnchorCheckpoint(
    { signer: anchor, subject, epoch, count });
const anchoredGuard = (epoch, count, extra = {}) =>
  createReleaseAuditFreshnessGuard({ anchorPublicKey: anchor.publicKey,
    anchorCheckpoints: [floorFor(operatorId(), epoch, count)], ...extra });

test('controls: cold guard anchor floor rejects stale, accepts at floor', () => {
  const g = anchoredGuard(8, 1);
  assert.equal(g.verify(epochBundle(7), roster()).error, 'stale-epoch');
  const b8 = epochBundle(8);
  assert.equal(g.verify(b8, roster()).fresh, true);
  assert.equal(g.verify(b8, roster()).error, 'replay-nonce');
  // defaults unchanged: no anchor, cold epoch 7 is fresh
  assert.equal(createReleaseAuditFreshnessGuard()
    .verify(epochBundle(7), roster()).fresh, true);
  // restored below floor throws; at floor restores; absent subject throws
  const old = createReleaseAuditFreshnessGuard();
  old.verify(epochBundle(7), roster());
  assert.throws(() => anchoredGuard(8, 1,
    { state: json(old.exportState()) }), /epoch anchor checkpoint/);
  const cur = createReleaseAuditFreshnessGuard();
  cur.verify(epochBundle(8), roster());
  const restored = anchoredGuard(8, 1, { state: json(cur.exportState()) });
  assert.equal(restored.verify(epochBundle(8), roster()).error,
    'replay-nonce');
  assert.throws(() => anchoredGuard(8, 1, { state: { v: 1,
    kind: 'zion-release-audit-freshness-guard', operators: [] } }),
    /epoch anchor checkpoint/);
  // import below floor into cold anchored guard throws atomically
  const cold = anchoredGuard(8, 1);
  assert.throws(() => cold.importState(json(old.exportState())),
    /epoch anchor checkpoint/);
  assert.deepEqual(cold.snapshot(), []);
});

test('controls: cold attester anchor floor refuses stale, signs at floor', () => {
  const node = mkNodes([{}])[0];
  const argsOf = (r) => ({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext });
  const r7 = distinguishing(epochExtra(7));
  const r8 = distinguishing(epochExtra(8));
  const witnessId = createReleaseAuditAttester(node.cosigner)
    .exportState().witness;
  const floor = floorFor(witnessId, 8, 1);
  assert.equal(verifyReleaseAuditEpochAnchorCheckpoint(floor,
    anchor.publicKey), true);
  const cold = createReleaseAuditAttester(node.cosigner,
    { anchorPublicKey: anchor.publicKey, anchorCheckpoint: floor });
  assert.equal(cold.attest(argsOf(r7)), null);
  assert.ok(cold.attest(argsOf(r8)));
  // restored signed epoch-7 state + floor 8 throws (rollback detected)
  const old = createReleaseAuditAttester(node.cosigner);
  assert.ok(old.attest(argsOf(r7)));
  assert.throws(() => createReleaseAuditAttester(node.cosigner,
    { state: json(old.exportState()), anchorPublicKey: anchor.publicKey,
      anchorCheckpoint: floor }), /epoch anchor checkpoint/);
  // subject mismatch / tampered / wrong anchor key throw
  assert.throws(() => createReleaseAuditAttester(node.cosigner,
    { anchorPublicKey: anchor.publicKey,
      anchorCheckpoint: floorFor('someone-else', 8, 1) }),
    /epoch anchor checkpoint/);
  const tampered = json(floor); tampered.epoch = 0;
  assert.equal(verifyReleaseAuditEpochAnchorCheckpoint(tampered,
    anchor.publicKey), false);
  assert.throws(() => createReleaseAuditAttester(node.cosigner,
    { anchorPublicKey: anchor.publicKey, anchorCheckpoint: tampered }),
    /epoch anchor checkpoint/);
  const otherAnchor = generateKeyPairSync('ed25519');
  assert.throws(() => createReleaseAuditFreshnessGuard(
    { anchorPublicKey: otherAnchor.publicKey,
      anchorCheckpoints: [floorFor(operatorId(), 8, 1)] }),
    /epoch anchor checkpoint/);
  // duplicate subject checkpoints throw
  assert.throws(() => createReleaseAuditFreshnessGuard(
    { anchorPublicKey: anchor.publicKey,
      anchorCheckpoints: [floorFor(operatorId(), 8, 1),
        floorFor(operatorId(), 9, 1)] }), /epoch anchor checkpoint/);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized anchor floor invariant 200 trials', () => {
  const nonce = (i) => i.toString(16).padStart(32, '0');
  let s = 20281414 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 200;
  for (let t = 0; t < T; t++) {
    const floorEpoch = Math.floor(rand() * 10);
    const floorCount = 1 + Math.floor(rand() * 4);
    const epoch = Math.floor(rand() * 12);
    const count = 1 + Math.floor(rand() * 5);
    const state = { v: 1, kind: 'zion-release-audit-freshness-guard',
      operators: [{ operator: 'op', epoch,
        nonces: Array.from({ length: count }, (_, i) => nonce(i + 1)) }] };
    const expectOk = epoch > floorEpoch ||
      (epoch === floorEpoch && count >= floorCount);
    let restored = true;
    try {
      createReleaseAuditFreshnessGuard({ state: json(state),
        anchorPublicKey: anchor.publicKey,
        anchorCheckpoints: [floorFor('op', floorEpoch, floorCount)] });
    } catch { restored = false; }
    if (restored === expectOk) ok++;
  }
  console.log('witness-release-audit-epoch-anchor',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
