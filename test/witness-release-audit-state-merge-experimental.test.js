import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditBundle, createReleaseAuditAttester,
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
// One attester per honest witness (first 21 keypairs), reused across runs.
const honestAttesters = () => new Map(
  mkNodes(Array.from({ length: 21 }, () => ({})))
    .map((n) => [n.id, createReleaseAuditAttester(n.cosigner)]));

const json = (x) => JSON.parse(JSON.stringify(x));
const epochBundle = (epoch, nonceIdx = epoch) => bundleOf(distinguishing(
  { recoveryReleaseAuditEpochNonce: true, releaseAuditEpoch: epoch,
    releaseAuditNonce: nonceFor(nonceIdx) }));

test('controls: guard merge never rolls back, same-epoch unions', () => {
  const g = createReleaseAuditFreshnessGuard();
  const b8 = epochBundle(8);
  assert.equal(g.verify(b8, roster()).fresh, true);
  const older = createReleaseAuditFreshnessGuard();
  older.verify(epochBundle(7), roster());
  g.importState(json(older.exportState())); // old checkpoint: ignored
  assert.equal(g.verify(b8, roster()).error, 'replay-nonce');
  assert.equal(g.verify(epochBundle(7), roster()).error, 'stale-epoch');
  // same epoch, different nonce: union, both replays rejected
  const g1 = createReleaseAuditFreshnessGuard();
  const b7a = epochBundle(7, 71), b7b = epochBundle(7, 72);
  g1.verify(b7a, roster());
  const g2 = createReleaseAuditFreshnessGuard();
  g2.verify(b7b, roster());
  const snap = g1.importState(json(g2.exportState()));
  assert.deepEqual(snap, [{ operator: snap[0].operator, epoch: 7, nonces: 2 }]);
  assert.equal(g1.verify(b7a, roster()).error, 'replay-nonce');
  assert.equal(g1.verify(b7b, roster()).error, 'replay-nonce');
  // higher epoch import advances
  const g3 = createReleaseAuditFreshnessGuard();
  g3.verify(epochBundle(9), roster());
  g1.importState(json(g3.exportState()));
  assert.equal(g1.snapshot()[0].epoch, 9);
  assert.equal(g1.verify(b7a, roster()).error, 'stale-epoch');
  // tampered import throws, state unchanged
  const before = json(g1.exportState());
  const tampered = json(g3.exportState()); tampered.operators[0].epoch = -1;
  assert.throws(() => g1.importState(tampered),
    /invalid freshness guard state/);
  assert.deepEqual(json(g1.exportState()), before);
});

test('controls: guard over-cap merge throws atomically', () => {
  const nonce = (i) => i.toString(16).padStart(32, '0');
  const mk = (ops) => ({ v: 1,
    kind: 'zion-release-audit-freshness-guard', operators: ops });
  const g = createReleaseAuditFreshnessGuard(
    { maxNoncesPerEpoch: 2, maxOperators: 1,
      state: mk([{ operator: 'op', epoch: 5,
        nonces: [nonce(1), nonce(2)] }]) });
  const before = json(g.exportState());
  assert.throws(() => g.importState(mk([{ operator: 'op', epoch: 5,
    nonces: [nonce(3)] }])), /invalid freshness guard state/);
  assert.throws(() => g.importState(mk([{ operator: 'other', epoch: 5,
    nonces: [nonce(4)] }])), /invalid freshness guard state/);
  assert.deepEqual(json(g.exportState()), before);
});

test('controls: attester merge never rolls back, unions, conflict atomic', () => {
  const node = mkNodes([{}])[0];
  const argsOf = (r) => ({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext });
  const r7 = distinguishing(epochExtra(7));
  const r8 = distinguishing(epochExtra(8));
  const live = createReleaseAuditAttester(node.cosigner);
  assert.ok(live.attest(argsOf(r8)));
  const older = createReleaseAuditAttester(node.cosigner);
  assert.ok(older.attest(argsOf(r7)));
  live.importState(json(older.exportState())); // old snapshot: ignored
  assert.deepEqual(live.snapshot(), { epoch: 8, attested: 1 });
  assert.equal(live.attest(argsOf(r7)), null);
  // same epoch different nonce: union
  const r7b = distinguishing({ recoveryReleaseAuditEpochNonce: true,
    releaseAuditEpoch: 7, releaseAuditNonce: nonceFor(99) });
  const a1 = createReleaseAuditAttester(node.cosigner);
  assert.ok(a1.attest(argsOf(r7)));
  const a2 = createReleaseAuditAttester(node.cosigner);
  assert.ok(a2.attest(argsOf(r7b)));
  assert.deepEqual(a1.importState(json(a2.exportState())),
    { epoch: 7, attested: 2 });
  assert.ok(a1.attest(argsOf(r7))); // idempotent on merged head
  assert.ok(a1.attest(argsOf(r7b)));
  // conflicting head under merged nonce refused (equivocation)
  const other = run(
    mkNodes(Array.from({ length: 31 }, (_, i) =>
      ({ malicious: i >= 21, echoWire: i >= 21, withholdCosign: i >= 21 }))),
    Array.from({ length: 31 }, () => cp('fork-a')),
    Array.from({ length: 4 }, (_, i) => i),
    { recoveryEscalateUntilNovelWire: false, ...epochExtra(7) });
  assert.equal(a1.attest(argsOf(other)), null);
  // conflicting merge throws atomically: a3 attested other head, same nonce
  const a3 = createReleaseAuditAttester(node.cosigner);
  assert.ok(a3.attest(argsOf(other)));
  const before = json(a1.exportState());
  assert.throws(() => a1.importState(json(a3.exportState())),
    /invalid release audit attester state/);
  assert.deepEqual(json(a1.exportState()), before);
  // over-cap merge throws atomically
  const capped = createReleaseAuditAttester(node.cosigner,
    { maxHeadsPerEpoch: 1, state: json(older.exportState()) });
  const cappedBefore = json(capped.exportState());
  assert.throws(() => capped.importState(json(a2.exportState())),
    /invalid release audit attester state/);
  assert.deepEqual(json(capped.exportState()), cappedBefore);
  // tampered import throws
  const tampered = json(a2.exportState()); tampered.epoch = 0;
  assert.throws(() => a1.importState(tampered),
    /invalid release audit attester state/);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized guard merge invariant 200 trials', () => {
  const nonce = (i) => i.toString(16).padStart(32, '0');
  let s = 20281313 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  const stateFor = () => {
    const ops = [];
    for (const op of ['op-a', 'op-b']) {
      if (rand() < 0.2) continue;
      const count = 1 + Math.floor(rand() * 4);
      const nonces = [...new Set(Array.from({ length: count },
        () => nonce(1 + Math.floor(rand() * 8))))];
      ops.push({ operator: op, epoch: Math.floor(rand() * 6), nonces });
    }
    return { v: 1, kind: 'zion-release-audit-freshness-guard',
      operators: ops };
  };
  let ok = 0; const T = 200;
  for (let t = 0; t < T; t++) {
    const s1 = stateFor(), s2 = stateFor();
    const g = createReleaseAuditFreshnessGuard({ state: json(s1) });
    g.importState(json(s2));
    const merged = new Map(g.exportState().operators
      .map((o) => [o.operator, o]));
    const byOp = (st) => new Map(st.operators.map((o) => [o.operator, o]));
    const m1 = byOp(s1), m2 = byOp(s2);
    let good = true;
    for (const op of ['op-a', 'op-b']) {
      const x = m1.get(op), y = m2.get(op), z = merged.get(op);
      if (!x && !y) { if (z) good = false; continue; }
      const hi = !x ? y : !y ? x : (x.epoch >= y.epoch ? x : y);
      const expectNonces = x && y && x.epoch === y.epoch
        ? [...new Set([...x.nonces, ...y.nonces])].sort()
        : [...hi.nonces].sort();
      if (!z || z.epoch !== hi.epoch ||
          JSON.stringify([...z.nonces].sort()) !==
            JSON.stringify(expectNonces)) good = false;
    }
    if (good) ok++;
  }
  console.log('witness-release-audit-state-merge',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
