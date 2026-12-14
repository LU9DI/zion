import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip,
  verifyReleaseAuditBundle, createReleaseAuditAttester,
  createReleaseAuditFreshnessGuard,
  createReleaseAuditEpochAnchorCheckpoint }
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

import { createReleaseAuditStateFileStore,
  openReleaseAuditFreshnessGuardFile, openReleaseAuditAttesterFile }
  from '../src/witness-release-audit-state-file-experimental.js';

const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-rollback-'));
// Store whose save fails while `fail` is set; load returns `initial`.
const flaky = (initial = null) => {
  const box = { fail: true, saved: null };
  return { box, store: { load: () => initial,
    save: (state) => { if (box.fail) throw new Error('disk full');
      box.saved = json(state); } } };
};

test('controls: guard persist failure rolls back, retry fresh', () => {
  const { box, store } = flaky();
  const g = openReleaseAuditFreshnessGuardFile({ store });
  const bundle = epochBundle(7);
  const r = g.verify(bundle, roster());
  assert.equal(r.fresh, false);
  assert.equal(r.error, 'state-persist-failed');
  assert.deepEqual(g.snapshot(), []);
  box.fail = false; // disk recovers: same bundle must not be replay
  assert.equal(g.verify(bundle, roster()).fresh, true);
  assert.equal(g.verify(bundle, roster()).error, 'replay-nonce');
  assert.deepEqual(box.saved.operators.map((o) => o.epoch), [7]);
});

test('controls: attester persist failure rolls back, retry signs', () => {
  const node = mkNodes([{}])[0];
  const argsOf = (r) => ({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext });
  const r7 = distinguishing(epochExtra(7));
  const r8 = distinguishing(epochExtra(8));
  const { box, store } = flaky();
  const a = openReleaseAuditAttesterFile({ store, cosigner: node.cosigner });
  assert.equal(a.attest(argsOf(r8)), null);
  assert.deepEqual(a.snapshot(), { epoch: null, attested: 0 });
  box.fail = false;
  assert.ok(a.attest(argsOf(r8)));
  assert.equal(a.attest(argsOf(r7)), null); // stale still refused
  assert.deepEqual(a.snapshot(), { epoch: 8, attested: 1 });
});

test('controls: anchored cold guard rollback preserves floor', () => {
  const d = dir(), anchorPath = join(d, 'anchor.json');
  const anchor = generateKeyPairSync('ed25519');
  const bundle8 = epochBundle(8);
  createReleaseAuditStateFileStore(anchorPath).save(
    createReleaseAuditEpochAnchorCheckpoint({ signer: anchor,
      subject: bundle8.context.operator, epoch: 8, count: 1 }));
  const { box, store } = flaky();
  const g = openReleaseAuditFreshnessGuardFile({ store,
    anchorPaths: [anchorPath], anchorPublicKey: anchor.publicKey });
  assert.equal(g.verify(bundle8, roster()).error, 'state-persist-failed');
  assert.deepEqual(g.snapshot(), []);
  box.fail = false;
  assert.equal(g.verify(bundle8, roster()).fresh, true);
  assert.equal(g.verify(epochBundle(7), roster()).error, 'stale-epoch');
});

test('controls: import persist failure rolls back, retry merges', () => {
  const live = createReleaseAuditFreshnessGuard();
  live.verify(epochBundle(7), roster());
  const incoming = createReleaseAuditFreshnessGuard();
  incoming.verify(epochBundle(8), roster());
  const { box, store } = flaky(json(live.exportState()));
  const g = openReleaseAuditFreshnessGuardFile({ store });
  const pre = JSON.stringify(g.exportState());
  assert.throws(() => g.importState(json(incoming.exportState())),
    /disk full/);
  assert.equal(JSON.stringify(g.exportState()), pre);
  box.fail = false;
  assert.deepEqual(g.importState(json(incoming.exportState()))
    .map((o) => o.epoch), [8]);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized import rollback invariant 100 trials', () => {
  const nonce = (i) => i.toString(16).padStart(32, '0');
  const stateOf = (epoch, ids) => ({ v: 1,
    kind: 'zion-release-audit-freshness-guard',
    operators: [{ operator: 'op', epoch, nonces: ids.map(nonce) }] });
  let s = 20281419 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const e0 = Math.floor(rand() * 10), e1 = Math.floor(rand() * 10);
    const ids0 = [1, 2, 3].filter(() => rand() < 0.7);
    const ids1 = [2, 3, 4].filter(() => rand() < 0.7);
    if (!ids0.length) ids0.push(1);
    if (!ids1.length) ids1.push(4);
    const { box, store } = flaky(stateOf(e0, ids0));
    const g = openReleaseAuditFreshnessGuardFile({ store });
    const pre = JSON.stringify(g.exportState());
    let threw = false;
    try { g.importState(stateOf(e1, ids1)); } catch { threw = true; }
    const rolledBack = JSON.stringify(g.exportState()) === pre;
    box.fail = false;
    const snap = g.importState(stateOf(e1, ids1));
    const expectEpoch = Math.max(e0, e1);
    const expectCount = e1 > e0 ? ids1.length : e0 > e1 ? ids0.length
      : new Set([...ids0, ...ids1]).size;
    if (threw && rolledBack && snap[0].epoch === expectEpoch &&
        snap[0].nonces === expectCount) ok++;
  }
  console.log('witness-release-audit-persist-rollback',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
