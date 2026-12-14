import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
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

const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-sync-'));

test('controls: guard live sync to epoch 8, persisted across reopen', () => {
  const d = dir(), statePath = join(d, 'guard.json');
  const syncPath = join(d, 'sync.json');
  const g = openReleaseAuditFreshnessGuardFile({ statePath });
  assert.equal(g.verify(epochBundle(7), roster()).fresh, true);
  const other = createReleaseAuditFreshnessGuard();
  other.verify(epochBundle(8), roster());
  createReleaseAuditStateFileStore(syncPath).save(json(other.exportState()));
  assert.deepEqual(g.importStateFile(syncPath).map((o) => o.epoch), [8]);
  assert.equal(g.verify(epochBundle(7), roster()).error, 'stale-epoch');
  assert.equal(g.verify(epochBundle(8), roster()).error, 'replay-nonce');
  const reopened = openReleaseAuditFreshnessGuardFile({ statePath });
  assert.equal(reopened.verify(epochBundle(7), roster()).error, 'stale-epoch');
  assert.equal(reopened.verify(epochBundle(8), roster()).error, 'replay-nonce');
  // older import never rolls back
  const old = createReleaseAuditFreshnessGuard();
  old.verify(epochBundle(7, 71), roster());
  reopened.importState(json(old.exportState()));
  assert.deepEqual(reopened.snapshot().map((o) => o.epoch), [8]);
});

test('controls: attester live sync to epoch 8, persisted, no rollback', () => {
  const d = dir(), statePath = join(d, 'attester.json');
  const syncPath = join(d, 'sync.json');
  const node = mkNodes([{}])[0];
  const argsOf = (r) => ({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext });
  const r7 = distinguishing(epochExtra(7));
  const r8 = distinguishing(epochExtra(8));
  const a = openReleaseAuditAttesterFile(
    { statePath, cosigner: node.cosigner });
  assert.ok(a.attest(argsOf(r7)));
  const other = createReleaseAuditAttester(node.cosigner);
  assert.ok(other.attest(argsOf(r8)));
  createReleaseAuditStateFileStore(syncPath).save(json(other.exportState()));
  assert.deepEqual(a.importStateFile(syncPath), { epoch: 8, attested: 1 });
  assert.equal(a.attest(argsOf(r7)), null);
  assert.ok(a.attest(argsOf(r8)));
  const reopened = openReleaseAuditAttesterFile(
    { statePath, cosigner: node.cosigner });
  assert.equal(reopened.attest(argsOf(r7)), null);
  assert.deepEqual(reopened.snapshot(), { epoch: 8, attested: 1 });
});

test('controls: bad sync source throws unchanged; persist fail throws', () => {
  const d = dir(), statePath = join(d, 'guard.json');
  const g = openReleaseAuditFreshnessGuardFile({ statePath });
  g.verify(epochBundle(7), roster());
  const snap = g.snapshot(), bytes = readFileSync(statePath, 'utf8');
  assert.throws(() => g.importStateFile(join(d, 'missing.json')),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  const corruptPath = join(d, 'corrupt.json');
  writeFileSync(corruptPath, '{"v":1,');
  assert.throws(() => g.importStateFile(corruptPath),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  const wrongKind = join(d, 'wrong.json');
  createReleaseAuditStateFileStore(wrongKind).save({ v: 1,
    kind: 'zion-release-audit-epoch-anchor', anchor: 'a', subject: 'op',
    epoch: 9, count: 1, signature: 'x' });
  assert.throws(() => g.importStateFile(wrongKind),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  assert.deepEqual(g.snapshot(), snap);
  assert.equal(readFileSync(statePath, 'utf8'), bytes);
  const failing = { load: () => null,
    save: () => { throw new Error('disk full'); } };
  const gf = openReleaseAuditFreshnessGuardFile({ store: failing });
  const incoming = createReleaseAuditFreshnessGuard();
  incoming.verify(epochBundle(7), roster());
  assert.throws(() => gf.importState(json(incoming.exportState())),
    /disk full/);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized guard sync invariant 100 trials', () => {
  const d = dir(), statePath = join(d, 'guard.json');
  const syncPath = join(d, 'sync.json');
  const nonce = (i) => i.toString(16).padStart(32, '0');
  const stateOf = (epoch, ids) => ({ v: 1,
    kind: 'zion-release-audit-freshness-guard',
    operators: [{ operator: 'op', epoch, nonces: ids.map(nonce) }] });
  let s = 20281418 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const e0 = Math.floor(rand() * 10), e1 = Math.floor(rand() * 10);
    const ids0 = [1, 2, 3].filter(() => rand() < 0.7);
    const ids1 = [2, 3, 4].filter(() => rand() < 0.7);
    if (!ids0.length) ids0.push(1);
    if (!ids1.length) ids1.push(4);
    createReleaseAuditStateFileStore(statePath).save(stateOf(e0, ids0));
    createReleaseAuditStateFileStore(syncPath).save(stateOf(e1, ids1));
    const g = openReleaseAuditFreshnessGuardFile({ statePath });
    const snap = g.importStateFile(syncPath);
    const expectEpoch = Math.max(e0, e1);
    const expectIds = e1 > e0 ? ids1 : e0 > e1 ? ids0
      : [...new Set([...ids0, ...ids1])];
    const persisted = createReleaseAuditStateFileStore(statePath).load();
    const persistedIds = persisted.operators[0].nonces
      .map((n) => parseInt(n, 16)).sort((a, b) => a - b);
    if (snap[0].epoch === expectEpoch &&
        snap[0].nonces === expectIds.length &&
        persisted.operators[0].epoch === expectEpoch &&
        JSON.stringify(persistedIds) ===
          JSON.stringify([...expectIds].sort((a, b) => a - b))) ok++;
  }
  console.log('witness-release-audit-state-file-sync',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
