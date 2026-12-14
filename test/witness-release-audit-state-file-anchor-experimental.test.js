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

const anchor = generateKeyPairSync('ed25519');
const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-file-'));
const operatorId = () => epochBundle(7).context.operator;
const saveAnchor = (path, subject, epoch, count) =>
  createReleaseAuditStateFileStore(path).save(
    createReleaseAuditEpochAnchorCheckpoint(
      { signer: anchor, subject, epoch, count }));

test('controls: guard file restart replay/stale, auto-persist', () => {
  const d = dir(), statePath = join(d, 'guard.json');
  let g = openReleaseAuditFreshnessGuardFile({ statePath });
  assert.equal(g.verify(epochBundle(7), roster()).fresh, true);
  g = openReleaseAuditFreshnessGuardFile({ statePath }); // restart
  assert.equal(g.verify(epochBundle(7), roster()).error, 'replay-nonce');
  assert.equal(g.verify(epochBundle(8), roster()).fresh, true);
  g = openReleaseAuditFreshnessGuardFile({ statePath });
  assert.equal(g.verify(epochBundle(7), roster()).error, 'stale-epoch');
  assert.deepEqual(g.snapshot().map((o) => o.epoch), [8]);
});

test('controls: attester file restart refuses stale, idempotent', () => {
  const d = dir(), statePath = join(d, 'attester.json');
  const node = mkNodes([{}])[0];
  const argsOf = (r) => ({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext });
  const r7 = distinguishing(epochExtra(7));
  const r8 = distinguishing(epochExtra(8));
  let a = openReleaseAuditAttesterFile({ statePath, cosigner: node.cosigner });
  assert.ok(a.attest(argsOf(r8)));
  a = openReleaseAuditAttesterFile({ statePath, cosigner: node.cosigner });
  assert.equal(a.attest(argsOf(r7)), null);
  assert.ok(a.attest(argsOf(r8)));
  assert.deepEqual(a.snapshot(), { epoch: 8, attested: 1 });
});

test('controls: rollback attack caught by anchor, not without it', () => {
  const d = dir(), statePath = join(d, 'guard.json');
  const anchorPath = join(d, 'anchor.json');
  // epoch 7 state saved by attacker-captured envelope
  const old = createReleaseAuditFreshnessGuard();
  old.verify(epochBundle(7), roster());
  const oldState = json(old.exportState());
  // honest guard advances to 8, anchor floor 8 countersigned
  let g = openReleaseAuditFreshnessGuardFile({ statePath });
  g.verify(epochBundle(7), roster());
  g.verify(epochBundle(8), roster());
  saveAnchor(anchorPath, operatorId(), 8, 1);
  // attacker rolls the state file back to the epoch-7 envelope
  createReleaseAuditStateFileStore(statePath).save(oldState);
  assert.throws(() => openReleaseAuditFreshnessGuardFile(
    { statePath, anchorPaths: [anchorPath],
      anchorPublicKey: anchor.publicKey }), /epoch anchor checkpoint/);
  // distinguishing residual: without anchor it opens and replays fresh
  const unanchored = openReleaseAuditFreshnessGuardFile({ statePath });
  assert.equal(unanchored.verify(epochBundle(7, 71), roster()).fresh, true);
  // absent state + anchor floor: cold, stale below floor, fresh at floor
  const cold = openReleaseAuditFreshnessGuardFile(
    { statePath: join(d, 'absent.json'), anchorPaths: [anchorPath],
      anchorPublicKey: anchor.publicKey });
  assert.equal(cold.verify(epochBundle(7), roster()).error, 'stale-epoch');
  assert.equal(cold.verify(epochBundle(8), roster()).fresh, true);
  // configured-but-missing anchor file throws; corrupt state throws
  assert.throws(() => openReleaseAuditFreshnessGuardFile(
    { statePath: join(d, 'x.json'),
      anchorPaths: [join(d, 'missing-anchor.json')],
      anchorPublicKey: anchor.publicKey }), /anchor checkpoint file missing/);
  const corruptPath = join(d, 'corrupt.json');
  writeFileSync(corruptPath, '{"v":1,"kind":"zion-release-audit-state');
  assert.throws(() => openReleaseAuditFreshnessGuardFile(
    { statePath: corruptPath }),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
});

test('controls: persist failure withholds fresh verdict/attestation', () => {
  const failing = { load: () => null,
    save: () => { throw new Error('disk full'); } };
  const g = openReleaseAuditFreshnessGuardFile({ store: failing });
  const r = g.verify(epochBundle(7), roster());
  assert.equal(r.fresh, false);
  assert.equal(r.error, 'state-persist-failed');
  const node = mkNodes([{}])[0];
  const run7 = distinguishing(epochExtra(7));
  const a = openReleaseAuditAttesterFile(
    { store: failing, cosigner: node.cosigner });
  assert.equal(a.attest({ records: run7.releaseAudit,
    head: run7.releaseAuditHead, context: run7.releaseAuditContext }), null);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized file+anchor floor invariant 100 trials', () => {
  const d = dir(), statePath = join(d, 'guard.json');
  const anchorPath = join(d, 'anchor.json');
  const nonce = (i) => i.toString(16).padStart(32, '0');
  let s = 20281416 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const floorEpoch = Math.floor(rand() * 10);
    const floorCount = 1 + Math.floor(rand() * 4);
    const epoch = Math.floor(rand() * 12);
    const count = 1 + Math.floor(rand() * 5);
    createReleaseAuditStateFileStore(statePath).save({ v: 1,
      kind: 'zion-release-audit-freshness-guard',
      operators: [{ operator: 'op', epoch,
        nonces: Array.from({ length: count }, (_, i) => nonce(i + 1)) }] });
    saveAnchor(anchorPath, 'op', floorEpoch, floorCount);
    const expectOk = epoch > floorEpoch ||
      (epoch === floorEpoch && count >= floorCount);
    let opened = true;
    try {
      openReleaseAuditFreshnessGuardFile({ statePath,
        anchorPaths: [anchorPath], anchorPublicKey: anchor.publicKey });
    } catch { opened = false; }
    if (opened === expectOk) ok++;
  }
  console.log('witness-release-audit-state-file-anchor',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
