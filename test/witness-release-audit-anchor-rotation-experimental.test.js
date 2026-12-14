import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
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
  openReleaseAuditFreshnessGuardFile, openReleaseAuditAttesterFile,
  refreshReleaseAuditEpochAnchorFile }
  from '../src/witness-release-audit-state-file-experimental.js';
import { verifyReleaseAuditEpochAnchorCheckpoint }
  from '../src/witness-gossip-protocol-experimental.js';

const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-rotation-'));
const oldAnchor = generateKeyPairSync('ed25519');
const newAnchor = generateKeyPairSync('ed25519');
const foreign = generateKeyPairSync('ed25519');
const bothKeys = [oldAnchor.publicKey, newAnchor.publicKey];
const floorFor = (signer, subject, epoch, count) =>
  createReleaseAuditEpochAnchorCheckpoint({ signer, subject, epoch, count });
const operatorId = () => epochBundle(7).context.operator;

test('controls: refresh rotation rewrites under new key, floor kept', () => {
  const p = join(dir(), 'anchor.json');
  const rotate = (epoch, count, extra = {}) =>
    refreshReleaseAuditEpochAnchorFile({ anchorPath: p,
      signer: newAnchor, subject: 'op', epoch, count,
      previousAnchorPublicKeys: [oldAnchor.publicKey], ...extra });
  createReleaseAuditStateFileStore(p).save(floorFor(oldAnchor, 'op', 8, 2));
  // Downgrade during rotation refused, file byte-identical.
  const before = readFileSync(p, 'utf8');
  assert.throws(() => rotate(8, 1),
    (e) => e.code === 'ZION_WITNESS_ANCHOR_DOWNGRADE');
  assert.equal(readFileSync(p, 'utf8'), before);
  // Equal floor rotates the signer.
  const r = rotate(8, 2);
  assert.equal(r.updated, true);
  assert.equal(verifyReleaseAuditEpochAnchorCheckpoint(r.checkpoint,
    newAnchor.publicKey), true);
  assert.equal(verifyReleaseAuditEpochAnchorCheckpoint(r.checkpoint,
    oldAnchor.publicKey), false);
  assert.equal(rotate(8, 2).updated, false); // now a plain no-op
  // Foreign existing checkpoint still throws untouched.
  createReleaseAuditStateFileStore(p).save(floorFor(foreign, 'op', 1, 0));
  const foreignBytes = readFileSync(p, 'utf8');
  assert.throws(() => rotate(9, 1),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  assert.equal(readFileSync(p, 'utf8'), foreignBytes);
});

test('controls: mixed keys guard/attester, explicit trust only', () => {
  const op = operatorId();
  // Old-key floor honored when both keys listed...
  const g = createReleaseAuditFreshnessGuard({ anchorPublicKeys: bothKeys,
    anchorCheckpoints: [floorFor(oldAnchor, op, 8, 1)] });
  assert.equal(g.verify(epochBundle(7), roster()).error, 'stale-epoch');
  assert.equal(g.verify(epochBundle(8), roster()).fresh, true);
  // ...but a guard listing only the new key rejects the old checkpoint.
  assert.throws(() => createReleaseAuditFreshnessGuard({
    anchorPublicKeys: [newAnchor.publicKey],
    anchorCheckpoints: [floorFor(oldAnchor, op, 8, 1)] }),
    /epoch anchor checkpoint/);
  // Duplicate subject across keys still throws.
  assert.throws(() => createReleaseAuditFreshnessGuard({
    anchorPublicKeys: bothKeys,
    anchorCheckpoints: [floorFor(oldAnchor, op, 8, 1),
      floorFor(newAnchor, op, 8, 1)] }), /epoch anchor checkpoint/);
  // Attester file: old-key floor, both keys listed.
  const node = mkNodes([{}])[0];
  const witnessId = createReleaseAuditAttester(node.cosigner)
    .exportState().witness;
  const d = dir(), anchorPath = join(d, 'anchor.json');
  createReleaseAuditStateFileStore(anchorPath)
    .save(floorFor(oldAnchor, witnessId, 8, 1));
  const a = openReleaseAuditAttesterFile({
    statePath: join(d, 'attester.json'), anchorPath,
    anchorPublicKeys: bothKeys, cosigner: node.cosigner });
  const argsOf = (r) => ({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext });
  assert.equal(a.attest(argsOf(distinguishing(epochExtra(7)))), null);
  assert.ok(a.attest(argsOf(distinguishing(epochExtra(8)))));
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized mixed-key floor invariant 100 trials', () => {
  const op = operatorId();
  const bundles = new Map();
  const bundle = (e) => bundles.get(e) ??
    bundles.set(e, epochBundle(e)).get(e);
  let s = 20281421 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const floorEpoch = 1 + Math.floor(rand() * 9);
    const signer = rand() < 0.5 ? oldAnchor : newAnchor;
    const g = createReleaseAuditFreshnessGuard({
      anchorPublicKeys: bothKeys,
      anchorCheckpoints: [floorFor(signer, op, floorEpoch, 1)] });
    const stale = g.verify(bundle(floorEpoch - 1), roster()).error ===
      'stale-epoch';
    const fresh = g.verify(bundle(floorEpoch), roster()).fresh === true;
    if (stale && fresh) ok++;
  }
  console.log('witness-release-audit-anchor-rotation',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
