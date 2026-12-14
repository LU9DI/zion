import assert from 'node:assert/strict';
import { mkdtempSync, unlinkSync, existsSync } from 'node:fs';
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

const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-resync-'));

test('controls: guard conflict -> resync -> union retained', () => {
  const p = join(dir(), 'guard.json');
  const a = openReleaseAuditFreshnessGuardFile({ statePath: p });
  const b = openReleaseAuditFreshnessGuardFile({ statePath: p });
  assert.equal(b.verify(epochBundle(8), roster()).fresh, true);
  assert.equal(a.verify(epochBundle(7), roster()).error, 'state-conflict');
  a.resync();
  assert.equal(a.verify(epochBundle(7), roster()).error, 'stale-epoch');
  assert.equal(a.verify(epochBundle(8), roster()).error, 'replay-nonce');
  assert.equal(a.verify(epochBundle(8, 99), roster()).fresh, true);
  const reopened = openReleaseAuditFreshnessGuardFile({ statePath: p });
  assert.equal(reopened.verify(epochBundle(8), roster()).error,
    'replay-nonce');
  assert.equal(reopened.verify(epochBundle(8, 99), roster()).error,
    'replay-nonce'); // both epoch-8 nonces retained
});

test('controls: attester conflict -> resync -> stale refused', () => {
  const node = mkNodes([{}])[0];
  const p = join(dir(), 'attester.json');
  const open = () => openReleaseAuditAttesterFile(
    { statePath: p, cosigner: node.cosigner });
  const a = open(), b = open();
  const argsOf = (r) => ({ records: r.releaseAudit,
    head: r.releaseAuditHead, context: r.releaseAuditContext });
  const r7 = distinguishing(epochExtra(7));
  const r8 = distinguishing(epochExtra(8));
  assert.ok(b.attest(argsOf(r8)));
  assert.equal(a.attest(argsOf(r7)), null); // persist conflict withheld
  assert.deepEqual(a.snapshot(), { epoch: null, attested: 0 });
  a.resync();
  assert.equal(a.attest(argsOf(r7)), null); // stale after merge
  assert.ok(a.attest(argsOf(r8))); // same-head idempotent
});

test('controls: failed resync poisons, never recreates from stale', () => {
  const p = join(dir(), 'guard.json');
  const g = openReleaseAuditFreshnessGuardFile({ statePath: p });
  assert.equal(g.verify(epochBundle(7), roster()).fresh, true);
  unlinkSync(p);
  assert.throws(() => g.resync(),
    (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
  const r = g.verify(epochBundle(8), roster());
  assert.equal(r.fresh, false);
  assert.equal(r.error, 'state-conflict');
  assert.deepEqual(g.snapshot().map((o) => o.epoch), [7]);
  assert.equal(existsSync(p), false); // not recreated from memory
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized conflict-resync invariant 100 trials', () => {
  const nonce = (i) => i.toString(16).padStart(32, '0');
  const stateOf = (epoch, ids) => ({ v: 1,
    kind: 'zion-release-audit-freshness-guard',
    operators: [{ operator: 'op', epoch, nonces: ids.map(nonce) }] });
  let s = 20281422 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const p = join(dir(), 'guard.json');
    const e0 = Math.floor(rand() * 10), e1 = Math.floor(rand() * 10);
    const ids0 = [1, 2, 3].filter(() => rand() < 0.7);
    const ids1 = [2, 3, 4].filter(() => rand() < 0.7);
    if (!ids0.length) ids0.push(1);
    if (!ids1.length) ids1.push(4);
    const a = openReleaseAuditFreshnessGuardFile({ statePath: p });
    const b = openReleaseAuditFreshnessGuardFile({ statePath: p });
    a.importState(stateOf(e0, ids0)); // external advance vs B
    let conflicted = false;
    try { b.importState(stateOf(e1, ids1)); }
    catch (e) { conflicted = e?.code === 'ZION_WITNESS_STATE_CONFLICT'; }
    const rolledBack = b.snapshot().length === 0;
    b.resync();
    const snap = b.importState(stateOf(e1, ids1)); // retry lands
    const expectEpoch = Math.max(e0, e1);
    const expectCount = e1 > e0 ? ids1.length : e0 > e1 ? ids0.length
      : new Set([...ids0, ...ids1]).size;
    const reopened = openReleaseAuditFreshnessGuardFile({ statePath: p })
      .snapshot();
    if (conflicted && rolledBack && snap[0].epoch === expectEpoch &&
        snap[0].nonces === expectCount &&
        reopened[0].epoch === expectEpoch &&
        reopened[0].nonces === expectCount) ok++;
  }
  console.log('witness-release-audit-state-resync',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
