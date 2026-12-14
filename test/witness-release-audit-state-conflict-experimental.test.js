import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, unlinkSync } from 'node:fs';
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

const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-conflict-'));
const guardState = (epoch, ids) => ({ v: 1,
  kind: 'zion-release-audit-freshness-guard',
  operators: [{ operator: 'op', epoch,
    nonces: ids.map((i) => i.toString(16).padStart(32, '0')) }] });
const isConflict = (e) => e?.code === 'ZION_WITNESS_STATE_CONFLICT';

test('controls: two live guard files, staler conflicts not fresh', () => {
  const p = join(dir(), 'guard.json');
  const a = openReleaseAuditFreshnessGuardFile({ statePath: p });
  const b = openReleaseAuditFreshnessGuardFile({ statePath: p });
  assert.equal(b.verify(epochBundle(8), roster()).fresh, true);
  const r = a.verify(epochBundle(7), roster()); // A still cold in memory
  assert.equal(r.fresh, false);
  assert.equal(r.error, 'state-conflict');
  assert.deepEqual(a.snapshot(), []); // rolled back
  const reopened = openReleaseAuditFreshnessGuardFile({ statePath: p });
  assert.equal(reopened.verify(epochBundle(7), roster()).error,
    'stale-epoch');
  assert.equal(reopened.verify(epochBundle(8), roster()).error,
    'replay-nonce'); // B's advance was not lost-updated away
});

test('controls: deletion/creation/corruption after load never overwrite', () => {
  const d = dir();
  const p1 = join(d, 'a.json');
  const s1 = createReleaseAuditStateFileStore(p1);
  s1.save(guardState(7, [7]));
  unlinkSync(p1); // external deletion is a change, not a cold start
  assert.throws(() => s1.save(guardState(8, [8])), isConflict);
  const p2 = join(d, 'b.json');
  const s2 = createReleaseAuditStateFileStore(p2);
  assert.equal(s2.load(), null);
  createReleaseAuditStateFileStore(p2).save(guardState(7, [7]));
  assert.throws(() => s2.save(guardState(8, [8])), isConflict);
  assert.deepEqual(createReleaseAuditStateFileStore(p2).load(),
    guardState(7, [7])); // external state intact
  const p3 = join(d, 'c.json');
  const s3 = createReleaseAuditStateFileStore(p3);
  s3.save(guardState(7, [7]));
  writeFileSync(p3, '{"torn"');
  assert.throws(() => s3.save(guardState(8, [8])),
    (e) => e?.code === 'ZION_WITNESS_STATE_CORRUPT');
  // Own successive saves and blind first save still work.
  const s4 = createReleaseAuditStateFileStore(join(d, 'd.json'));
  s4.save(guardState(7, [7])); s4.save(guardState(8, [8]));
  assert.deepEqual(s4.load(), guardState(8, [8]));
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized conflict invariant 100 trials', () => {
  let s = 20281420 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 100;
  for (let t = 0; t < T; t++) {
    const p = join(dir(), 's.json');
    const e0 = Math.floor(rand() * 10);
    const eExt = e0 + 1 + Math.floor(rand() * 5);
    const a = createReleaseAuditStateFileStore(p);
    a.save(guardState(e0, [1]));
    a.load(); // baseline known
    if (rand() < 0.5) { // own save without external write succeeds
      a.save(guardState(e0, [1, 2]));
    }
    createReleaseAuditStateFileStore(p).save(guardState(eExt, [3]));
    let conflicted = false;
    try { a.save(guardState(e0, [9])); }
    catch (e) { conflicted = isConflict(e); }
    const intact = JSON.stringify(
      createReleaseAuditStateFileStore(p).load()) ===
      JSON.stringify(guardState(eExt, [3]));
    if (conflicted && intact) ok++;
  }
  console.log('witness-release-audit-state-conflict',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
