import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { createReleaseAuditEpochAnchorCheckpoint }
  from '../src/witness-gossip-protocol-experimental.js';
import { createReleaseAuditStateFileStore,
  openReleaseAuditFreshnessGuardFile,
  refreshReleaseAuditEpochAnchorFile,
  releaseAuditAnchorFloorFromSnapshot }
  from '../src/witness-release-audit-state-file-experimental.js';

const anchor = generateKeyPairSync('ed25519');
const foreign = generateKeyPairSync('ed25519');
const dir = () => mkdtempSync(join(tmpdir(), 'zion-witness-anchor-'));
const refresh = (anchorPath, epoch, count, extra = {}) =>
  refreshReleaseAuditEpochAnchorFile(
    { anchorPath, signer: anchor, subject: 'op', epoch, count, ...extra });
const stored = (anchorPath) =>
  createReleaseAuditStateFileStore(anchorPath).load();

test('controls: create, advance, equal no-op, downgrade refused', () => {
  const p = join(dir(), 'anchor.json');
  assert.equal(refresh(p, 7, 2).updated, true);
  assert.equal(refresh(p, 7, 3).updated, true); // count advance
  const before = readFileSync(p, 'utf8');
  const noop = refresh(p, 7, 3);
  assert.equal(noop.updated, false);
  assert.deepEqual([noop.checkpoint.epoch, noop.checkpoint.count], [7, 3]);
  assert.equal(readFileSync(p, 'utf8'), before);
  for (const [e, c] of [[6, 99], [7, 2]]) {
    assert.throws(() => refresh(p, e, c),
      (err) => err.code === 'ZION_WITNESS_ANCHOR_DOWNGRADE');
    assert.equal(readFileSync(p, 'utf8'), before);
  }
  assert.equal(refresh(p, 8, 0).updated, true); // epoch beats count
  assert.deepEqual([stored(p).epoch, stored(p).count], [8, 0]);
});

test('controls: mismatch/corrupt/foreign throw, file unchanged', () => {
  const d = dir(), p = join(d, 'anchor.json');
  refresh(p, 8, 1);
  const before = readFileSync(p, 'utf8');
  assert.throws(() => refresh(p, 9, 1, { subject: 'other' }),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  assert.equal(readFileSync(p, 'utf8'), before);
  // foreign-signer checkpoint in place: refresh under anchor refuses
  createReleaseAuditStateFileStore(p).save(
    createReleaseAuditEpochAnchorCheckpoint(
      { signer: foreign, subject: 'op', epoch: 1, count: 0 }));
  const foreignBytes = readFileSync(p, 'utf8');
  assert.throws(() => refresh(p, 9, 1),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  assert.equal(readFileSync(p, 'utf8'), foreignBytes);
  // corrupt file and wrong-kind state both throw untouched
  writeFileSync(p, '{"v":1,"kind":"zion-release-audit-state');
  assert.throws(() => refresh(p, 9, 1),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
  createReleaseAuditStateFileStore(p).save({ v: 1,
    kind: 'zion-release-audit-freshness-guard', operators: [] });
  assert.throws(() => refresh(p, 9, 1),
    (e) => e.code === 'ZION_WITNESS_STATE_CORRUPT');
});

test('controls: snapshot floor derivation exact, invalid throws', () => {
  assert.deepEqual(releaseAuditAnchorFloorFromSnapshot(
    [{ operator: 'op', epoch: 8, nonces: 3 },
     { operator: 'x', epoch: 9, nonces: 1 }], 'op'),
    { subject: 'op', epoch: 8, count: 3 });
  assert.deepEqual(releaseAuditAnchorFloorFromSnapshot(
    { epoch: 8, attested: 2 }, 'wit'),
    { subject: 'wit', epoch: 8, count: 2 });
  assert.throws(() => releaseAuditAnchorFloorFromSnapshot(
    [{ operator: 'x', epoch: 8, nonces: 1 }], 'op'), TypeError);
  assert.throws(() => releaseAuditAnchorFloorFromSnapshot(
    { epoch: null, attested: 0 }, 'wit'), TypeError);
});

test('controls: refreshed floor catches rolled-back guard state', () => {
  const d = dir(), statePath = join(d, 'guard.json');
  const anchorPath = join(d, 'anchor.json');
  const nonce = '0'.repeat(31) + '1';
  createReleaseAuditStateFileStore(statePath).save({ v: 1,
    kind: 'zion-release-audit-freshness-guard',
    operators: [{ operator: 'op', epoch: 7, nonces: [nonce] }] });
  refresh(anchorPath, 7, 1);
  openReleaseAuditFreshnessGuardFile({ statePath,
    anchorPaths: [anchorPath], anchorPublicKey: anchor.publicKey });
  refresh(anchorPath, 8, 1); // anchor advances; state file now stale
  assert.throws(() => openReleaseAuditFreshnessGuardFile({ statePath,
    anchorPaths: [anchorPath], anchorPublicKey: anchor.publicKey }),
    /epoch anchor checkpoint/);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: randomized refresh monotonic invariant 200 trials', () => {
  const p = join(dir(), 'anchor.json');
  let s = 20281417 >>> 0;
  const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let ok = 0; const T = 200;
  for (let t = 0; t < T; t++) {
    const e0 = Math.floor(rand() * 10), c0 = Math.floor(rand() * 5);
    const e1 = Math.floor(rand() * 10), c1 = Math.floor(rand() * 5);
    createReleaseAuditStateFileStore(p).save(
      createReleaseAuditEpochAnchorCheckpoint(
        { signer: anchor, subject: 'op', epoch: e0, count: c0 }));
    const ge = e1 > e0 || (e1 === e0 && c1 >= c0);
    let succeeded = true;
    try { refresh(p, e1, c1); } catch { succeeded = false; }
    const after = stored(p);
    const [me, mc] = ge ? [e1, c1] : [e0, c0];
    if (succeeded === ge && after.epoch === me && after.count === mc) ok++;
  }
  console.log('witness-release-audit-anchor-refresh',
    JSON.stringify({ invariantOk: ok, trials: T }));
  assert.equal(ok, T);
});
