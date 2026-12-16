import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import {
  createStoreVoucher, createRedemptionProof, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Criteria R1-R6 pre-registered in docs/voucher-admission-store.md
// (persistent repair-attempt rate limiting, schema v5).
const NOW = 1_800_000_000_000;
const CHALLENGE = 'ab'.repeat(16);

function tmp(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'zion-repair-limit-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function admission(issuer, storeDir, clock, options = {}) {
  return new VoucherStoreAdmission({
    enabled: true,
    trustedIssuers: [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }],
    now: () => clock.now,
    admissionStoreDir: storeDir,
    repairMaxPerWindow: 1,
    repairWindowMs: 3_600_000,
    ...options,
  });
}
function redeem(adm, issuer, subject, failureDomain, clock) {
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes: 60_000,
    issuedAt: clock.now - 1000, expiresAt: clock.now + 86_400_000 });
  const result = adm.redeem({
    voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    failureDomain });
  assert.equal(result.ok, true, JSON.stringify(result));
  return result.lease;
}
async function placedFleet(t, options = {}) {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const clock = { now: NOW };
  const adm = admission(issuer, storeDir, clock, options);
  const fleet = [];
  for (let i = 0; i < 26; i++) {
    const peer = createNodeIdentity();
    fleet.push({ peer, lease: redeem(adm, issuer, peer, `domain-${i}`, clock) });
  }
  const placed = await adm.place({ leaseId: fleet[0].lease.leaseId, data: randomBytes(50_000) });
  assert.equal(placed.ok, true, JSON.stringify(placed));
  return { storeDir, issuer, clock, adm, fleet, placed };
}
const repairAs = (adm, manifestId, epoch) => adm.repair({
  manifestId, epoch, coordinatorNodeId: adm.electCoordinator(manifestId, epoch) });
const readState = storeDir =>
  JSON.parse(readFileSync(path.join(storeDir, 'admission.json'), 'utf8'));

test('R1: repair attempt survives restart; restarted instance is rate-limited', async t => {
  const { storeDir, issuer, clock, adm, placed } = await placedFleet(t);
  for (const holder of placed.holders.slice(0, 3)) adm.dropHolder(holder);
  const first = await repairAs(adm, placed.manifestId, 1);
  assert.equal(first.ok, true, JSON.stringify(first));
  assert.deepEqual(readState(storeDir).repairAttempts[placed.manifestId], [NOW]);

  const restarted = admission(issuer, storeDir, clock, { transport: adm.transport });
  const manifest = restarted.manifest(placed.manifestId);
  for (const shard of manifest.shards.slice(0, 3)) restarted.dropHolder(shard.nodeId);
  const holdersBefore = restarted.manifest(placed.manifestId).shards.map(s => s.nodeId);
  const limited = await repairAs(restarted, placed.manifestId, 2);
  assert.equal(limited.ok, false);
  assert.equal(limited.reason, 'repair-rate-limited');
  assert.deepEqual(restarted.manifest(placed.manifestId).shards.map(s => s.nodeId), holdersBefore);
  assert.deepEqual(readState(storeDir).repairAttempts[placed.manifestId], [NOW]);
});

test('R2: concurrent repairs from two instances claim exactly one attempt', async t => {
  const { storeDir, issuer, clock, adm, placed } = await placedFleet(t);
  for (const holder of placed.holders.slice(0, 3)) adm.dropHolder(holder);
  const peer = admission(issuer, storeDir, clock, { transport: adm.transport });
  // Both coordinators must see the same unavailable set, or they elect
  // different coordinators and the loser is not-coordinator, not limited.
  for (const holder of placed.holders.slice(0, 3)) peer.dropHolder(holder);
  const coordinator = adm.electCoordinator(placed.manifestId, 1);
  assert.equal(peer.electCoordinator(placed.manifestId, 1), coordinator);
  const results = await Promise.all([
    adm.repair({ manifestId: placed.manifestId, epoch: 1, coordinatorNodeId: coordinator }),
    peer.repair({ manifestId: placed.manifestId, epoch: 1, coordinatorNodeId: coordinator }),
  ]);
  assert.deepEqual(results.map(r => r.ok).sort(), [false, true]);
  assert.equal(results.find(r => !r.ok).reason, 'repair-rate-limited');
  assert.equal(readState(storeDir).repairAttempts[placed.manifestId].length, 1);
});

test('R3: window expiry frees capacity for a later repair', async t => {
  const { adm, clock, placed } = await placedFleet(t);
  for (const holder of placed.holders.slice(0, 3)) adm.dropHolder(holder);
  assert.equal((await repairAs(adm, placed.manifestId, 1)).ok, true);
  const manifest = adm.manifest(placed.manifestId);
  for (const shard of manifest.shards.slice(0, 3)) adm.dropHolder(shard.nodeId);
  assert.equal((await repairAs(adm, placed.manifestId, 2)).reason, 'repair-rate-limited');
  clock.now += 3_600_000;
  const later = await repairAs(adm, placed.manifestId, 3);
  assert.equal(later.ok, true, JSON.stringify(later));
  assert.equal(later.repaired, 3);
});

test('R4: corrupt attempts fail closed byte-unchanged; v4 migrates to v5', async t => {
  const { storeDir, issuer, clock, adm, placed } = await placedFleet(t);
  const file = path.join(storeDir, 'admission.json');
  const state = readState(storeDir);
  state.repairAttempts = { [placed.manifestId]: [NOW, NOW - 1] }; // decreasing
  writeFileSync(file, `${JSON.stringify(state)}\n`);
  const corrupt = readFileSync(file);
  const limited = await repairAs(adm, placed.manifestId, 1);
  assert.equal(limited.ok, false);
  assert.deepEqual(readFileSync(file), corrupt);

  const v4 = readState(storeDir);
  v4.version = 4;
  delete v4.repairAttempts;
  delete v4.revokedSubjects;
  delete v4.revokedIssuers;
  writeFileSync(file, `${JSON.stringify(v4)}\n`);
  const migrated = admission(issuer, storeDir, clock, { transport: adm.transport });
  redeem(migrated, issuer, createNodeIdentity(), 'domain-new', clock);
  const after = readState(storeDir);
  assert.equal(after.version, 7);
  assert.deepEqual(after.repairAttempts, {});
});

test('R5: busy store during claim consumes no attempt', async t => {
  const { storeDir, issuer, clock, adm, placed } = await placedFleet(t,
    { admissionLockWaitMs: 100 });
  for (const holder of placed.holders.slice(0, 3)) adm.dropHolder(holder);
  const lock = path.join(storeDir, '.admission.lock');
  writeFileSync(lock, JSON.stringify({ pid: process.pid, token: 'held', createdAt: Date.now() }));
  const busy = await repairAs(adm, placed.manifestId, 1);
  assert.equal(busy.ok, false);
  assert.equal(busy.reason, 'admission-store-busy');
  assert.equal(readState(storeDir).repairAttempts[placed.manifestId], undefined);
  unlinkSync(lock);
  const after = await repairAs(adm, placed.manifestId, 1);
  assert.equal(after.ok, true, JSON.stringify(after));
  assert.equal(issuer.nodeId.length, 64);
  assert.equal(clock.now, NOW);
});

test('R6: a claimed attempt on a complete set still counts', async t => {
  const { adm, placed } = await placedFleet(t);
  const complete = await repairAs(adm, placed.manifestId, 1);
  assert.equal(complete.ok, true, JSON.stringify(complete));
  assert.equal(complete.repaired, 0);
  for (const holder of placed.holders.slice(0, 3)) adm.dropHolder(holder);
  const limited = await repairAs(adm, placed.manifestId, 2);
  assert.equal(limited.ok, false);
  assert.equal(limited.reason, 'repair-rate-limited');
});
