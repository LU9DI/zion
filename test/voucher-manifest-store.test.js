import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import {
  createStoreVoucher, createRedemptionProof, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Criteria M1-M6 pre-registered in docs/voucher-admission-store.md.
const NOW = 1_800_000_000_000;
const CHALLENGE = 'ab'.repeat(16);

function tmp(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'zion-manifest-store-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function admission(issuer, storeDir, options = {}) {
  return new VoucherStoreAdmission({
    enabled: true,
    trustedIssuers: [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }],
    now: () => NOW,
    admissionStoreDir: storeDir,
    ...options,
  });
}
function redeem(adm, issuer, subject, failureDomain) {
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes: 60_000,
    issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 });
  const result = adm.redeem({
    voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    failureDomain });
  assert.equal(result.ok, true, JSON.stringify(result));
  return result.lease;
}
function admitFleet(adm, issuer, count = 20) {
  const peers = [];
  for (let i = 0; i < count; i++) {
    const peer = createNodeIdentity();
    peers.push({ peer, lease: redeem(adm, issuer, peer, `domain-${i}`) });
  }
  return peers;
}
const readState = storeDir =>
  JSON.parse(readFileSync(path.join(storeDir, 'admission.json'), 'utf8'));

test('M1: manifest survives restart; restarted instance recovers and probes', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const adm = admission(issuer, storeDir);
  const fleet = admitFleet(adm, issuer);
  const data = randomBytes(50_000);
  const placed = await adm.place({ leaseId: fleet[0].lease.leaseId, data });
  assert.equal(placed.ok, true, JSON.stringify(placed));
  const state = readState(storeDir);
  assert.equal(state.version, 6);
  assert.equal(state.manifests[placed.manifestId].shards.length, 20);
  assert.equal(state.manifests[placed.manifestId].ownerNodeId, fleet[0].peer.nodeId);

  // Restarted instance never saw the placement; it shares only the store
  // dir and the shard transport (holders keep their shards).
  const restarted = admission(issuer, storeDir, { transport: adm.transport });
  const manifest = restarted.manifest(placed.manifestId);
  assert.equal(manifest.shards.length, 20);
  assert.deepEqual(manifest.shards.map(s => s.nodeId), [...placed.holders]);
  const recovered = await restarted.recover(placed.manifestId);
  assert.equal(recovered.ok, true, JSON.stringify(recovered));
  assert.deepEqual(recovered.data, data);
  const sample = await restarted.verifyHolderSample(
    { manifestId: placed.manifestId, index: 0, challenge: CHALLENGE });
  assert.equal(sample.ok, true);
  assert.ok(sample.creditedBytes > 0);
  // Holder lease view is rebuilt from the persisted manifest.
  assert.deepEqual(restarted.leaseOf(placed.holders[0]).shards,
    [{ manifestId: placed.manifestId, index: 0 }]);

  // Disabled instance over the populated store exposes no manifest.
  const disabled = admission(issuer, storeDir, { enabled: false });
  assert.equal(disabled.manifest(placed.manifestId), null);
  assert.equal((await disabled.recover(placed.manifestId)).reason, 'disabled');
});

test('M2: peer instance sees manifest; duplicate place charges nothing', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const a = admission(issuer, storeDir);
  const fleet = admitFleet(a, issuer);
  const data = randomBytes(10_000);
  const placed = await a.place({ leaseId: fleet[0].lease.leaseId, data });
  assert.equal(placed.ok, true, JSON.stringify(placed));

  const b = admission(issuer, storeDir, { transport: a.transport });
  assert.equal(b.manifest(placed.manifestId).shards.length, 20);
  const duplicate = await b.place({ leaseId: fleet[1].lease.leaseId, data });
  assert.equal(duplicate.ok, false);
  assert.equal(duplicate.reason, 'manifest-exists');
  assert.equal(readState(storeDir).leases[fleet[1].lease.leaseId].usedBytes, 0);
  assert.equal(Object.keys(readState(storeDir).manifests).length, 1);
});

test('M3: repair after restart commits holder swap; third instance sees it', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const adm = admission(issuer, storeDir);
  const fleet = admitFleet(adm, issuer, 25);
  const data = randomBytes(50_000);
  const placed = await adm.place({ leaseId: fleet[0].lease.leaseId, data });
  assert.equal(placed.ok, true, JSON.stringify(placed));
  for (const holder of placed.holders.slice(0, 5)) adm.dropHolder(holder);

  const restarted = admission(issuer, storeDir, { transport: adm.transport });
  const coordinator = restarted.electCoordinator(placed.manifestId, 1);
  const repaired = await restarted.repair(
    { manifestId: placed.manifestId, epoch: 1, coordinatorNodeId: coordinator });
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.equal(repaired.repaired, 5);

  const onDisk = readState(storeDir).manifests[placed.manifestId];
  assert.equal(onDisk.epoch, 1);
  assert.equal(new Set(onDisk.shards.map(s => s.nodeId)).size, 20);
  assert.equal(new Set(onDisk.shards.map(s => s.failureDomain)).size, 20);
  for (const holder of placed.holders.slice(0, 5)) {
    assert.ok(!onDisk.shards.some(s => s.nodeId === holder));
  }
  const third = admission(issuer, storeDir, { transport: adm.transport });
  assert.deepEqual(third.manifest(placed.manifestId).shards.map(s => s.nodeId),
    onDisk.shards.map(s => s.nodeId));
  const recovered = await third.recover(placed.manifestId);
  assert.equal(recovered.ok, true, JSON.stringify(recovered));
  assert.deepEqual(recovered.data, data);
});

test('M4: corrupt persisted manifest fails closed, bytes unchanged', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const adm = admission(issuer, storeDir);
  const fleet = admitFleet(adm, issuer);
  const placed = await adm.place({ leaseId: fleet[0].lease.leaseId, data: randomBytes(10_000) });
  assert.equal(placed.ok, true, JSON.stringify(placed));

  const state = readState(storeDir);
  state.manifests[placed.manifestId].shards[1].index = 0; // duplicate index
  const corrupt = JSON.stringify(state);
  writeFileSync(path.join(storeDir, 'admission.json'), corrupt);
  const blocked = admission(issuer, storeDir, { transport: adm.transport });
  assert.equal(blocked.isAdmitted(fleet[0].peer.nodeId), false);
  assert.equal(blocked.manifest(placed.manifestId), null);
  assert.equal((await blocked.recover(placed.manifestId)).reason,
    'admission-store-unavailable');
  assert.equal(readFileSync(path.join(storeDir, 'admission.json'), 'utf8'), corrupt);
});

test('M5: v2 store migrates to current schema on write with empty manifests', async t => {
  const storeDir = path.join(tmp(t), 'store');
  mkdirSync(storeDir, { recursive: true });
  const issuer = createNodeIdentity();
  const old = createNodeIdentity();
  writeFileSync(path.join(storeDir, 'admission.json'), JSON.stringify({
    version: 2, nullifiers: [], creditedSamples: [],
    leases: { ['a'.repeat(64)]: {
      leaseId: 'a'.repeat(64), subjectNodeId: old.nodeId, failureDomain: 'old',
      quotaBytes: 1000, usedBytes: 5, creditedBytes: 0,
      issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 } },
  }));
  const adm = admission(issuer, storeDir);
  assert.equal(adm.leaseOf(old.nodeId).usedBytes, 5);
  redeem(adm, issuer, createNodeIdentity(), 'new');
  const migrated = readState(storeDir);
  assert.equal(migrated.version, 6);
  assert.deepEqual(migrated.manifests, {});
  assert.equal(migrated.leases['a'.repeat(64)].usedBytes, 5);
});

test('M6: busy store during place/repair commit records nothing on disk', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const adm = admission(issuer, storeDir, { admissionLockWaitMs: 50 });
  const fleet = admitFleet(adm, issuer, 25);
  const lock = path.join(storeDir, '.admission.lock');
  const holdLock = () => writeFileSync(lock,
    JSON.stringify({ pid: process.pid, token: 'held', createdAt: Date.now() }));

  holdLock();
  const blockedPlace = await adm.place(
    { leaseId: fleet[0].lease.leaseId, data: randomBytes(10_000) });
  assert.equal(blockedPlace.ok, false);
  assert.equal(blockedPlace.reason, 'admission-store-busy');
  rmSync(lock);
  assert.deepEqual(readState(storeDir).manifests, {});
  assert.equal(adm.leaseOf(fleet[0].peer.nodeId).usedBytes, 0);

  const data = randomBytes(50_000);
  const placed = await adm.place({ leaseId: fleet[0].lease.leaseId, data });
  assert.equal(placed.ok, true, JSON.stringify(placed));
  for (const holder of placed.holders.slice(0, 5)) adm.dropHolder(holder);
  const coordinator = adm.electCoordinator(placed.manifestId, 1);
  holdLock();
  const blockedRepair = await adm.repair(
    { manifestId: placed.manifestId, epoch: 1, coordinatorNodeId: coordinator });
  assert.equal(blockedRepair.ok, false);
  assert.equal(blockedRepair.reason, 'admission-store-busy');
  rmSync(lock);
  const onDisk = readState(storeDir).manifests[placed.manifestId];
  assert.equal(onDisk.epoch, 0);
  assert.deepEqual(onDisk.shards.map(s => s.nodeId), [...placed.holders]);

  const repaired = await adm.repair(
    { manifestId: placed.manifestId, epoch: 1, coordinatorNodeId: coordinator });
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.equal(readState(storeDir).manifests[placed.manifestId].epoch, 1);
});
