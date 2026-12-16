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

// Criteria Q1-Q5 pre-registered in docs/voucher-admission-store.md.
const NOW = 1_800_000_000_000;
const CHALLENGE = 'ab'.repeat(16);

function tmp(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'zion-quota-store-'));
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
function redeem(adm, issuer, subject, { quotaBytes = 60_000, failureDomain } = {}) {
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes,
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
    peers.push({ peer, lease: redeem(adm, issuer, peer, { failureDomain: `domain-${i}` }) });
  }
  return peers;
}
const readState = storeDir =>
  JSON.parse(readFileSync(path.join(storeDir, 'admission.json'), 'utf8'));

test('Q1: usedBytes persists across restart and still bounds quota', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const adm = admission(issuer, storeDir);
  const fleet = admitFleet(adm, issuer);
  const owner = fleet[0];
  const placed = await adm.place({ leaseId: owner.lease.leaseId, data: randomBytes(50_000) });
  assert.equal(placed.ok, true, JSON.stringify(placed));
  assert.equal(readState(storeDir).version, 6);
  assert.equal(readState(storeDir).leases[owner.lease.leaseId].usedBytes, 50_000);

  const restarted = admission(issuer, storeDir);
  assert.equal(restarted.leaseOf(owner.peer.nodeId).usedBytes, 50_000);
  const over = await restarted.place({ leaseId: owner.lease.leaseId, data: randomBytes(10_001) });
  assert.equal(over.ok, false);
  assert.equal(over.reason, 'quota-exceeded');
  assert.equal(restarted.leaseOf(owner.peer.nodeId).usedBytes, 50_000);
});

test('Q2: peer instance sees spent quota; its over-quota place charges nothing', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const a = admission(issuer, storeDir);
  const fleet = admitFleet(a, issuer);
  const owner = fleet[0];
  assert.equal((await a.place({ leaseId: owner.lease.leaseId, data: randomBytes(55_000) })).ok, true);

  const b = admission(issuer, storeDir);
  const over = await b.place({ leaseId: owner.lease.leaseId, data: randomBytes(5_001) });
  assert.equal(over.ok, false);
  assert.equal(over.reason, 'quota-exceeded');
  assert.equal(readState(storeDir).leases[owner.lease.leaseId].usedBytes, 55_000);
  assert.equal(b.manifest(over.manifestId), null);
});

test('Q3: sample credit persists, sample key recorded once, re-probe credits 0', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const adm = admission(issuer, storeDir);
  const fleet = admitFleet(adm, issuer);
  const placed = await adm.place({ leaseId: fleet[0].lease.leaseId, data: randomBytes(50_000) });
  assert.equal(placed.ok, true, JSON.stringify(placed));

  const first = await adm.verifyHolderSample(
    { manifestId: placed.manifestId, index: 0, challenge: CHALLENGE });
  assert.equal(first.ok, true);
  assert.ok(first.creditedBytes > 0);
  const holderId = placed.holders[0];
  const state = readState(storeDir);
  assert.equal(state.creditedSamples.length, 1);
  const holderLease = Object.values(state.leases).find(l => l.subjectNodeId === holderId);
  assert.equal(holderLease.creditedBytes, first.creditedBytes);

  const again = await adm.verifyHolderSample(
    { manifestId: placed.manifestId, index: 0, challenge: CHALLENGE });
  assert.equal(again.creditedBytes, 0);
  assert.equal(readState(storeDir).creditedSamples.length, 1);

  const restarted = admission(issuer, storeDir);
  assert.equal(restarted.leaseOf(holderId).creditedBytes, first.creditedBytes);
});

test('Q4: v1 store migrates to current schema on write; corrupt accounting fails closed', async t => {
  const dir = tmp(t);
  const storeDir = path.join(dir, 'store');
  mkdirSync(storeDir, { recursive: true });
  const issuer = createNodeIdentity();
  const old = createNodeIdentity();
  const v1 = {
    version: 1, nullifiers: [],
    leases: { ['a'.repeat(64)]: {
      leaseId: 'a'.repeat(64), subjectNodeId: old.nodeId, failureDomain: 'old',
      quotaBytes: 1000, issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 } },
  };
  writeFileSync(path.join(storeDir, 'admission.json'), JSON.stringify(v1));
  const adm = admission(issuer, storeDir);
  assert.equal(adm.leaseOf(old.nodeId).usedBytes, 0);
  redeem(adm, issuer, createNodeIdentity(), { failureDomain: 'new' });
  const migrated = readState(storeDir);
  assert.equal(migrated.version, 6);
  assert.deepEqual(migrated.creditedSamples, []);
  assert.equal(migrated.leases['a'.repeat(64)].usedBytes, 0);

  // usedBytes above quota is corrupt: fail closed, bytes untouched.
  const corruptDir = path.join(dir, 'corrupt');
  mkdirSync(corruptDir, { recursive: true });
  const corrupt = JSON.stringify({
    version: 2, nullifiers: [], creditedSamples: [],
    leases: { ['b'.repeat(64)]: {
      leaseId: 'b'.repeat(64), subjectNodeId: old.nodeId, failureDomain: 'x',
      quotaBytes: 10, usedBytes: 11, creditedBytes: 0,
      issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 } },
  });
  writeFileSync(path.join(corruptDir, 'admission.json'), corrupt);
  const blocked = admission(issuer, corruptDir);
  assert.equal(blocked.isAdmitted(old.nodeId), false);
  assert.equal(blocked.leaseOf(old.nodeId), null);
  assert.equal(readFileSync(path.join(corruptDir, 'admission.json'), 'utf8'), corrupt);
});

test('Q5: busy store during place charge rolls back shards and charges nothing', async t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const adm = admission(issuer, storeDir, { admissionLockWaitMs: 50 });
  const fleet = admitFleet(adm, issuer);
  // Live-pid lock holder: charge transaction must fail closed as busy.
  writeFileSync(path.join(storeDir, '.admission.lock'),
    JSON.stringify({ pid: process.pid, token: 'held', createdAt: Date.now() }));
  const result = await adm.place({ leaseId: fleet[0].lease.leaseId, data: randomBytes(10_000) });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'admission-store-busy');
  assert.equal(adm.manifest(result.manifestId), null);
  rmSync(path.join(storeDir, '.admission.lock'));
  assert.equal(adm.leaseOf(fleet[0].peer.nodeId).usedBytes, 0);
  assert.equal(readState(storeDir).leases[fleet[0].lease.leaseId].usedBytes, 0);
});
