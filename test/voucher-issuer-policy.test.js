import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import {
  createStoreVoucher, createRedemptionProof, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Criteria G1-G5 pre-registered in docs/voucher-admission-store.md
// (per-issuer policy, schema v4). Policy is opt-in operator config;
// entries without policy fields keep the previous behavior.
const NOW = 1_800_000_000_000;
const CHALLENGE = 'ab'.repeat(16);

function tmp(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'zion-issuer-policy-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
const entry = (issuer, policy = {}) =>
  ({ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem, ...policy });
function admission(issuers, { now = NOW, ...options } = {}) {
  let current = now;
  const adm = new VoucherStoreAdmission({
    enabled: true, trustedIssuers: issuers, now: () => current, ...options });
  return { adm, setNow: value => { current = value; } };
}
function redeemArgs(issuer, subject, { quotaBytes = 1000, requestedBytes, ...fields } = {}) {
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes,
    issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000, ...fields });
  return { voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    requestedBytes };
}
const redeem = (adm, issuer, subject, options) => adm.redeem(redeemArgs(issuer, subject, options));

test('G1: active-lease and aggregate caps reject without burning or mutating', () => {
  const issuer = createNodeIdentity();
  const { adm, setNow } = admission(
    [entry(issuer, { maxActiveLeases: 2, maxAggregateQuotaBytes: 1500 })],
    { leaseTtlMs: 10_000 });
  assert.equal(redeem(adm, issuer, createNodeIdentity()).ok, true);
  assert.equal(redeem(adm, issuer, createNodeIdentity(), { quotaBytes: 500 }).ok, true);
  const third = createNodeIdentity();
  const args = redeemArgs(issuer, third, { quotaBytes: 1 });
  const before = adm.stateDigest();
  assert.equal(adm.redeem(args).reason, 'issuer-lease-limit-reached');
  assert.equal(adm.stateDigest(), before);
  assert.equal(adm.isAdmitted(third.nodeId), false);
  // Capacity frees on lease expiry and the same voucher then redeems.
  setNow(NOW + 20_000);
  assert.equal(adm.redeem(args).ok, true);

  const capped = admission([entry(issuer, { maxAggregateQuotaBytes: 1500 })]).adm;
  assert.equal(redeem(capped, issuer, createNodeIdentity()).ok, true);
  const subject = createNodeIdentity();
  const over = redeemArgs(issuer, subject, { quotaBytes: 600 });
  const digest = capped.stateDigest();
  assert.equal(capped.redeem(over).reason, 'issuer-quota-limit-reached');
  assert.equal(capped.stateDigest(), digest);
  // Not burned: a partial redemption within the cap succeeds.
  assert.equal(capped.redeem({ ...over, requestedBytes: 500 }).ok, true);
  assert.equal(capped.leaseOf(subject.nodeId).issuerNodeId, issuer.nodeId);
});

test('G2: per-voucher cap and trust window bind issuance and redemption', () => {
  const issuer = createNodeIdentity();
  const perVoucher = admission([entry(issuer, { maxVoucherQuotaBytes: 400 })]).adm;
  const subject = createNodeIdentity();
  const args = redeemArgs(issuer, subject, { quotaBytes: 1000 });
  assert.equal(perVoucher.redeem(args).reason, 'issuer-voucher-quota-exceeded');
  assert.equal(perVoucher.redeem({ ...args, requestedBytes: 400 }).ok, true);

  // Redeeming before notBefore, and a voucher issued before notBefore
  // redeemed inside the window, both grant nothing.
  const early = admission([entry(issuer, { notBefore: NOW + 60_000 })]);
  assert.equal(redeem(early.adm, issuer, createNodeIdentity()).reason,
    'issuer-not-yet-trusted');
  early.setNow(NOW + 61_000);
  assert.equal(redeem(early.adm, issuer, createNodeIdentity()).reason,
    'issuer-not-yet-trusted'); // issuedAt predates the window
  const inside = createNodeIdentity();
  assert.equal(redeem(early.adm, issuer, inside,
    { issuedAt: NOW + 60_500, expiresAt: NOW + 86_400_000 }).ok, true);

  // Revocation: issued inside the window, redeemed at/after notAfter.
  const revoked = admission([entry(issuer, { notAfter: NOW + 60_000 })]);
  const stockpiled = redeemArgs(issuer, createNodeIdentity());
  revoked.setNow(NOW + 60_000);
  assert.equal(revoked.adm.redeem(stockpiled).reason, 'issuer-trust-expired');
  const fresh = admission([entry(issuer, { notAfter: NOW + 60_000 })]).adm;
  assert.equal(redeem(fresh, issuer, createNodeIdentity(),
    { issuedAt: NOW + 60_000, expiresAt: NOW + 86_400_000 }).reason,
    'issuer-trust-expired');
});

test('G3: caps hold across instances/restart via schema v4 attribution', t => {
  const storeDir = path.join(tmp(t), 'store');
  const issuer = createNodeIdentity();
  const issuers = [entry(issuer, { maxAggregateQuotaBytes: 1500 })];
  const first = admission(issuers, { admissionStoreDir: storeDir }).adm;
  assert.equal(redeem(first, issuer, createNodeIdentity()).ok, true);
  const peer = admission(issuers, { admissionStoreDir: storeDir }).adm;
  const subject = createNodeIdentity();
  const args = redeemArgs(issuer, subject, { quotaBytes: 600 });
  assert.equal(peer.redeem(args).reason, 'issuer-quota-limit-reached');
  assert.equal(peer.redeem({ ...args, requestedBytes: 500 }).ok, true);
  const state = JSON.parse(readFileSync(path.join(storeDir, 'admission.json'), 'utf8'));
  assert.equal(state.version, 6);
  assert.ok(Object.values(state.leases)
    .every(lease => lease.issuerNodeId === issuer.nodeId));
});

test('G3: legacy unattributed leases fail closed under a cap, migrate without one', t => {
  const legacy = old => JSON.stringify({
    version: 3, nullifiers: [], creditedSamples: [], manifests: {},
    leases: { ['a'.repeat(64)]: {
      leaseId: 'a'.repeat(64), subjectNodeId: old.nodeId, failureDomain: 'old',
      quotaBytes: 1000, usedBytes: 0, creditedBytes: 0,
      issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 } },
  });
  const issuer = createNodeIdentity();
  const cappedDir = path.join(tmp(t), 'capped');
  mkdirSync(cappedDir, { recursive: true });
  const bytes = legacy(createNodeIdentity());
  writeFileSync(path.join(cappedDir, 'admission.json'), bytes);
  const capped = admission([entry(issuer, { maxActiveLeases: 10 })],
    { admissionStoreDir: cappedDir }).adm;
  assert.equal(redeem(capped, issuer, createNodeIdentity()).reason,
    'issuer-policy-unattributed-leases');
  assert.equal(readFileSync(path.join(cappedDir, 'admission.json'), 'utf8'), bytes);

  const openDir = path.join(tmp(t), 'open');
  mkdirSync(openDir, { recursive: true });
  const old = createNodeIdentity();
  writeFileSync(path.join(openDir, 'admission.json'), legacy(old));
  const open = admission([entry(issuer)], { admissionStoreDir: openDir }).adm;
  assert.equal(redeem(open, issuer, createNodeIdentity()).ok, true);
  const migrated = JSON.parse(readFileSync(path.join(openDir, 'admission.json'), 'utf8'));
  assert.equal(migrated.version, 6);
  assert.equal(migrated.leases['a'.repeat(64)].issuerNodeId, null);
  assert.equal(open.leaseOf(old.nodeId).issuerNodeId, null);

  // Corrupt v4 attribution fails closed, byte-unchanged.
  const corruptDir = path.join(tmp(t), 'corrupt');
  mkdirSync(corruptDir, { recursive: true });
  const corrupt = JSON.stringify({
    version: 4, nullifiers: [], creditedSamples: [], manifests: {},
    leases: { ['b'.repeat(64)]: {
      leaseId: 'b'.repeat(64), subjectNodeId: old.nodeId, failureDomain: 'old',
      quotaBytes: 1000, usedBytes: 0, creditedBytes: 0, issuerNodeId: 'not-an-id',
      issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 } },
  });
  writeFileSync(path.join(corruptDir, 'admission.json'), corrupt);
  const blocked = admission([entry(issuer)], { admissionStoreDir: corruptDir }).adm;
  assert.equal(redeem(blocked, issuer, createNodeIdentity()).reason,
    'admission-store-unavailable');
  assert.equal(readFileSync(path.join(corruptDir, 'admission.json'), 'utf8'), corrupt);
});

test('G4: invalid or duplicate issuer policy is a construction error', () => {
  const issuer = createNodeIdentity();
  const build = issuers => () => new VoucherStoreAdmission(
    { enabled: true, trustedIssuers: issuers });
  assert.throws(build([entry(issuer), entry(issuer)]), /Invalid trusted issuer/);
  assert.throws(build([entry(issuer, { maxAggregateQuotaByte: 1 })]),
    /Invalid trusted issuer/); // mistyped cap must not mean "no cap"
  for (const policy of [{ maxActiveLeases: 0 }, { maxAggregateQuotaBytes: 1.5 },
    { maxVoucherQuotaBytes: -1 }, { notBefore: -1 },
    { notBefore: NOW, notAfter: NOW }]) {
    assert.throws(build([entry(issuer, policy)]), /Invalid trusted issuer/);
  }
  // No policy fields: previous behavior, no cap.
  const { adm } = admission([entry(issuer)]);
  for (let i = 0; i < 3; i++) {
    assert.equal(redeem(adm, issuer, createNodeIdentity()).ok, true);
  }
});

test('G5: issuers are capped independently', () => {
  const a = createNodeIdentity(), b = createNodeIdentity();
  const { adm } = admission([
    entry(a, { maxActiveLeases: 1 }), entry(b, { maxActiveLeases: 1 })]);
  assert.equal(redeem(adm, a, createNodeIdentity()).ok, true);
  assert.equal(redeem(adm, a, createNodeIdentity()).reason, 'issuer-lease-limit-reached');
  assert.equal(redeem(adm, b, createNodeIdentity()).ok, true);
});
