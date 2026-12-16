import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import {
  createStoreVoucher, createRedemptionProof, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Criteria I1-I3 pre-registered in docs/VOUCHER_STORE_ADMISSION.md.
// Issuer revocation is operator-local incident response (no wire
// message): new trust stops at once, existing leases run to expiry.
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const CHALLENGE = 'ab'.repeat(16);
const entry = issuer => ({ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem });
function admission(issuers, options = {}) {
  return new VoucherStoreAdmission({
    enabled: true, trustedIssuers: issuers, now: () => NOW,
    leaseTtlMs: 10_000, ...options });
}
function args(issuer, subject, rest = {}) {
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes: 1_000_000,
    issuedAt: NOW - 1000, expiresAt: NOW + DAY });
  return { voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    ...rest };
}

test('I1: revoke blocks fresh+renewal unburned, existing lease stays, invalid mutates nothing', () => {
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const other = createNodeIdentity();
  let now = NOW;
  const adm = admission([entry(issuer)], { now: () => now });
  assert.equal(adm.redeem(args(issuer, subject)).ok, true);

  assert.deepEqual(adm.revokeIssuer(issuer.nodeId),
    { ok: true, issuerNodeId: issuer.nodeId, revoked: true });
  // Existing lease: still admitted until expiry (no mass eviction).
  assert.equal(adm.isAdmitted(subject.nodeId), true);
  assert.equal(adm.leaseOf(subject.nodeId).issuerRevoked, true);

  const fresh = args(issuer, other);
  const renewal = args(issuer, subject, { renewLease: true });
  const before = adm.stateDigest();
  assert.equal(adm.redeem(fresh).reason, 'issuer-revoked');
  assert.equal(adm.redeem(renewal).reason, 'issuer-revoked');
  assert.equal(adm.revokeIssuer(issuer.nodeId).reason, 'already-revoked');
  assert.equal(adm.revokeIssuer('nope').reason, 'invalid-issuer');
  assert.equal(adm.revokeIssuer(createNodeIdentity().nodeId).reason, 'unknown-issuer');
  assert.equal(adm.stateDigest(), before);

  // Reinstatement restores the same unburned vouchers.
  assert.equal(adm.reinstateIssuer(issuer.nodeId).ok, true);
  assert.equal(adm.reinstateIssuer(issuer.nodeId).reason, 'not-revoked');
  assert.equal(adm.redeem(fresh).ok, true);
  assert.equal(adm.redeem(renewal).ok, true);

  // Revoked again: admission ends only at lease expiry.
  assert.equal(adm.revokeIssuer(issuer.nodeId).ok, true);
  now = NOW + 30_000; // past renewed expiry (NOW+20_000)
  assert.equal(adm.isAdmitted(subject.nodeId), false);

  const off = new VoucherStoreAdmission({ enabled: false });
  const offBefore = off.stateDigest();
  assert.equal(off.revokeIssuer(issuer.nodeId).reason, 'disabled');
  assert.equal(off.stateDigest(), offBefore);
});

test('I2: revocation persists (schema v7), binds second instance, corrupt fails closed, v6 migrates', t => {
  const dir = mkdtempSync(path.join(tmpdir(), 'zion-issuer-revoke-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storeDir = path.join(dir, 'store');
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const adm = admission([entry(issuer)], { admissionStoreDir: storeDir });
  assert.equal(adm.redeem(args(issuer, subject)).ok, true);
  assert.equal(adm.revokeIssuer(issuer.nodeId).ok, true);
  const file = path.join(storeDir, 'admission.json');
  const state = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(state.version, 7);
  assert.deepEqual(state.revokedIssuers, [issuer.nodeId]);

  // Restart + second instance: existing lease admitted, fresh unburned.
  const restarted = admission([entry(issuer)], { admissionStoreDir: storeDir });
  assert.equal(restarted.isAdmitted(subject.nodeId), true);
  const fresh = args(issuer, createNodeIdentity());
  assert.equal(restarted.redeem(fresh).reason, 'issuer-revoked');
  assert.equal(adm.reinstateIssuer(issuer.nodeId).ok, true);
  assert.equal(restarted.redeem(fresh).ok, true);

  // Corrupt revoked set: fail closed, byte-unchanged.
  const corrupt = JSON.parse(readFileSync(file, 'utf8'));
  corrupt.revokedIssuers = [issuer.nodeId, issuer.nodeId];
  writeFileSync(file, `${JSON.stringify(corrupt)}\n`);
  const bytes = readFileSync(file);
  assert.equal(restarted.isAdmitted(subject.nodeId), false);
  assert.equal(restarted.revokeIssuer(issuer.nodeId).reason, 'admission-store-unavailable');
  assert.ok(readFileSync(file).equals(bytes));

  // v6 file (no revokedIssuers) reads and migrates on write.
  const v6 = JSON.parse(readFileSync(file, 'utf8'));
  v6.version = 6;
  delete v6.revokedIssuers;
  writeFileSync(file, `${JSON.stringify(v6)}\n`);
  const migrated = admission([entry(issuer)], { admissionStoreDir: storeDir });
  assert.equal(migrated.isAdmitted(subject.nodeId), true);
  assert.equal(migrated.revokeIssuer(issuer.nodeId).ok, true);
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).version, 7);

  // I3 (persisted half): reinstate works after issuer leaves config.
  const noIssuer = admission([], { admissionStoreDir: storeDir });
  assert.equal(noIssuer.reinstateIssuer(issuer.nodeId).ok, true);
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).revokedIssuers, []);
});

test('I3: other issuer unaffected, incl. renewal of lease minted by revoked issuer', () => {
  const bad = createNodeIdentity();
  const good = createNodeIdentity();
  const subject = createNodeIdentity();
  const adm = admission([entry(bad), entry(good)]);
  assert.equal(adm.redeem(args(bad, subject)).ok, true);
  assert.equal(adm.revokeIssuer(bad.nodeId).ok, true);
  assert.equal(adm.redeem(args(bad, createNodeIdentity())).reason, 'issuer-revoked');
  assert.equal(adm.redeem(args(good, createNodeIdentity())).ok, true);
  const renewed = adm.redeem(args(good, subject, { renewLease: true }));
  assert.equal(renewed.ok, true);
  assert.equal(renewed.lease.issuerNodeId, good.nodeId);
  assert.equal(renewed.lease.issuerRevoked, false);
});
