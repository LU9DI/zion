import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import {
  createStoreVoucher, createRedemptionProof, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Criteria V1-V6 pre-registered in docs/VOUCHER_STORE_ADMISSION.md.
// Revocation is operator-local (no wire message): a revoked subject
// loses admission at once and cannot bypass with a stockpiled voucher.
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const CHALLENGE = 'ab'.repeat(16);
const entry = (issuer, policy = {}) =>
  ({ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem, ...policy });
function admission(issuers, options = {}) {
  return new VoucherStoreAdmission({
    enabled: true, trustedIssuers: issuers, now: () => NOW,
    leaseTtlMs: 10_000, ...options });
}
function args(issuer, subject, { quotaBytes = 1_000_000, ...rest } = {}) {
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes,
    issuedAt: NOW - 1000, expiresAt: NOW + DAY });
  return { voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    ...rest };
}

test('V1+V6: revoke ends admission; presentations unburned; reinstate restores, expiry does not', async () => {
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  let now = NOW;
  const adm = admission([entry(issuer)], { now: () => now });
  const first = args(issuer, subject, { failureDomain: 'd1' });
  assert.equal(adm.redeem(first).ok, true);
  assert.equal(adm.isAdmitted(subject.nodeId), true);

  assert.deepEqual(adm.revokeSubject(subject.nodeId),
    { ok: true, subjectNodeId: subject.nodeId, revoked: true });
  assert.equal(adm.isAdmitted(subject.nodeId), false);
  assert.equal(adm.leaseOf(subject.nodeId).revoked, true);
  assert.equal((await adm.place({
    leaseId: adm.leaseOf(subject.nodeId).leaseId, data: randomBytes(100) })).reason,
  'lease-not-active');
  assert.notEqual(adm.electCoordinator('cd'.repeat(32), 0), subject.nodeId);

  // Fresh, renewal, and reconnect (same voucher) all reject unburned.
  const fresh = args(issuer, subject);
  const before = adm.stateDigest();
  assert.equal(adm.redeem(fresh).reason, 'subject-revoked');
  assert.equal(adm.redeem({ ...fresh, renewLease: true }).reason, 'subject-revoked');
  assert.equal(adm.redeem(first).reason, 'subject-revoked');
  assert.equal(adm.stateDigest(), before);

  // Repeat/invalid revocation mutates nothing.
  assert.equal(adm.revokeSubject(subject.nodeId).reason, 'already-revoked');
  assert.equal(adm.revokeSubject('nope').reason, 'invalid-subject');
  assert.equal(adm.stateDigest(), before);

  // Reinstate: admission back, and the unburned voucher renews.
  assert.equal(adm.reinstateSubject(subject.nodeId).ok, true);
  assert.equal(adm.isAdmitted(subject.nodeId), true);
  assert.equal(adm.leaseOf(subject.nodeId).revoked, false);
  assert.equal(adm.redeem({ ...fresh, renewLease: true }).ok, true);
  assert.equal(adm.reinstateSubject(subject.nodeId).reason, 'not-revoked');

  // V6: revoke + reinstate after expiry resurrects nothing.
  assert.equal(adm.revokeSubject(subject.nodeId).ok, true);
  now = NOW + 30_000; // past renewed expiry (NOW+20_000)
  assert.equal(adm.reinstateSubject(subject.nodeId).ok, true);
  assert.equal(adm.isAdmitted(subject.nodeId), false);

  // Disabled instance rejects without mutation.
  const off = new VoucherStoreAdmission({ enabled: false });
  const offBefore = off.stateDigest();
  assert.equal(off.revokeSubject(subject.nodeId).reason, 'disabled');
  assert.equal(off.stateDigest(), offBefore);
});

test('V2: revocation persists (schema v7), binds second instance, corrupt fails closed, v5 migrates', t => {
  const dir = mkdtempSync(path.join(tmpdir(), 'zion-revoke-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storeDir = path.join(dir, 'store');
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const adm = admission([entry(issuer)], { admissionStoreDir: storeDir });
  assert.equal(adm.redeem(args(issuer, subject)).ok, true);
  assert.equal(adm.revokeSubject(subject.nodeId).ok, true);
  const file = path.join(storeDir, 'admission.json');
  const state = JSON.parse(readFileSync(file, 'utf8'));
  assert.equal(state.version, 7);
  assert.deepEqual(state.revokedSubjects, [subject.nodeId]);

  // Restart + second instance: revoked, fresh voucher unburned.
  const restarted = admission([entry(issuer)], { admissionStoreDir: storeDir });
  assert.equal(restarted.isAdmitted(subject.nodeId), false);
  const fresh = args(issuer, subject);
  assert.equal(restarted.redeem({ ...fresh, renewLease: true }).reason, 'subject-revoked');
  assert.equal(adm.reinstateSubject(subject.nodeId).ok, true);
  assert.equal(restarted.isAdmitted(subject.nodeId), true);
  assert.equal(restarted.redeem({ ...fresh, renewLease: true }).ok, true);

  // Corrupt revoked set: fail closed, byte-unchanged.
  const corrupt = JSON.parse(readFileSync(file, 'utf8'));
  corrupt.revokedSubjects = [subject.nodeId, subject.nodeId];
  writeFileSync(file, `${JSON.stringify(corrupt)}\n`);
  const bytes = readFileSync(file);
  assert.equal(restarted.isAdmitted(subject.nodeId), false);
  assert.equal(restarted.revokeSubject(subject.nodeId).reason, 'admission-store-unavailable');
  assert.ok(readFileSync(file).equals(bytes));

  // v5 file (no revokedSubjects) reads and migrates on write.
  const v5 = JSON.parse(readFileSync(file, 'utf8'));
  v5.version = 5;
  delete v5.revokedSubjects;
  delete v5.revokedIssuers;
  writeFileSync(file, `${JSON.stringify(v5)}\n`);
  const migrated = admission([entry(issuer)], { admissionStoreDir: storeDir });
  assert.equal(migrated.isAdmitted(subject.nodeId), true);
  assert.equal(migrated.revokeSubject(subject.nodeId).ok, true);
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).version, 7);
});

test('V3: revocation frees per-issuer capacity', () => {
  const issuer = createNodeIdentity();
  const a = createNodeIdentity();
  const b = createNodeIdentity();
  const adm = admission([entry(issuer, { maxActiveLeases: 1 })]);
  assert.equal(adm.redeem(args(issuer, a)).ok, true);
  assert.equal(adm.redeem(args(issuer, b)).reason, 'issuer-lease-limit-reached');
  assert.equal(adm.revokeSubject(a.nodeId).ok, true);
  assert.equal(adm.redeem(args(issuer, b)).ok, true);
});

test('V4: repair replaces exactly revoked holders, no credit, byte-identical recovery', async () => {
  const issuer = createNodeIdentity();
  const adm = admission([entry(issuer)], { leaseTtlMs: DAY });
  const fleet = Array.from({ length: 26 }, (_, i) => {
    const peer = createNodeIdentity();
    const result = adm.redeem(args(issuer, peer,
      { quotaBytes: 10_000_000, failureDomain: `domain-${i}` }));
    assert.equal(result.ok, true, JSON.stringify(result));
    return peer;
  });
  const data = randomBytes(80_000);
  const placed = await adm.place({ leaseId: adm.leaseOf(fleet[0].nodeId).leaseId, data });
  assert.equal(placed.ok, true, JSON.stringify(placed));
  const revoked = placed.holders.slice(0, 3);
  for (const nodeId of revoked) assert.equal(adm.revokeSubject(nodeId).ok, true);

  // Revoked holder earns no sample credit.
  const manifestBefore = adm.manifest(placed.manifestId);
  const revokedShard = manifestBefore.shards.find(s => revoked.includes(s.nodeId));
  const sample = await adm.verifyHolderSample({
    manifestId: placed.manifestId, index: revokedShard.index, challenge: 'ef'.repeat(16) });
  assert.equal(sample.ok, false);
  assert.equal(sample.creditedBytes, 0);

  const coordinator = adm.electCoordinator(placed.manifestId, 1);
  assert.ok(coordinator && !revoked.includes(coordinator));
  const repaired = await adm.repair(
    { manifestId: placed.manifestId, epoch: 1, coordinatorNodeId: coordinator });
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.equal(repaired.repaired, 3);
  const manifest = adm.manifest(placed.manifestId);
  assert.equal(manifest.shards.length, 20);
  for (const shard of manifest.shards) {
    assert.equal(revoked.includes(shard.nodeId), false);
    assert.equal(adm.isAdmitted(shard.nodeId), true);
  }
  const recovered = await adm.recover(placed.manifestId);
  assert.equal(recovered.ok, true);
  assert.ok(recovered.data.equals(data));
});

test('V5: wire presentation by revoked subject fails closed; reinstate admits same voucher', async t => {
  const genesis = {
    schemaVersion: 1, networkName: 'Zion revocation wire test', protocolMajor: 1,
    genesisTime: 1800000000, serialization: 'canonical-json-v1',
    crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256', aead: 'AES-256-GCM' },
    contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
    erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10, parityShards: 20 },
    limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
    replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
    rules: { gossipIsDiscoveryOnly: true, localResourceLimitsAreAuthoritative: true, breakingChangesRequireNewNetwork: true },
  };
  const issuer = createNodeIdentity();
  const adm = new VoucherStoreAdmission({
    enabled: true, trustedIssuers: [entry(issuer)], leaseTtlMs: 60_000 });
  const server = new PeerTransport({
    identity: createNodeIdentity(), protocolGenesis: genesis, storeVoucherAdmission: adm });
  const address = await server.listen();
  t.after(() => server.close());
  const clientIdentity = createNodeIdentity();
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: clientIdentity.nodeId, quotaBytes: 500_000 });
  const receipts = [];
  const client = new PeerTransport({
    identity: clientIdentity, protocolGenesis: genesis,
    storeVoucherRedemption: { voucher, requestLeaseReceipt: true },
    onStoreLeaseReceipt: r => receipts.push(r) });
  t.after(() => client.close());
  const waitFor = async fn => {
    const start = Date.now();
    while (!fn()) {
      if (Date.now() - start > 5000) throw new Error('waitFor timed out');
      await new Promise(r => setTimeout(r, 10));
    }
  };

  assert.equal(adm.revokeSubject(clientIdentity.nodeId).ok, true);
  const blocked = await client.connect('127.0.0.1', address.port);
  await waitFor(() => blocked.destroyed);
  assert.equal(adm.isAdmitted(clientIdentity.nodeId), false);
  assert.equal(receipts.length, 0);

  assert.equal(adm.reinstateSubject(clientIdentity.nodeId).ok, true);
  const admitted = await client.connect('127.0.0.1', address.port);
  await waitFor(() => adm.isAdmitted(clientIdentity.nodeId));
  await waitFor(() => receipts.length === 1);
  admitted.destroy();
});
