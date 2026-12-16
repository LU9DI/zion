import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import {
  createStoreVoucher, createRedemptionProof, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Criteria R1-R6 pre-registered in docs/VOUCHER_STORE_ADMISSION.md.
// Renewal is opt-in: only a fresh voucher presented with renewLease
// replaces the active lease; anything else keeps previous behavior.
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
function args(issuer, subject, { quotaBytes = 1000, expiresAt = NOW + DAY, ...rest } = {}) {
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes,
    issuedAt: NOW - 1000, expiresAt });
  return { voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    ...rest };
}

test('R1+R2+R3: renewal extends stacked; no flag idempotent; bad renewals unburned', () => {
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const adm = admission([entry(issuer)]);
  const first = adm.redeem(args(issuer, subject, { failureDomain: 'd1' }));
  assert.equal(first.ok, true);
  assert.equal(first.renewed, false);
  assert.equal(first.lease.expiresAt, NOW + 10_000);

  // R2: fresh voucher without renewLease -> already-admitted, unburned.
  const second = args(issuer, subject);
  assert.equal(adm.redeem(second).reason, 'already-admitted');
  // R1: same voucher with renewLease stacks from old expiry.
  const renewed = adm.redeem({ ...second, renewLease: true });
  assert.equal(renewed.ok, true, JSON.stringify(renewed));
  assert.equal(renewed.renewed, true);
  assert.notEqual(renewed.lease.leaseId, first.lease.leaseId);
  assert.equal(renewed.lease.expiresAt, NOW + 20_000);
  assert.equal(renewed.lease.failureDomain, 'd1');
  assert.equal(adm.leaseOf(subject.nodeId).leaseId, renewed.lease.leaseId);

  // R3: replay of the consumed renewal voucher, and a renewal capped
  // by a short voucher expiry (not extending) burns nothing.
  const before = adm.stateDigest();
  assert.equal(adm.redeem({ ...second, renewLease: true }).reason, 'replay');
  const short = args(issuer, subject, { expiresAt: NOW + 15_000 });
  assert.equal(adm.redeem({ ...short, renewLease: true }).reason, 'renewal-not-extending');
  const wrongDomain = args(issuer, subject, { failureDomain: 'd2' });
  assert.equal(adm.redeem({ ...wrongDomain, renewLease: true }).reason,
    'renewal-failure-domain-mismatch');
  assert.equal(adm.stateDigest(), before);
});

test('R3+R4: persisted renewal carries accounting, survives restart, replay rejected', t => {
  const dir = mkdtempSync(path.join(tmpdir(), 'zion-renewal-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const storeDir = path.join(dir, 'store');
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const adm = admission([entry(issuer)], { admissionStoreDir: storeDir });
  const first = adm.redeem(args(issuer, subject));
  assert.equal(first.ok, true);
  // Seed accounting as place/sample-credit would have committed it.
  const file = path.join(storeDir, 'admission.json');
  const state = JSON.parse(readFileSync(file, 'utf8'));
  state.leases[first.lease.leaseId].usedBytes = 400;
  state.leases[first.lease.leaseId].creditedBytes = 300;
  writeFileSync(file, JSON.stringify(state));

  const small = args(issuer, subject, { quotaBytes: 300 });
  assert.equal(adm.redeem({ ...small, renewLease: true }).reason, 'renewal-quota-below-used');
  const renewal = args(issuer, subject, { quotaBytes: 2000 });
  const renewed = adm.redeem({ ...renewal, renewLease: true });
  assert.equal(renewed.ok, true, JSON.stringify(renewed));
  assert.equal(renewed.lease.usedBytes, 400);
  assert.equal(renewed.lease.creditedBytes, 300);
  assert.equal(renewed.lease.quotaBytes, 2000);
  assert.equal(renewed.lease.expiresAt, NOW + 20_000);

  const restarted = admission([entry(issuer)], { admissionStoreDir: storeDir });
  assert.equal(restarted.leaseOf(subject.nodeId).leaseId, renewed.lease.leaseId);
  assert.equal(restarted.leaseOf(subject.nodeId).usedBytes, 400);
  assert.equal(restarted.redeem({ ...renewal, renewLease: true }).reason, 'replay');
});

test('R5: issuer caps count the replacement once, not old + new', () => {
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const adm = admission([entry(issuer, { maxActiveLeases: 1, maxAggregateQuotaBytes: 1000 })]);
  assert.equal(adm.redeem(args(issuer, subject)).ok, true);
  const renewed = adm.redeem({ ...args(issuer, subject), renewLease: true });
  assert.equal(renewed.ok, true, JSON.stringify(renewed));
  // A different subject is still capped out by the single active lease.
  assert.equal(adm.redeem(args(issuer, createNodeIdentity(), { quotaBytes: 1 })).reason,
    'issuer-lease-limit-reached');
});

test('R6: non-boolean renewLease rejected in redeem and construction', () => {
  const issuer = createNodeIdentity();
  const subject = createNodeIdentity();
  const adm = admission([entry(issuer)]);
  assert.equal(adm.redeem({ ...args(issuer, subject), renewLease: 'yes' }).reason,
    'invalid-renewal');
  const genesis = {
    schemaVersion: 1, networkName: 'Zion renewal test', protocolMajor: 1,
    genesisTime: 1800000000, serialization: 'canonical-json-v1',
    crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256', aead: 'AES-256-GCM' },
    contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
    erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10, parityShards: 20 },
    limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
    replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
    rules: { gossipIsDiscoveryOnly: true, localResourceLimitsAreAuthoritative: true, breakingChangesRequireNewNetwork: true },
  };
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes: 1000 });
  assert.throws(() => new PeerTransport({
    identity: subject, protocolGenesis: genesis,
    storeVoucherRedemption: { voucher, renewLease: 'yes' } }), Error);
});

test('R1 wire: fresh voucher + renewLease + receipt shows extended lease', async t => {
  const genesis = {
    schemaVersion: 1, networkName: 'Zion renewal wire test', protocolMajor: 1,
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
  const receipts = [];
  const connectWith = async redemption => {
    const client = new PeerTransport({
      identity: clientIdentity, protocolGenesis: genesis,
      storeVoucherRedemption: { ...redemption, requestLeaseReceipt: true },
      onStoreLeaseReceipt: r => receipts.push(r) });
    t.after(() => client.close());
    const socket = await client.connect('127.0.0.1', address.port);
    const start = Date.now();
    while (receipts.length < connectWith.count + 1) {
      if (Date.now() - start > 5000) throw new Error('receipt timeout');
      await new Promise(r => setTimeout(r, 10));
    }
    connectWith.count += 1;
    socket.destroy();
    await client.close();
  };
  connectWith.count = 0;
  const voucher1 = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: clientIdentity.nodeId, quotaBytes: 500_000 });
  await connectWith({ voucher: voucher1, failureDomain: 'loopback-a' });
  const voucher2 = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: clientIdentity.nodeId, quotaBytes: 500_000 });
  await connectWith({ voucher: voucher2, renewLease: true });
  assert.equal(receipts.length, 2);
  assert.notEqual(receipts[1].leaseId, receipts[0].leaseId);
  assert.equal(receipts[1].expiresAt, receipts[0].expiresAt + 60_000);
  assert.equal(adm.leaseOf(clientIdentity.nodeId).leaseId, receipts[1].leaseId);
});
