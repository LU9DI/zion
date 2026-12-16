import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createNodeIdentity } from '../src/peer-security.js';
import {
  createStoreVoucher, createRedemptionProof, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

const NOW = 1_800_000_000_000;
const CHALLENGE = 'ab'.repeat(16);

function harness({ enabled = true, issuers = true, ...options } = {}) {
  const issuer = createNodeIdentity();
  let now = NOW;
  const admission = new VoucherStoreAdmission({
    enabled,
    trustedIssuers: issuers ? [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }] : [],
    now: () => now,
    ...options,
  });
  return { issuer, admission, setNow: value => { now = value; } };
}

function redeem(admission, issuer, subject, { quotaBytes = 1_000_000, failureDomain, ...voucherFields } = {}) {
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes,
    issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000, ...voucherFields });
  return admission.redeem({
    voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }),
    failureDomain });
}

// Admit `count` peers, each in its own failure domain; returns identities.
function admitFleet(admission, issuer, count, quotaBytes = 10_000_000) {
  return Array.from({ length: count }, (_, i) => {
    const peer = createNodeIdentity();
    const result = redeem(admission, issuer, peer, { quotaBytes, failureDomain: `domain-${i}` });
    assert.equal(result.ok, true, JSON.stringify(result));
    return { identity: peer, lease: result.lease };
  });
}

test('disabled by default and enabled-without-issuers fail closed with zero mutation', async () => {
  const subject = createNodeIdentity();
  for (const options of [{ enabled: false }, { enabled: true, issuers: false }]) {
    const { issuer, admission } = harness(options);
    const before = admission.stateDigest();
    const result = redeem(admission, issuer, subject);
    assert.equal(result.ok, false);
    assert.equal(result.reason, options.enabled ? 'no-trusted-issuers' : 'disabled');
    assert.equal(admission.isAdmitted(subject.nodeId), false);
    assert.equal((await admission.place({ leaseId: 'x', data: randomBytes(100) })).ok, false);
    assert.equal(admission.stateDigest(), before);
  }
  // Default constructor: opt-in off.
  assert.equal(new VoucherStoreAdmission().enabled, false);
});

test('replay: 1000 redemptions of one voucher yield exactly 1 lease, 0 double credit', async () => {
  const { issuer, admission } = harness();
  const subject = createNodeIdentity();
  const voucher = createStoreVoucher({ issuerIdentity: issuer, subjectNodeId: subject.nodeId,
    quotaBytes: 5000, issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 });
  const args = { voucher, subjectPublicKeyPem: subject.publicKeyPem, challenge: CHALLENGE,
    proof: createRedemptionProof(subject, { voucherId: voucher.id, challenge: CHALLENGE }) };
  let granted = 0;
  for (let i = 0; i < 1000; i++) if (admission.redeem(args).ok) granted++;
  assert.equal(granted, 1);
  const lease = admission.leaseOf(subject.nodeId);
  assert.equal(lease.quotaBytes, 5000);
  assert.equal(lease.creditedBytes, 0);
  // Sybil fairness: same voucher presented by another identity gains nothing.
  const sybil = createNodeIdentity();
  const before = admission.stateDigest();
  const stolen = admission.redeem({ voucher, subjectPublicKeyPem: sybil.publicKeyPem,
    challenge: CHALLENGE,
    proof: createRedemptionProof(sybil, { voucherId: voucher.id, challenge: CHALLENGE }) });
  assert.equal(stolen.ok, false);
  assert.equal(admission.leaseOf(sybil.nodeId), null);
  assert.equal(admission.stateDigest(), before);
});

test('forged/expired/wrong-subject/wrong-scope/over-quota: 100% rejected, 0 mutation', () => {
  const { issuer, admission } = harness();
  const subject = createNodeIdentity();
  const other = createNodeIdentity();
  const strangerIssuer = createNodeIdentity();
  const base = createStoreVoucher({ issuerIdentity: issuer, subjectNodeId: subject.nodeId,
    quotaBytes: 5000, issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 });
  const proofFor = (identity, voucher) =>
    createRedemptionProof(identity, { voucherId: voucher.id, challenge: CHALLENGE });
  const cases = [
    ['tampered quota', { voucher: { ...base, quotaBytes: 999_999 },
      subjectPublicKeyPem: subject.publicKeyPem, proof: proofFor(subject, base) }],
    ['tampered signature', { voucher: { ...base, signature: Buffer.alloc(64, 7).toString('base64') },
      subjectPublicKeyPem: subject.publicKeyPem, proof: proofFor(subject, base) }],
    ['untrusted issuer', (() => {
      const voucher = createStoreVoucher({ issuerIdentity: strangerIssuer,
        subjectNodeId: subject.nodeId, quotaBytes: 5000,
        issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 });
      return { voucher, subjectPublicKeyPem: subject.publicKeyPem, proof: proofFor(subject, voucher) };
    })()],
    ['expired', (() => {
      const voucher = createStoreVoucher({ issuerIdentity: issuer, subjectNodeId: subject.nodeId,
        quotaBytes: 5000, issuedAt: NOW - 86_400_000, expiresAt: NOW - 1000 });
      return { voucher, subjectPublicKeyPem: subject.publicKeyPem, proof: proofFor(subject, voucher) };
    })()],
    ['wrong subject key', { voucher: base, subjectPublicKeyPem: other.publicKeyPem,
      proof: proofFor(other, base) }],
    ['bad possession proof', { voucher: base, subjectPublicKeyPem: subject.publicKeyPem,
      proof: proofFor(other, base) }],
    ['wrong scope', { voucher: { ...base, scope: 'relay' },
      subjectPublicKeyPem: subject.publicKeyPem, proof: proofFor(subject, base) }],
    ['extra field', { voucher: { ...base, admin: true },
      subjectPublicKeyPem: subject.publicKeyPem, proof: proofFor(subject, base) }],
    ['over quota request', { voucher: base, subjectPublicKeyPem: subject.publicKeyPem,
      proof: proofFor(subject, base), requestedBytes: 5001 }],
  ];
  for (const [name, args] of cases) {
    const before = admission.stateDigest();
    const result = admission.redeem({ challenge: CHALLENGE, ...args });
    assert.equal(result.ok, false, name);
    assert.equal(admission.stateDigest(), before, `${name} mutated state`);
  }
  // The genuine voucher still redeems afterwards: rejections burned nothing.
  assert.equal(admission.redeem({ voucher: base, subjectPublicKeyPem: subject.publicKeyPem,
    challenge: CHALLENGE, proof: proofFor(subject, base) }).ok, true);
});

test('quota: place above lease quota rejected without mutation; credit only from verified samples', async () => {
  const { issuer, admission } = harness();
  const fleet = admitFleet(admission, issuer, 24, 60_000);
  const owner = fleet[0];
  const before = admission.stateDigest();
  const tooBig = await admission.place({ leaseId: owner.lease.leaseId, data: randomBytes(60_001) });
  assert.equal(tooBig.ok, false);
  assert.equal(tooBig.reason, 'quota-exceeded');
  assert.equal(admission.stateDigest(), before);

  const data = randomBytes(50_000);
  const placed = await admission.place({ leaseId: owner.lease.leaseId, data });
  assert.equal(placed.ok, true, JSON.stringify(placed));
  assert.equal(new Set(placed.failureDomains).size, 20); // anti-affinity
  assert.equal(admission.leaseOf(owner.identity.nodeId).usedBytes, 50_000);
  // No holder earned anything merely by being assigned a shard.
  for (const holder of placed.holders) {
    assert.equal(admission.leaseOf(holder).creditedBytes, 0);
  }
  const sample = await admission.verifyHolderSample(
    { manifestId: placed.manifestId, index: 3, challenge: 'cd'.repeat(16) });
  assert.equal(sample.ok, true);
  assert.ok(sample.creditedBytes > 0 && sample.creditedBytes <= 256);
  // Same segment re-sampled with the same challenge: no double credit.
  const again = await admission.verifyHolderSample(
    { manifestId: placed.manifestId, index: 3, challenge: 'cd'.repeat(16) });
  assert.equal(again.ok, true);
  assert.equal(again.creditedBytes, 0);
  // Corrupted holder earns nothing.
  const manifest = admission.manifest(placed.manifestId);
  admission.dropHolder(manifest.shards[4].nodeId);
  const dead = await admission.verifyHolderSample(
    { manifestId: placed.manifestId, index: 4, challenge: 'ef'.repeat(16) });
  assert.equal(dead.ok, false);
  assert.equal(dead.creditedBytes, 0);
});

test('chaos: kill 10 of 20 holders reconstructs byte-identical; kill 11 fails explicitly', async () => {
  const { issuer, admission } = harness();
  const fleet = admitFleet(admission, issuer, 24);
  const data = randomBytes(123_457);
  const placed = await admission.place({ leaseId: fleet[0].lease.leaseId, data });
  assert.equal(placed.ok, true);
  for (const holder of placed.holders.slice(0, 10)) admission.dropHolder(holder);
  const recovered = await admission.recover(placed.manifestId);
  assert.equal(recovered.ok, true);
  assert.ok(recovered.data.equals(data));
  admission.dropHolder(placed.holders[10]);
  const failed = await admission.recover(placed.manifestId);
  assert.equal(failed.ok, false);
  assert.equal(failed.reason, 'insufficient-valid-shards');
  assert.equal(failed.validShards, 9);
});

test('repair: kill 5, back to 20 admitted domains, bytes <= 1.2x theoretical, <= 1 coordinator', async () => {
  const { issuer, admission } = harness();
  const fleet = admitFleet(admission, issuer, 30);
  const data = randomBytes(200_000);
  const placed = await admission.place({ leaseId: fleet[0].lease.leaseId, data });
  assert.equal(placed.ok, true);
  for (const holder of placed.holders.slice(0, 5)) admission.dropHolder(holder);

  const epoch = 1;
  const coordinator = admission.electCoordinator(placed.manifestId, epoch);
  assert.ok(coordinator);
  // Deterministic: same manifest+epoch elects the same coordinator, and
  // every non-elected admitted peer is refused without mutation.
  assert.equal(admission.electCoordinator(placed.manifestId, epoch), coordinator);
  let acceptedCoordinators = 0;
  for (const peer of fleet) {
    if (peer.identity.nodeId === coordinator) continue;
    const before = admission.stateDigest();
    const refused = await admission.repair(
      { manifestId: placed.manifestId, epoch, coordinatorNodeId: peer.identity.nodeId });
    assert.equal(refused.ok, false);
    assert.equal(refused.reason, 'not-coordinator');
    assert.equal(admission.stateDigest(), before);
  }
  const repaired = await admission.repair(
    { manifestId: placed.manifestId, epoch, coordinatorNodeId: coordinator });
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  acceptedCoordinators++;
  assert.equal(acceptedCoordinators, 1);
  assert.equal(repaired.repaired, 5);
  assert.ok(repaired.transferRatio <= 1.2, `ratio ${repaired.transferRatio}`);

  const manifest = admission.manifest(placed.manifestId);
  assert.equal(manifest.shards.length, 20);
  assert.equal(new Set(manifest.shards.map(s => s.nodeId)).size, 20);
  assert.equal(new Set(manifest.shards.map(s => s.failureDomain)).size, 20);
  for (const shard of manifest.shards) assert.equal(admission.isAdmitted(shard.nodeId), true);
  const recovered = await admission.recover(placed.manifestId);
  assert.equal(recovered.ok, true);
  assert.ok(recovered.data.equals(data));
});

test('repair rate limit and non-admitted targets fail closed', async () => {
  const { issuer, admission } = harness({ repairMaxPerWindow: 1, repairWindowMs: 3_600_000 });
  const fleet = admitFleet(admission, issuer, 26);
  const data = randomBytes(80_000);
  const placed = await admission.place({ leaseId: fleet[0].lease.leaseId, data });
  assert.equal(placed.ok, true);
  for (const holder of placed.holders.slice(0, 3)) admission.dropHolder(holder);
  const first = await admission.repair({ manifestId: placed.manifestId, epoch: 1,
    coordinatorNodeId: admission.electCoordinator(placed.manifestId, 1) });
  assert.equal(first.ok, true, JSON.stringify(first));
  // Kill 3 current holders; a second repair inside the window is limited.
  const manifest = admission.manifest(placed.manifestId);
  for (const shard of manifest.shards.slice(0, 3)) admission.dropHolder(shard.nodeId);
  const before = admission.stateDigest();
  const limited = await admission.repair({ manifestId: placed.manifestId, epoch: 2,
    coordinatorNodeId: admission.electCoordinator(placed.manifestId, 2) });
  assert.equal(limited.ok, false);
  assert.equal(limited.reason, 'repair-rate-limited');
  assert.equal(admission.stateDigest(), before);
});

test('expired lease is no longer admitted and cannot place', async () => {
  const { issuer, admission, setNow } = harness({ leaseTtlMs: 60_000 });
  const fleet = admitFleet(admission, issuer, 21);
  assert.equal(admission.isAdmitted(fleet[0].identity.nodeId), true);
  setNow(NOW + 61_000);
  assert.equal(admission.isAdmitted(fleet[0].identity.nodeId), false);
  const result = await admission.place({ leaseId: fleet[0].lease.leaseId, data: randomBytes(1000) });
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'lease-not-active');
});
