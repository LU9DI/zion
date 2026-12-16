import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import {
  createStoreVoucher, createHandshakeRedemptionProof, handshakeRedemptionChallenge,
  VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Pre-registered criteria (docs/VOUCHER_STORE_ADMISSION.md): a redemption
// proof is valid only for the exact handshake it was made for (network,
// both nonces, channel binding, subject = voucher subject = handshake
// peer); any change rejects with zero state mutation; loopback wire
// redemption mints exactly one lease, reconnect with an active lease is
// idempotent, and a forged presentation fails closed.

const NOW = 1_800_000_000_000;
const binding = (subject, voucher, extra = {}) => ({
  networkId: 'net-a', proverNonce: 'aa'.repeat(32), verifierNonce: 'bb'.repeat(32),
  channelBinding: null, subjectNodeId: subject.nodeId, voucherId: voucher.id, ...extra,
});

function harness() {
  const issuer = createNodeIdentity();
  const admission = new VoucherStoreAdmission({
    enabled: true,
    trustedIssuers: [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }],
    now: () => NOW,
  });
  return { issuer, admission };
}
const mint = (issuer, subject) => createStoreVoucher({
  issuerIdentity: issuer, subjectNodeId: subject.nodeId, quotaBytes: 1_000_000,
  issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 });

test('handshake-bound proof redeems once; every binding change rejects without mutation', () => {
  const { issuer, admission } = harness();
  const subject = createNodeIdentity();
  const voucher = mint(issuer, subject);
  const proof = createHandshakeRedemptionProof(subject, binding(subject, voucher));
  const attempt = (handshake, peerNodeId = subject.nodeId) => admission.redeemFromHandshake({
    voucher, subjectPublicKeyPem: subject.publicKeyPem, proof,
    handshake: { ...handshake, peerNodeId } });

  const before = admission.stateDigest();
  const mutations = [
    { networkId: 'net-b' },                       // other network
    { proverNonce: 'cc'.repeat(32) },             // other session (prover)
    { verifierNonce: 'dd'.repeat(32) },           // other session (verifier)
    { channelBinding: 'ee'.repeat(32) },          // other TLS channel
  ];
  for (const change of mutations) {
    const result = attempt({ ...binding(subject, voucher), ...change });
    assert.equal(result.ok, false, JSON.stringify(change));
    assert.equal(admission.stateDigest(), before);
  }
  // Handshake peer is not the voucher subject (relay/stolen presentation).
  const other = createNodeIdentity();
  assert.equal(attempt(binding(subject, voucher), other.nodeId).reason,
    'handshake-subject-mismatch');
  assert.equal(admission.stateDigest(), before);
  // Malformed binding fields fail closed, still no mutation.
  assert.equal(attempt({ ...binding(subject, voucher), proverNonce: 'x' }).ok, false);
  assert.equal(admission.stateDigest(), before);

  // The genuine binding still redeems afterwards (rejections burn nothing),
  // exactly once; replay on the same handshake is already-admitted.
  assert.equal(attempt(binding(subject, voucher)).ok, true);
  assert.equal(admission.isAdmitted(subject.nodeId), true);
  assert.equal(attempt(binding(subject, voucher)).reason, 'already-admitted');
});

test('challenge is deterministic and domain-separated from a plain challenge', () => {
  const subject = createNodeIdentity();
  const { issuer } = harness();
  const voucher = mint(issuer, subject);
  const a = handshakeRedemptionChallenge(binding(subject, voucher));
  assert.equal(a, handshakeRedemptionChallenge(binding(subject, voucher)));
  assert.match(a, /^[a-f0-9]{64}$/);
  assert.throws(() => handshakeRedemptionChallenge(
    binding(subject, voucher, { verifierNonce: 'aa'.repeat(32) })), TypeError);
  assert.throws(() => createHandshakeRedemptionProof(createNodeIdentity(),
    binding(subject, voucher)), TypeError);
});

function testGenesis() {
  return {
    schemaVersion: 1, networkName: 'Zion voucher wire test', protocolMajor: 1,
    genesisTime: 1800000000, serialization: 'canonical-json-v1',
    crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256', aead: 'AES-256-GCM' },
    contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
    erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10, parityShards: 20 },
    limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
    replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
    rules: { gossipIsDiscoveryOnly: true, localResourceLimitsAreAuthoritative: true, breakingChangesRequireNewNetwork: true },
  };
}
const waitFor = async (fn, ms = 5000) => {
  const start = Date.now();
  while (!fn()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise(r => setTimeout(r, 10));
  }
};

test('loopback wire redemption: ACK proof mints one lease; reconnect idempotent', async t => {
  const genesis = testGenesis();
  const issuer = createNodeIdentity();
  const admission = new VoucherStoreAdmission({
    enabled: true,
    trustedIssuers: [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }],
  });
  const server = new PeerTransport({
    identity: createNodeIdentity(), protocolGenesis: genesis,
    storeVoucherAdmission: admission });
  const address = await server.listen();
  t.after(() => server.close());
  const clientIdentity = createNodeIdentity();
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: clientIdentity.nodeId, quotaBytes: 500_000 });
  const client = new PeerTransport({
    identity: clientIdentity, protocolGenesis: genesis,
    storeVoucherRedemption: { voucher, failureDomain: 'loopback-a' } });
  t.after(() => client.close());

  const socket = await client.connect('127.0.0.1', address.port);
  await waitFor(() => admission.isAdmitted(clientIdentity.nodeId));
  await waitFor(() => socket.__zionSession?.authenticated);
  assert.equal(admission.leaseOf(clientIdentity.nodeId).quotaBytes, 500_000);
  assert.equal(admission.leaseOf(clientIdentity.nodeId).failureDomain, 'loopback-a');
  socket.destroy();

  // Reconnect presenting the same voucher: active lease, no second lease,
  // handshake still completes.
  const again = await client.connect('127.0.0.1', address.port);
  await waitFor(() => again.__zionSession?.authenticated);
  assert.equal(admission.leaseOf(clientIdentity.nodeId).quotaBytes, 500_000);
  again.destroy();
});

test('loopback wire redemption: untrusted issuer presentation fails closed', async t => {
  const genesis = testGenesis();
  const { admission } = harness(); // trusts a different issuer, clock pinned
  const server = new PeerTransport({
    identity: createNodeIdentity(), protocolGenesis: genesis,
    storeVoucherAdmission: admission });
  const address = await server.listen();
  t.after(() => server.close());
  const clientIdentity = createNodeIdentity();
  const stranger = createNodeIdentity();
  const voucher = createStoreVoucher({
    issuerIdentity: stranger, subjectNodeId: clientIdentity.nodeId, quotaBytes: 500_000,
    issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000 });
  const client = new PeerTransport({
    identity: clientIdentity, protocolGenesis: genesis,
    storeVoucherRedemption: { voucher } });
  t.after(() => client.close());
  const socket = await client.connect('127.0.0.1', address.port);
  await waitFor(() => socket.destroyed);
  assert.equal(admission.isAdmitted(clientIdentity.nodeId), false);
});

test('wire binding options require genesis and own-subject voucher (default off)', () => {
  const identity = createNodeIdentity();
  const { admission } = harness();
  assert.throws(() => new PeerTransport({ identity, storeVoucherAdmission: admission }),
    /genesis handshake/);
  const issuer = createNodeIdentity();
  const foreign = mint(issuer, createNodeIdentity());
  assert.throws(() => new PeerTransport({
    identity, protocolGenesis: testGenesis(), storeVoucherRedemption: { voucher: foreign } }),
    /voucher for this node/);
  const plain = new PeerTransport({ identity, protocolGenesis: testGenesis() });
  assert.equal(plain.storeVoucherAdmission, null);
  assert.equal(plain.storeVoucherRedemption, null);
});
