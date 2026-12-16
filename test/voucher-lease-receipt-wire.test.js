import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity, signPeerFrame } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import {
  createStoreVoucher, validateLeaseReceipt, VoucherStoreAdmission,
} from '../src/voucher-store-admission.js';

// Pre-registered criteria (docs/VOUCHER_STORE_ADMISSION.md): the lease
// receipt is opt-in on both ends (presenter requests it in the ACK and
// supplies onStoreLeaseReceipt; a presenter that does not request one
// receives none, preserving previous wire behavior). L1 loopback
// redemption delivers exactly one receipt matching the minted lease
// (leaseId/quota/failureDomain/expiry, subject=self, verifier=peer).
// L2 reconnect with an active lease delivers a receipt for the same
// leaseId and mints no second lease. L3 validateLeaseReceipt rejects
// every binding/field mutation (network, either nonce, channel binding,
// subject, verifier, quota above the voucher ceiling, expired lease,
// extra field). L4 requesting a receipt without a callback, or a
// callback without redemption, is a construction error.

const NOW = 1_800_000_000_000;
const receipt = (subject, verifier, extra = {}) => ({
  version: 1, leaseId: 'ab'.repeat(32), subjectNodeId: subject.nodeId,
  verifierNodeId: verifier.nodeId, issuerNodeId: 'cd'.repeat(32),
  failureDomain: 'loopback-a', quotaBytes: 500_000,
  issuedAt: NOW - 1000, expiresAt: NOW + 86_400_000,
  networkId: 'net-a', subjectNonce: 'aa'.repeat(32),
  verifierNonce: 'bb'.repeat(32), channelBinding: null, ...extra,
});
const expected = (subject, verifier, extra = {}) => ({
  networkId: 'net-a', subjectNonce: 'aa'.repeat(32),
  verifierNonce: 'bb'.repeat(32), channelBinding: null,
  subjectNodeId: subject.nodeId, verifierNodeId: verifier.nodeId,
  maxQuotaBytes: 500_000, now: NOW, ...extra,
});

test('L3: receipt validation rejects every binding/field mutation', () => {
  const subject = createNodeIdentity();
  const verifier = createNodeIdentity();
  assert.equal(validateLeaseReceipt(receipt(subject, verifier),
    expected(subject, verifier)), true);
  const mutations = [
    { networkId: 'net-b' }, { subjectNonce: 'cc'.repeat(32) },
    { verifierNonce: 'dd'.repeat(32) }, { channelBinding: 'ee'.repeat(32) },
    { subjectNodeId: createNodeIdentity().nodeId },
    { verifierNodeId: createNodeIdentity().nodeId },
    { quotaBytes: 500_001 }, { quotaBytes: 0 },
    { expiresAt: NOW }, { issuedAt: NOW + 3_600_000 },
    { leaseId: 'x' }, { failureDomain: '' }, { version: 2 },
    { extra: true },
  ];
  for (const change of mutations) {
    assert.equal(validateLeaseReceipt(receipt(subject, verifier, change),
      expected(subject, verifier)), false, JSON.stringify(change));
  }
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

async function harness(t, { requestReceipt }) {
  const genesis = testGenesis();
  const issuer = createNodeIdentity();
  const admission = new VoucherStoreAdmission({
    enabled: true,
    trustedIssuers: [{ nodeId: issuer.nodeId, publicKeyPem: issuer.publicKeyPem }],
  });
  const serverIdentity = createNodeIdentity();
  const server = new PeerTransport({
    identity: serverIdentity, protocolGenesis: genesis,
    storeVoucherAdmission: admission });
  const address = await server.listen();
  t.after(() => server.close());
  const clientIdentity = createNodeIdentity();
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: clientIdentity.nodeId, quotaBytes: 500_000 });
  const receipts = [];
  const client = new PeerTransport({
    identity: clientIdentity, protocolGenesis: genesis,
    storeVoucherRedemption: { voucher, failureDomain: 'loopback-a',
      ...(requestReceipt ? { requestLeaseReceipt: true } : {}) },
    ...(requestReceipt
      ? { onStoreLeaseReceipt: r => receipts.push(r) } : {}) });
  t.after(() => client.close());
  return { admission, server, serverIdentity, address, client, clientIdentity, receipts };
}

test('L1+L2: receipt matches minted lease; reconnect receipts same lease', async t => {
  const { admission, serverIdentity, address, client, clientIdentity, receipts } =
    await harness(t, { requestReceipt: true });
  const socket = await client.connect('127.0.0.1', address.port);
  await waitFor(() => receipts.length === 1);
  const lease = admission.leaseOf(clientIdentity.nodeId);
  assert.equal(receipts[0].leaseId, lease.leaseId);
  assert.equal(receipts[0].subjectNodeId, clientIdentity.nodeId);
  assert.equal(receipts[0].verifierNodeId, serverIdentity.nodeId);
  assert.equal(receipts[0].quotaBytes, 500_000);
  assert.equal(receipts[0].failureDomain, 'loopback-a');
  assert.equal(receipts[0].expiresAt, lease.expiresAt);
  assert.ok(receipts[0].expiresAt > receipts[0].issuedAt);
  assert.equal(socket.__zionSession.authenticated, true);
  socket.destroy();

  const again = await client.connect('127.0.0.1', address.port);
  await waitFor(() => receipts.length === 2);
  assert.equal(receipts[1].leaseId, lease.leaseId);
  assert.equal(admission.leaseOf(clientIdentity.nodeId).quotaBytes, 500_000);
  again.destroy();
});

test('L1b: no receipt requested -> none sent, handshake unchanged', async t => {
  const { admission, address, client, clientIdentity, receipts } =
    await harness(t, { requestReceipt: false });
  const socket = await client.connect('127.0.0.1', address.port);
  await waitFor(() => admission.isAdmitted(clientIdentity.nodeId) &&
    socket.__zionSession?.authenticated);
  await new Promise(r => setTimeout(r, 100));
  assert.equal(receipts.length, 0);
  assert.equal(socket.destroyed, false);
  socket.destroy();
});

test('L4: receipt options require redemption + callback together', () => {
  const genesis = testGenesis();
  const identity = createNodeIdentity();
  const issuer = createNodeIdentity();
  const voucher = createStoreVoucher({
    issuerIdentity: issuer, subjectNodeId: identity.nodeId, quotaBytes: 1000 });
  assert.throws(() => new PeerTransport({
    identity, protocolGenesis: genesis,
    storeVoucherRedemption: { voucher, requestLeaseReceipt: true } }), Error);
  assert.throws(() => new PeerTransport({
    identity, protocolGenesis: genesis,
    onStoreLeaseReceipt: () => {} }), Error);
  assert.throws(() => new PeerTransport({
    identity, protocolGenesis: genesis,
    storeVoucherRedemption: { voucher, requestLeaseReceipt: 'yes' },
    onStoreLeaseReceipt: () => {} }), Error);
});

test('L5: a second receipt on one session fails closed, callback once', async t => {
  const { server, serverIdentity, address, client, receipts } =
    await harness(t, { requestReceipt: true });
  const socket = await client.connect('127.0.0.1', address.port);
  await waitFor(() => receipts.length === 1);
  const [serverSocket] = [...server.connections];
  const { frame } = signPeerFrame(serverIdentity,
    { type: 'ZION_STORE_LEASE_RECEIPT', receipt: receipts[0] });
  serverSocket.write(frame);
  await waitFor(() => socket.destroyed);
  assert.equal(receipts.length, 1);
});
