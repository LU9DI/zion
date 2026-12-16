import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/probenat-authorizer.md. Loopback only
// (allowPrivateAddresses opt-in); serving stays opt-in
// (natProbeOptions), mTLS/relay defaults unchanged.
const ann = (identity, port) =>
  createPeerAnnouncement({ identity, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });
const serving = (identity, extra = {}) => node(identity,
  { natProbeOptions: { cooldownMs: 0, dialbackTimeoutMs: 1500 }, ...extra });

async function deadPort() {
  const probe = new PeerTransport({ identity: createNodeIdentity() });
  const { port } = await probe.listen();
  await probe.close();
  return port;
}

test('not-admitted bootstrap never dialed; admitted in batch still observed', async t => {
  const [idA, idB, idC] = [createNodeIdentity(), createNodeIdentity(),
    createNodeIdentity()];
  const nodeA = node(idA, { bookOptions: { allowPrivateAddresses: true,
    authorizePeer: id => id === idC.nodeId } });
  t.after(() => nodeA.close());
  const nodeC = serving(idC);
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());

  // Dead endpoint for the refused peer: not-admitted, never a dial error.
  const probed = await nodeA.probeNat(
    [ann(idB, await deadPort()), ann(idC, addrC.port)], { timeoutMs: 2000 });
  assert.equal(probed.ok, true);
  assert.equal(probed.observations.length, 1);
  assert.equal(probed.observations[0].bootstrapNodeId, idC.nodeId);
  assert.deepEqual(probed.failures,
    [{ nodeId: idB.nodeId, reason: 'not-admitted' }]);

  // Per-call authorizer admits a bootstrap the book authorizer refuses.
  const perCall = await nodeA.probeNat([ann(idC, addrC.port)],
    { timeoutMs: 2000, authorizePeer: () => false });
  assert.equal(perCall.ok, false);
  assert.deepEqual(perCall.failures,
    [{ nodeId: idC.nodeId, reason: 'not-admitted' }]);
  const admitted = await nodeA.probeNat([ann(idB, await deadPort())],
    { timeoutMs: 2000, authorizePeer: null });
  assert.notEqual(admitted.failures[0].reason, 'not-admitted'); // dialed
});

test('revoked bootstrap never dialed; tombstone wins per-call forms', async t => {
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  const nodeA = node(idA); t.after(() => nodeA.close());
  const nodeB = serving(idB);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  nodeA.book.revokePeer(idB.nodeId);
  for (const authorizePeer of [undefined, () => true, null]) {
    const probed = await nodeA.probeNat([ann(idB, addrB.port)],
      { timeoutMs: 2000, authorizePeer });
    assert.equal(probed.ok, false);
    assert.equal(probed.observations.length, 0);
    assert.deepEqual(probed.failures,
      [{ nodeId: idB.nodeId, reason: 'not-admitted' }]);
  }
});

test('admission withdrawn in flight discards the observation', async t => {
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  let calls = 0;
  const nodeA = node(idA, { bookOptions: { allowPrivateAddresses: true,
    authorizePeer: () => { calls += 1; return calls === 1; } } });
  const addrA = await nodeA.listen(); t.after(() => nodeA.close());
  const nodeB = serving(idB);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const probed = await nodeA.probeNat([ann(idB, addrB.port)],
    { listenPort: addrA.port, wantDialback: true, timeoutMs: 3000 });
  assert.equal(probed.ok, false);
  assert.equal(probed.observations.length, 0);
  assert.equal(probed.candidateEndpoint, null);
  assert.deepEqual(probed.failures,
    [{ nodeId: idB.nodeId, reason: 'not-admitted' }]);
  assert.equal(nodeA.announceFromNatProbe().ok, false);
});

test('authorizer fail-closed; non-function throws before any dial', async t => {
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  const nodeA = node(idA); t.after(() => nodeA.close());
  const nodeB = serving(idB);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  for (const authorizePeer of [() => { throw new Error('x'); },
      async () => true, () => 1]) {
    const probed = await nodeA.probeNat([ann(idB, addrB.port)],
      { timeoutMs: 2000, authorizePeer });
    assert.equal(probed.ok, false);
    assert.deepEqual(probed.failures,
      [{ nodeId: idB.nodeId, reason: 'not-admitted' }]);
  }
  await assert.rejects(
    nodeA.probeNat([ann(idB, addrB.port)], { authorizePeer: 'yes' }),
    TypeError);
});
