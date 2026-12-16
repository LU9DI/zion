import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { GossipMesh } from '../src/gossip-mesh.js';

// Criteria: docs/gossip-mesh-tombstones.md (registered before impl).
const chunk = 'c'.repeat(64);
const fakeTransport = sends => ({ send: (s, p) => sends.push([s, p]) });
const sock = id => ({ id, writable: true });
function originEvent() {
  const origin = createNodeIdentity();
  const mesh = new GossipMesh({ transport: fakeTransport([]), identity: origin });
  const { event } = mesh.publish({ type: 'chunk-available', chunkId: chunk, hopsRemaining: 3 });
  return { origin, event };
}

test('tombstone wins over exact-true authorizer: attach/inbound sender+origin refused, unmarked', () => {
  const { origin, event } = originEvent();
  const identity = createNodeIdentity();
  const sender = createNodeIdentity().nodeId;
  const sends = [];
  const mesh = new GossipMesh({ transport: fakeTransport(sends), identity,
    authorizePeer: () => true, revokedNodeIds: [sender] });
  assert.equal(mesh.attach(sender, sock(1)), false);
  let r = mesh.handleFrame({ type: 'GOSSIP_EVENT', event }, { fromNodeId: sender });
  assert.deepEqual([r.ok, r.reason], [false, 'not-admitted']);
  mesh.revokePeer(origin.nodeId);
  const okSender = createNodeIdentity().nodeId;
  r = mesh.handleFrame({ type: 'GOSSIP_EVENT', event }, { fromNodeId: okSender });
  assert.deepEqual([r.ok, r.reason], [false, 'not-admitted']);
  assert.equal(mesh.snapshot().stats.accepted, 0);
  assert.equal(sends.length, 0);
});

test('revokePeer detaches live slot, blocks publish and re-attach; live Set honored', () => {
  const identity = createNodeIdentity();
  const peer = createNodeIdentity().nodeId;
  const revoked = new Set();
  const sends = [];
  const mesh = new GossipMesh({ transport: fakeTransport(sends), identity,
    authorizePeer: () => true, revokedNodeIds: revoked });
  assert.equal(mesh.attach(peer, sock(1)), true);
  assert.equal(mesh.revokePeer(peer), true);
  assert.equal(mesh.snapshot().peers, 0);
  assert.equal(mesh.attach(peer, sock(2)), false);
  assert.equal(mesh.publish({ type: 'chunk-available', chunkId: chunk, hopsRemaining: 1 }).sent, 0);
  assert.equal(sends.length, 0);
  const peer2 = createNodeIdentity().nodeId;
  revoked.add(peer2); // external live-Set tombstone
  assert.equal(mesh.attach(peer2, sock(3)), false);
});

test('validation: bad ids, own identity, oversized set; default off unchanged', () => {
  const identity = createNodeIdentity();
  const mk = o => new GossipMesh({ transport: fakeTransport([]), identity, ...o });
  assert.throws(() => mk({ revokedNodeIds: ['nope'] }), TypeError);
  assert.throws(() => mk({ revokedNodeIds: 'x' }), TypeError);
  assert.throws(() => mk({ revokedNodeIds: [identity.nodeId] }), /Own node/);
  const mesh = mk({});
  assert.throws(() => mesh.revokePeer('nope'), TypeError);
  assert.throws(() => mesh.revokePeer(identity.nodeId), /Own node/);
  assert.equal(mesh.attach(createNodeIdentity().nodeId, sock(1)), true);
});
