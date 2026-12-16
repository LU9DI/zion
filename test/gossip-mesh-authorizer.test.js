import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { GossipMesh } from '../src/gossip-mesh.js';

// Criteria: docs/gossip-mesh-authorizer.md (registered before impl).
const chunk = 'b'.repeat(64);
const fakeTransport = sends => ({ send: (s, p) => sends.push([s, p]) });
const sock = id => ({ id, writable: true });
function originEvent() {
  const origin = createNodeIdentity();
  const sends = [];
  const mesh = new GossipMesh({ transport: fakeTransport(sends), identity: origin });
  const { event } = mesh.publish({ type: 'chunk-available', chunkId: chunk, hopsRemaining: 3 });
  return { origin, event };
}

test('attach: not-admitted refused pre-slot, admitted still attaches', () => {
  const identity = createNodeIdentity();
  const admitted = createNodeIdentity().nodeId;
  const mesh = new GossipMesh({ transport: fakeTransport([]), identity,
    maxPeers: 1, authorizePeer: id => id === admitted });
  assert.equal(mesh.attach(createNodeIdentity().nodeId, sock(1)), false);
  assert.equal(mesh.snapshot().peers, 0);
  assert.equal(mesh.attach(admitted, sock(2)), true);
  assert.equal(mesh.snapshot().peers, 1);
});

test('inbound: not-admitted/null sender dropped, event unmarked', () => {
  const { origin, event } = originEvent();
  const identity = createNodeIdentity();
  const sender = createNodeIdentity().nodeId;
  const admitted = new Set([origin.nodeId, sender]);
  const transitions = [];
  const sends = [];
  const mesh = new GossipMesh({ transport: fakeTransport(sends), identity,
    authorizePeer: id => admitted.has(id),
    onTransition: tr => transitions.push(tr) });
  const bad = createNodeIdentity().nodeId;
  for (const fromNodeId of [bad, null]) {
    const r = mesh.handleFrame({ type: 'GOSSIP_EVENT', event }, { fromNodeId });
    assert.deepEqual([r.ok, r.reason, r.forwarded], [false, 'not-admitted', 0]);
  }
  assert.equal(transitions.length, 0);
  assert.equal(sends.length, 0);
  assert.equal(mesh.snapshot().stats.accepted, 0);
  const ok = mesh.handleFrame({ type: 'GOSSIP_EVENT', event }, { fromNodeId: sender });
  assert.equal(ok.ok, true);
  assert.equal(transitions.length, 1);
});

test('inbound: not-admitted origin refused via admitted forwarder, unmarked', () => {
  const { origin, event } = originEvent();
  const identity = createNodeIdentity();
  const sender = createNodeIdentity().nodeId;
  const admitted = new Set([sender]);
  const sends = [];
  const mesh = new GossipMesh({ transport: fakeTransport(sends), identity,
    authorizePeer: id => admitted.has(id) });
  mesh.attach(createNodeIdentity().nodeId, sock(1)); // not admitted: refused
  const dest = createNodeIdentity().nodeId;
  admitted.add(dest);
  assert.equal(mesh.attach(dest, sock(2)), true);
  const r = mesh.handleFrame({ type: 'GOSSIP_EVENT', event }, { fromNodeId: sender });
  assert.deepEqual([r.ok, r.reason, r.forwarded], [false, 'not-admitted', 0]);
  assert.equal(sends.length, 0);
  admitted.add(origin.nodeId);
  const ok = mesh.handleFrame({ type: 'GOSSIP_EVENT', event }, { fromNodeId: sender });
  assert.equal(ok.ok, true);
  assert.equal(ok.forwarded, 1);
});

test('revocation immediate: purge, no publish/inbound, queued forward undelivered', () => {
  const identity = createNodeIdentity();
  const peer = createNodeIdentity();
  const admitted = new Set([peer.nodeId]);
  const sends = [];
  let nowMs = 1_000_000;
  const mesh = new GossipMesh({ transport: fakeTransport(sends), identity,
    authorizePeer: id => admitted.has(id),
    forwardBudget: { bytesPerSecond: 1_000_000, burstBytes: 0,
      now: () => nowMs } });
  assert.equal(mesh.attach(peer.nodeId, sock(1)), true);
  // Queue a forward to peer (budget 0 keeps it pending), then revoke.
  const { origin, event } = originEvent();
  admitted.add(origin.nodeId);
  const sender = createNodeIdentity().nodeId;
  admitted.add(sender);
  const r = mesh.handleFrame({ type: 'GOSSIP_EVENT', event }, { fromNodeId: sender });
  assert.equal(r.ok, true);
  admitted.delete(peer.nodeId);
  nowMs += 1_000; // budget refills: only the admission re-check stops it
  mesh.drainForwards();
  assert.equal(sends.length, 0, 'queued forward to revoked peer not delivered');
  assert.equal(mesh.snapshot().peers, 0);
  const { sent } = mesh.publish({ type: 'peer-seen', hopsRemaining: 1 });
  assert.equal(sent, 0);
  const inbound = mesh.handleFrame({ type: 'GOSSIP_EVENT', event },
    { fromNodeId: peer.nodeId });
  assert.deepEqual([inbound.ok, inbound.reason], [false, 'not-admitted']);
});

test('fail-closed authorizer; invalid option throws', () => {
  const identity = createNodeIdentity();
  const peer = createNodeIdentity().nodeId;
  for (const authorizePeer of [() => { throw new Error('x'); },
      () => 1, async () => true, () => 'true']) {
    const mesh = new GossipMesh({ transport: fakeTransport([]), identity, authorizePeer });
    assert.equal(mesh.attach(peer, sock(1)), false);
    const { event } = originEvent();
    assert.equal(mesh.handleFrame({ type: 'GOSSIP_EVENT', event },
      { fromNodeId: peer }).reason, 'not-admitted');
  }
  assert.throws(() => new GossipMesh({ transport: fakeTransport([]),
    identity, authorizePeer: 'yes' }), TypeError);
});
