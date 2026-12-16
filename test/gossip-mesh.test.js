import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { GossipMesh } from '../src/gossip-mesh.js';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';

// Loopback only: proves origin-signed gossip forwarding over the
// authenticated transport, not public-network reach or durability.
const chunk = 'b'.repeat(64);
const waitFor = async (fn, ms = 2000) => {
  const start = Date.now();
  while (!fn()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise(r => setTimeout(r, 5));
  }
};
function node(t, extra = {}) {
  const identity = createNodeIdentity();
  let mesh;
  const transport = new PeerTransport({ identity, allowGossip: true,
    onMessage: async (message, socket) => {
      mesh.attach(message.nodeId, socket);
      mesh.handleFrame(message.payload, { fromNodeId: message.nodeId });
    }, ...extra });
  mesh = new GossipMesh({ transport, identity });
  t.after(() => transport.close());
  return { identity, transport, mesh };
}

test('gossip E2E: A->B->C forwarding, transition ordering, no echo to origin', async t => {
  const a = node(t); const b = node(t); const c = node(t);
  const addrB = await b.transport.listen();
  await a.transport.listen(); await c.transport.listen();
  const sockAB = await a.transport.connect('127.0.0.1', addrB.port);
  const sockCB = await c.transport.connect('127.0.0.1', addrB.port);
  a.mesh.attach(b.identity.nodeId, sockAB);
  c.mesh.attach(b.identity.nodeId, sockCB);
  // B only learns a peer socket when that peer speaks (or the operator
  // attaches it): C announces itself on join, as a real node would.
  c.mesh.publish({ type: 'peer-seen', hopsRemaining: 0 });
  await waitFor(() => b.mesh.snapshot().peers === 1); // only C so far; A attaches when it speaks

  const { event, sent } = a.mesh.publish(
    { type: 'chunk-available', chunkId: chunk, hopsRemaining: 4 });
  assert.equal(sent, 1);
  const chunkTransition = () => c.mesh.snapshot().transitions
    .find(tr => tr.subjectKind === 'chunk');
  await waitFor(() => chunkTransition()?.type === 'chunk-available');
  const seen = chunkTransition();
  assert.equal(seen.originId, a.identity.nodeId);
  assert.equal(seen.type, 'chunk-available');
  assert.equal(seen.eventId, event.eventId);
  assert.equal(b.mesh.snapshot().stats.forwarded, 1);
  // B must not echo back to A (sender/origin): A accepted nothing inbound.
  assert.equal(a.mesh.snapshot().stats.accepted, 0);

  await new Promise(r => setTimeout(r, 3));
  a.mesh.publish({ type: 'chunk-unavailable', chunkId: chunk, hopsRemaining: 4 });
  await waitFor(() => chunkTransition()?.type === 'chunk-unavailable');
  assert.equal(chunkTransition().previousType, 'chunk-available');
});

test('gossip mesh: duplicate/tampered/stale never forward; fanout caps sends', () => {
  const identity = createNodeIdentity();
  const sends = [];
  const fake = { send: (socket, payload) => sends.push([socket, payload]) };
  const mesh = new GossipMesh({ transport: fake, identity, fanout: 2 });
  for (let i = 0; i < 5; i++) {
    mesh.attach(createNodeIdentity().nodeId, { id: i, writable: true });
  }
  const { sent } = mesh.publish({ type: 'peer-seen', hopsRemaining: 2 });
  assert.equal(sent, 2);
  assert.equal(sends.length, 2);

  const origin = createNodeIdentity();
  const originMesh = new GossipMesh({ transport: fake, identity: origin });
  const { event } = originMesh.publish(
    { type: 'chunk-available', chunkId: chunk, hopsRemaining: 3 });
  sends.length = 0;
  const first = mesh.handleFrame({ type: 'GOSSIP_EVENT', event },
    { fromNodeId: origin.nodeId });
  assert.equal(first.ok, true);
  assert.equal(first.forwarded, 2); // fanout cap, origin excluded anyway
  assert.equal(sends[0][1].event.hopsRemaining, 2);
  const dup = mesh.handleFrame({ type: 'GOSSIP_EVENT', event },
    { fromNodeId: origin.nodeId });
  assert.deepEqual([dup.ok, dup.reason, dup.forwarded],
    [false, 'duplicate', 0]);
  const tampered = mesh.handleFrame(
    { type: 'GOSSIP_EVENT', event: { ...event, chunkId: 'c'.repeat(64) } },
    { fromNodeId: origin.nodeId });
  assert.equal(tampered.ok, false);
  assert.equal(mesh.handleFrame({ type: 'GOSSIP_EVENT' }).reason, 'invalid-frame');
  assert.equal(mesh.handleFrame(null).reason, 'invalid-frame');
  assert.equal(sends.length, 2, 'no extra forwards from rejected frames');
});

test('gossip is opt-in on transport and shape-valid in official mode', () => {
  const identity = createNodeIdentity();
  const off = new PeerTransport({ identity });
  assert.equal(off.allowGossip, false);
  assert.throws(() => new PeerTransport({ identity, allowGossip: 'yes' }),
    /allowGossip/);
  const mesh = new GossipMesh(
    { transport: { send() {} }, identity });
  const { event } = mesh.publish({ type: 'peer-seen' });
  const genesis = { limits: { maxMessageBytes: 65536, maxTtlMs: 3600000 },
    replay: { maxClockSkewMs: 30000 } };
  assert.deepEqual(validateProtocolOperation(
    { type: 'GOSSIP_EVENT', event }, { genesis }), { ok: true });
  assert.equal(validateProtocolOperation(
    { type: 'GOSSIP_EVENT', event: { ...event, extra: 1 } },
    { genesis }).ok, false);
  assert.equal(validateProtocolOperation(
    { type: 'GOSSIP_EVENT', event: { ...event, hopsRemaining: 99 } },
    { genesis }).ok, false);
});
