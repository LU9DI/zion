import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { GossipMesh } from '../src/gossip-mesh.js';

// Pre-registered criterion (no wire change): a forward copy (~600 B) is sent
// only if global+per-origin+per-sender+per-peer token buckets all afford it;
// excess waits in a bounded per-origin queue until refill or deadline, so one
// flooding origin cannot starve another or amplify beyond the global budget.
// Invalid/zero budget fails closed. Loopback only; no public-network claim.
const waitFor = async (fn, ms = 3000) => {
  const start = Date.now();
  while (!fn()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise(r => setTimeout(r, 10));
  }
};
function harness(forwardBudget) {
  const identity = createNodeIdentity();
  const sends = [];
  const mesh = new GossipMesh({ transport: { send: (s, p) => sends.push(p) },
    identity, fanout: 1, forwardBudget });
  mesh.attach(createNodeIdentity().nodeId, { writable: true });
  return { mesh, sends };
}
function eventFrom(origin, chunkChar) {
  const originMesh = new GossipMesh({ transport: { send() {} },
    identity: origin });
  return originMesh.publish({ type: 'chunk-available',
    chunkId: chunkChar.repeat(64), hopsRemaining: 3 }).event;
}

test('scheduler: burst bounds forwards, refill drains queue, no amplification', () => {
  let now = 1_000_000;
  const budget = { bytesPerSecond: 6000, burstBytes: 1200,
    perOriginBytesPerSecond: 6000, perSenderBytesPerSecond: 6000,
    perPeerBytesPerSecond: 6000, now: () => now };
  const { mesh, sends } = harness(budget);
  const origin = createNodeIdentity();
  const results = ['a', 'b', 'c', 'd'].map(ch => mesh.handleFrame(
    { type: 'GOSSIP_EVENT', event: eventFrom(origin, ch) },
    { fromNodeId: origin.nodeId }));
  assert.deepEqual(results.map(r => r.forwarded), [1, 1, 0, 0]);
  assert.equal(sends.length, 2); // 4 inbound -> only burst-affordable copies
  assert.equal(mesh.snapshot().forwardScheduler.pendingCopies, 2);
  now += 1000; // refill capped at burst: exactly 2 more copies
  assert.equal(mesh.drainForwards(), 2);
  assert.equal(sends.length, 4);
  assert.equal(mesh.snapshot().forwardScheduler.pendingJobs, 0);
});

test('scheduler: flooding origin does not starve another origin', () => {
  let now = 2_000_000;
  const { mesh, sends } = harness({ bytesPerSecond: 12_000, burstBytes: 2400,
    perOriginBytesPerSecond: 6000, perSenderBytesPerSecond: 12_000,
    perPeerBytesPerSecond: 12_000, now: () => now });
  const flood = createNodeIdentity(); const other = createNodeIdentity();
  for (const ch of ['a', 'b', 'c', 'd']) {
    mesh.handleFrame({ type: 'GOSSIP_EVENT', event: eventFrom(flood, ch) },
      { fromNodeId: flood.nodeId });
  }
  assert.equal(sends.length, 2); // flood capped by its per-origin bucket
  const r = mesh.handleFrame(
    { type: 'GOSSIP_EVENT', event: eventFrom(other, 'e') },
    { fromNodeId: other.nodeId });
  assert.equal(r.forwarded, 1, 'other origin forwards despite flood queue');
  now += 10_000;
  mesh.drainForwards();
  assert.equal(sends.length, 5); // queued flood copies eventually drain
});

test('scheduler: zero/invalid budget fails closed; queue caps and expiry drop', () => {
  let now = 3_000_000;
  const { mesh, sends } = harness({ bytesPerSecond: 0, burstBytes: 0,
    maxQueuedPerOrigin: 1, maxQueueMs: 1000, now: () => now });
  const origin = createNodeIdentity();
  const first = mesh.handleFrame(
    { type: 'GOSSIP_EVENT', event: eventFrom(origin, 'a') },
    { fromNodeId: origin.nodeId });
  assert.equal(first.forwarded, 0);
  mesh.handleFrame({ type: 'GOSSIP_EVENT', event: eventFrom(origin, 'b') },
    { fromNodeId: origin.nodeId });
  let snap = mesh.snapshot().forwardScheduler;
  assert.equal(snap.droppedQueueFull, 1);
  now += 1001;
  assert.equal(mesh.drainForwards(), 0);
  snap = mesh.snapshot().forwardScheduler;
  assert.equal(snap.droppedExpired, 1);
  assert.equal(sends.length, 0);
  assert.throws(() => harness({ bytesPerSecond: -1 }), /bytesPerSecond/);
  assert.throws(() => harness({ nope: 1 }), /Unknown/);
});

test('scheduler E2E loopback: flood A->B->C bounded, then drains on refill', async t => {
  const mk = forwardBudget => {
    const identity = createNodeIdentity(); let mesh;
    const transport = new PeerTransport({ identity, allowGossip: true,
      onMessage: async (message, socket) => {
        mesh.attach(message.nodeId, socket);
        mesh.handleFrame(message.payload, { fromNodeId: message.nodeId });
      } });
    mesh = new GossipMesh({ transport, identity, forwardBudget });
    t.after(() => transport.close());
    return { identity, transport, mesh };
  };
  const a = mk({}); const c = mk({});
  const b = mk({ bytesPerSecond: 600, burstBytes: 600,
    perOriginBytesPerSecond: 600, perSenderBytesPerSecond: 600,
    perPeerBytesPerSecond: 600 });
  const addrB = await b.transport.listen();
  await a.transport.listen(); await c.transport.listen();
  a.mesh.attach(b.identity.nodeId,
    await a.transport.connect('127.0.0.1', addrB.port));
  c.mesh.attach(b.identity.nodeId,
    await c.transport.connect('127.0.0.1', addrB.port));
  c.mesh.publish({ type: 'peer-seen', hopsRemaining: 0 }); // B learns C socket
  await waitFor(() => b.mesh.snapshot().peers >= 1);
  for (const ch of ['a', 'b', 'c', 'd', 'e', 'f']) {
    a.mesh.publish({ type: 'chunk-available', chunkId: ch.repeat(64),
      hopsRemaining: 2 });
  }
  const cChunks = () => c.mesh.snapshot().transitions
    .filter(tr => tr.subjectKind === 'chunk').length;
  await waitFor(() => cChunks() >= 1);
  await new Promise(r => setTimeout(r, 300));
  assert.equal(cChunks(), 1, 'burst allows exactly one forwarded copy');
  assert.ok(b.mesh.snapshot().forwardScheduler.pendingCopies >= 1);
  await waitFor(() => cChunks() >= 2); // ~1 s refill drains the next copy
});
