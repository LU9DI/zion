import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement, sendPeerAnnouncement }
  from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/peer-inbound-authorizer.md (pre-registered). Loopback only.
const ann = (id, port) =>
  createPeerAnnouncement({ identity: id, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });
const settle = () => new Promise(r => setTimeout(r, 200));

test('inbound: not-admitted peer gets no PONG, no exchange, no announce', async t => {
  const [idA, idB, idC, idX] = Array.from({ length: 4 },
    () => createNodeIdentity());
  const admitted = new Set([idA.nodeId, idC.nodeId]);
  const nodeB = createBootstrapNode({ identity: idB,
    bookOptions: { allowPrivateAddresses: true,
      authorizePeer: id => admitted.has(id) } });
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  nodeB.book.add(ann(idC, 9), { source: 'bootstrap' }); // book content
  const nodeA = node(idA); t.after(() => nodeA.close());
  const nodeX = node(idX); t.after(() => nodeX.close());

  const ok = await nodeA.dialPeer(ann(idB, addrB.port), { timeoutMs: 2000 });
  assert.equal(ok.ok, true); ok.socket.destroy();

  const refused = await nodeX.dialPeer(ann(idB, addrB.port),
    { timeoutMs: 400 });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, 'timeout'); // PING dropped, no PONG

  const joined = await nodeX.join([ann(idB, addrB.port)],
    { timeoutMs: 400 });
  assert.equal(joined.ok, false);
  assert.equal(joined.learned, 0); // book never leaked to X

  // X cannot inject an announcement of admitted C as introducer...
  const sockX = await nodeX.transport.connect('127.0.0.1', addrB.port);
  sendPeerAnnouncement(nodeX.transport, sockX, ann(idC, 10));
  await settle(); sockX.destroy();
  assert.equal(nodeB.book.get(idC.nodeId).port, 9);
  // ...but admitted A can (newer announcement updates the entry).
  const sockA = await nodeA.transport.connect('127.0.0.1', addrB.port);
  sendPeerAnnouncement(nodeA.transport, sockA,
    createPeerAnnouncement({ identity: idC, host: '127.0.0.1', port: 10,
      issuedAt: Date.now() + 1000 }));
  await settle(); sockA.destroy();
  assert.equal(nodeB.book.get(idC.nodeId).port, 10);
});

test('inbound: authorizer withdrawal and tombstone stop PONG at once', async t => {
  const [idA, idB] = [createNodeIdentity(), createNodeIdentity()];
  const admitted = new Set([idA.nodeId]);
  const nodeB = createBootstrapNode({ identity: idB,
    bookOptions: { allowPrivateAddresses: true,
      authorizePeer: id => admitted.has(id) } });
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const nodeA = node(idA); t.after(() => nodeA.close());

  let r = await nodeA.dialPeer(ann(idB, addrB.port), { timeoutMs: 2000 });
  assert.equal(r.ok, true); r.socket.destroy();
  admitted.delete(idA.nodeId);
  r = await nodeA.dialPeer(ann(idB, addrB.port), { timeoutMs: 400 });
  assert.deepEqual({ ok: r.ok, reason: r.reason },
    { ok: false, reason: 'timeout' });

  // Tombstone alone (no authorizer) also closes inbound.
  const nodeD = node(createNodeIdentity());
  const addrD = await nodeD.listen(); t.after(() => nodeD.close());
  r = await nodeA.dialPeer(ann(nodeD.identity, addrD.port),
    { timeoutMs: 2000 });
  assert.equal(r.ok, true); r.socket.destroy();
  nodeD.book.revokePeer(idA.nodeId);
  r = await nodeA.dialPeer(ann(nodeD.identity, addrD.port),
    { timeoutMs: 400 });
  assert.equal(r.reason, 'timeout');
});

test('outbound: tombstone wins over per-call authorizer, no relay fallback', async t => {
  const idC = createNodeIdentity();
  const nodeC = node(idC);
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());
  const nodeA = node(createNodeIdentity()); t.after(() => nodeA.close());
  nodeA.book.revokePeer(idC.nodeId);

  for (const opts of [{}, { authorizePeer: () => true }]) {
    const r = await nodeA.dialPeer(ann(idC, addrC.port),
      { timeoutMs: 1000, ...opts });
    assert.deepEqual({ ok: r.ok, reason: r.reason, socket: r.socket },
      { ok: false, reason: 'not-admitted', socket: null });
  }
  let relaySends = 0;
  const ch = await nodeA.openPeerChannel(ann(idC, addrC.port), {
    relaySession: { ok: true,
      send: async () => { relaySends++; return { ok: true }; } },
    timeoutMs: 1000 });
  assert.deepEqual({ ok: ch.ok, via: ch.via, reason: ch.reason },
    { ok: false, via: null, reason: 'not-admitted' });
  assert.equal(relaySends, 0);
  assert.equal(nodeA.book.admits(idC.nodeId), false);
  assert.equal(nodeA.book.admits(createNodeIdentity().nodeId), true);
});
