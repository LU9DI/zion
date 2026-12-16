import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/peer-dial-authorizer.md (pre-registered). Loopback only.
const ann = (id, port) =>
  createPeerAnnouncement({ identity: id, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });

test('dialPeer authorizePeer: not-admitted pre-dial, revoked direct ann refused, admitted ok', async t => {
  const idC = createNodeIdentity();
  const nodeC = node(idC);
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());
  const admitted = new Set([idC.nodeId]);
  const nodeA = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true,
      authorizePeer: id => admitted.has(id) } });
  t.after(() => nodeA.close());

  // Admitted live peer dials verified.
  const ok = await nodeA.dialPeer(ann(idC, addrC.port), { timeoutMs: 2000 });
  assert.equal(ok.ok, true); ok.socket.destroy();

  // Booked while admitted, then revoked: direct announcement refused.
  assert.equal(nodeA.book.add(ann(idC, addrC.port),
    { source: 'bootstrap' }).accepted, true);
  admitted.delete(idC.nodeId);
  const refused = await nodeA.dialPeer(ann(idC, addrC.port),
    { timeoutMs: 1000 });
  assert.deepEqual({ ok: refused.ok, reason: refused.reason,
    socket: refused.socket },
    { ok: false, reason: 'not-admitted', socket: null });
  assert.equal(refused.reachability, 'private-endpoint'); // never dialed

  // Dead endpoint + not-admitted reports not-admitted, not a dial error.
  const dead = await nodeA.dialPeer(ann(createNodeIdentity(), 1),
    { timeoutMs: 1000 });
  assert.equal(dead.reason, 'not-admitted');

  // Per-call authorizer replaces the book's; fail-closed variants.
  const perCall = await nodeA.dialPeer(ann(idC, addrC.port),
    { timeoutMs: 2000, authorizePeer: id => id === idC.nodeId });
  assert.equal(perCall.ok, true); perCall.socket.destroy();
  for (const authorizePeer of [() => 1, async () => true,
    () => { throw new Error('down'); }]) {
    const r = await nodeA.dialPeer(ann(idC, addrC.port),
      { timeoutMs: 1000, authorizePeer });
    assert.equal(r.reason, 'not-admitted');
  }
  await assert.rejects(nodeA.dialPeer(ann(idC, addrC.port),
    { authorizePeer: true }), TypeError);
});

test('dialDiscovered: admission withdrawn after selection stops that attempt only', async t => {
  const [idB, idC] = [createNodeIdentity(), createNodeIdentity()];
  const nodeB = node(idB); const addrB = await nodeB.listen();
  t.after(() => nodeB.close());
  const nodeC = node(idC); const addrC = await nodeC.listen();
  t.after(() => nodeC.close());
  // C admitted at booking + selection prune, withdrawn by dial time.
  let cChecks = 0;
  const nodeA = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true,
      authorizePeer: id => id !== idC.nodeId || ++cChecks <= 2 } });
  t.after(() => nodeA.close());
  nodeA.book.add(ann(idB, addrB.port), { source: 'bootstrap' });
  nodeA.book.add(ann(idC, addrC.port), { source: 'bootstrap' });

  const results = await nodeA.dialDiscovered({ count: 2, timeoutMs: 2000 });
  t.after(() => results.forEach(r => r.socket?.destroy()));
  const byId = new Map(results.map(r => [r.nodeId, r]));
  assert.equal(byId.get(idB.nodeId).ok, true);
  assert.deepEqual({ ok: byId.get(idC.nodeId).ok,
    reason: byId.get(idC.nodeId).reason },
    { ok: false, reason: 'not-admitted' });
});

test('openPeerChannel: not-admitted gets no direct dial and no relay fallback', async t => {
  const idC = createNodeIdentity();
  const nodeC = node(idC);
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());
  const nodeA = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true,
      authorizePeer: () => false } });
  t.after(() => nodeA.close());
  let relaySends = 0;
  const relaySession = { ok: true,
    send: async () => { relaySends++; return { ok: true }; } };
  const ch = await nodeA.openPeerChannel(ann(idC, addrC.port),
    { relaySession, timeoutMs: 1000 });
  assert.deepEqual({ ok: ch.ok, via: ch.via, reason: ch.reason },
    { ok: false, via: null, reason: 'not-admitted' });
  assert.equal(relaySends, 0);
});

test('registerWithRelay: peer authorizer does not conflate relay admission', async t => {
  const idR = createNodeIdentity();
  const relay = node(idR, { relayOptions: { serve: true } });
  const addr = await relay.listen(); t.after(() => relay.close());
  const client = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true,
      authorizePeer: () => false },
    relayOptions: {} });
  t.after(() => client.close());
  const sess = await client.registerWithRelay(ann(idR, addr.port),
    { authorizeRelay: id => id === idR.nodeId, timeoutMs: 2000 });
  assert.equal(sess.ok, true); t.after(() => sess.close());
});
