import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/peer-channel-revocation.md (pre-registered). Loopback only.
const ann = (id, port) =>
  createPeerAnnouncement({ identity: id, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });

test('dialPeer: admission withdrawn during verification discards socket', async t => {
  const idC = createNodeIdentity();
  const nodeC = node(idC);
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());
  const nodeA = node(createNodeIdentity()); t.after(() => nodeA.close());
  let checks = 0; // pre-dial admits, post-PONG re-check refuses
  const r = await nodeA.dialPeer(ann(idC, addrC.port),
    { timeoutMs: 2000, authorizePeer: () => ++checks === 1 });
  assert.deepEqual({ ok: r.ok, reason: r.reason, socket: r.socket },
    { ok: false, reason: 'not-admitted', socket: null });
});

test('openPeerChannel: send re-checks admission (direct, relay, tombstone)', async t => {
  const idC = createNodeIdentity();
  const nodeC = node(idC);
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());
  const admitted = new Set([idC.nodeId]);
  const nodeA = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true,
      authorizePeer: id => admitted.has(id) } });
  t.after(() => nodeA.close());

  const ch = await nodeA.openPeerChannel(ann(idC, addrC.port),
    { timeoutMs: 2000 });
  assert.equal(ch.ok, true); assert.equal(ch.via, 'direct');
  t.after(() => ch.close());
  assert.deepEqual(await ch.send({ type: 'PING', nonce: '0123456789abcdef0123456789abcdef' }), { ok: true });
  admitted.delete(idC.nodeId); // withdrawal after channel opened
  assert.deepEqual(await ch.send({ type: 'PING', nonce: '0123456789abcdef0123456789abcdef' }),
    { ok: false, reason: 'not-admitted' });

  // Relay fallback: dead direct endpoint, fake relay session.
  admitted.add(idC.nodeId);
  let relaySends = 0;
  const relaySession = { ok: true,
    send: async () => { relaySends++; return { ok: true }; } };
  const rc = await nodeA.openPeerChannel(ann(idC, 1),
    { relaySession, timeoutMs: 1000 });
  assert.equal(rc.via, 'relay');
  assert.deepEqual(await rc.send({ type: 'PING', nonce: '0123456789abcdef0123456789abcdef' }), { ok: true });
  assert.equal(relaySends, 1);
  nodeA.book.revokePeer(idC.nodeId); // tombstone after channel opened
  assert.deepEqual(await rc.send({ type: 'PING', nonce: '0123456789abcdef0123456789abcdef' }),
    { ok: false, reason: 'not-admitted' });
  assert.equal(relaySends, 1);
  // Tombstone also blocks the direct channel's send.
  assert.deepEqual(await ch.send({ type: 'PING', nonce: '0123456789abcdef0123456789abcdef' }),
    { ok: false, reason: 'not-admitted' });
});
