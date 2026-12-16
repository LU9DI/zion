import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapManifest } from '../src/bootstrap-manifest.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/join-authorizer.md (pre-registered). Loopback only.
const ann = (id, port) =>
  createPeerAnnouncement({ identity: id, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });
const settle = () => new Promise(r => setTimeout(r, 50));

test('join: not-admitted seed never seeded/dialed, fallback seed joins', async t => {
  const [idA, idB, idE] = [createNodeIdentity(), createNodeIdentity(),
    createNodeIdentity()];
  const nodeB = node(idB); const addrB = await nodeB.listen();
  t.after(() => nodeB.close());
  const nodeE = node(idE); const addrE = await nodeE.listen();
  t.after(() => nodeE.close());
  const nodeA = node(idA, { selfAnnouncement: ann(idA, 7999) });
  t.after(() => nodeA.close());

  const joined = await nodeA.join([ann(idB, addrB.port), ann(idE, addrE.port)],
    { timeoutMs: 2000, authorizePeer: id => id !== idB.nodeId });
  assert.equal(joined.ok, true);
  assert.equal(joined.bootstrapNodeId, idE.nodeId);
  assert.deepEqual(joined.failures.map(f => f.reason), ['not-admitted']);
  assert.equal(nodeA.book.get(idB.nodeId), null);
  await settle();
  assert.equal(nodeB.book.get(idA.nodeId), null, 'no self-announcement leak');

  // Control: admitted join does announce A to B.
  assert.equal((await nodeA.join([ann(idB, addrB.port)],
    { timeoutMs: 2000 })).ok, true);
  await settle();
  assert.notEqual(nodeB.book.get(idA.nodeId), null);
});

test('join: learned peers refused per-call are not booked, offered intact', async t => {
  const [idB, idC, idD] = [createNodeIdentity(), createNodeIdentity(),
    createNodeIdentity()];
  const nodeB = node(idB);
  nodeB.book.add(ann(idC, 7001), { source: 'bootstrap' });
  nodeB.book.add(ann(idD, 7002), { source: 'bootstrap' });
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const nodeA = node(createNodeIdentity()); t.after(() => nodeA.close());

  const joined = await nodeA.join([ann(idB, addrB.port)],
    { timeoutMs: 2000, authorizePeer: id => id !== idD.nodeId });
  assert.equal(joined.ok, true);
  assert.equal(joined.offered, 2);
  assert.equal(joined.learned, 1);
  assert.notEqual(nodeA.book.get(idC.nodeId), null);
  assert.equal(nodeA.book.get(idD.nodeId), null);
});

test('join: withdrawal during exchange discards reply, books nothing learned', async t => {
  const [idB, idC] = [createNodeIdentity(), createNodeIdentity()];
  const nodeB = node(idB);
  nodeB.book.add(ann(idC, 7001), { source: 'bootstrap' });
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const nodeA = node(createNodeIdentity()); t.after(() => nodeA.close());

  let checks = 0; // pre-seed + post-connect admit, response re-check refuses
  const joined = await nodeA.join([ann(idB, addrB.port)],
    { timeoutMs: 2000, authorizePeer: () => ++checks <= 2 });
  assert.equal(joined.ok, false);
  assert.deepEqual(joined.failures.map(f => f.reason), ['not-admitted']);
  assert.equal(joined.learned, 0);
  assert.equal(nodeA.book.get(idC.nodeId), null);
});

test('join: tombstone wins over null/function; null joins; bad type throws', async t => {
  const idB = createNodeIdentity();
  const nodeB = node(idB); const addrB = await nodeB.listen();
  t.after(() => nodeB.close());
  const nodeA = node(createNodeIdentity()); t.after(() => nodeA.close());
  nodeA.book.revokePeer(idB.nodeId);
  for (const authorizePeer of [null, () => true]) {
    const r = await nodeA.join([ann(idB, addrB.port)],
      { timeoutMs: 2000, authorizePeer });
    assert.equal(r.ok, false);
    assert.deepEqual(r.failures.map(f => f.reason), ['not-admitted']);
  }
  await assert.rejects(nodeA.join([ann(idB, addrB.port)],
    { authorizePeer: 'yes' }), /authorizePeer must be a function/);

  const nodeD = node(createNodeIdentity()); t.after(() => nodeD.close());
  assert.equal((await nodeD.join([ann(idB, addrB.port)],
    { timeoutMs: 2000, authorizePeer: null })).ok, true);
});

test('join: book authorizer is a floor per-call admits-all cannot widen', async t => {
  const idB = createNodeIdentity();
  const nodeB = node(idB); const addrB = await nodeB.listen();
  t.after(() => nodeB.close());
  const nodeA = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true,
      authorizePeer: id => id !== idB.nodeId } });
  t.after(() => nodeA.close());
  const r = await nodeA.join([ann(idB, addrB.port)],
    { timeoutMs: 2000, authorizePeer: () => true });
  assert.equal(r.ok, false);
  assert.deepEqual(r.failures.map(f => f.reason), ['not-admitted']);
  assert.equal(nodeA.book.size, 0);
});

test('joinFromManifest: authorizePeer passes through to join', async t => {
  const operator = createNodeIdentity(); const idB = createNodeIdentity();
  const nodeB = node(idB); const addrB = await nodeB.listen();
  t.after(() => nodeB.close());
  const networkId = 'c'.repeat(64);
  const manifest = createBootstrapManifest({ operatorIdentity: operator,
    networkId, allowPrivateAddresses: true,
    announcements: [ann(idB, addrB.port)] });
  const nodeA = node(createNodeIdentity()); t.after(() => nodeA.close());
  const r = await nodeA.joinFromManifest(manifest,
    { pinnedOperatorNodeId: operator.nodeId, networkId, timeoutMs: 2000,
      authorizePeer: () => false });
  assert.equal(r.ok, false);
  assert.deepEqual(r.failures.map(f => f.reason), ['not-admitted']);
  assert.equal(nodeA.book.size, 0);
});
