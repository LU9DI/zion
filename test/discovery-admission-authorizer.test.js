import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerBook, createPeerAnnouncement,
  handlePeerDiscoveryFrame } from '../src/peer-discovery.js';

// Gate: docs/discovery-admission-authorizer.md (pre-registered).
const introducer = createNodeIdentity().nodeId;
const annOf = (id, host, port = 7000, extra = {}) =>
  createPeerAnnouncement({ identity: id, host, port, ...extra });

test('discovery authorizer: not-admitted refused pre-slot, all sources, fail-closed', () => {
  const admitted = new Set();
  const book = new PeerBook({ authorizePeer: id => admitted.has(id) });
  // Flood of not-admitted from one subnet/introducer consumes no slots.
  for (let i = 0; i < 50; i++) {
    const r = book.add(annOf(createNodeIdentity(), `45.33.10.${i + 1}`),
      { introducedBy: introducer });
    assert.equal(r.reason, 'not-admitted');
  }
  assert.equal(book.size, 0);
  const goodId = createNodeIdentity(); admitted.add(goodId.nodeId);
  assert.equal(book.add(annOf(goodId, '45.33.10.99'),
    { introducedBy: introducer }).accepted, true);
  // Operator sources are gated too when an authorizer is configured.
  for (const source of ['bootstrap', 'direct']) {
    assert.equal(book.add(annOf(createNodeIdentity(), '45.33.11.20'),
      { source }).reason, 'not-admitted', source);
  }
  // Non-true, Promise, and throw all fail closed.
  for (const authorizePeer of [() => 1, () => 'true', async () => true,
    () => { throw new Error('boom'); }]) {
    const b = new PeerBook({ authorizePeer });
    assert.equal(b.add(annOf(createNodeIdentity(), '45.33.12.20'),
      { introducedBy: introducer }).reason, 'not-admitted');
    assert.equal(b.size, 0);
  }
  assert.throws(() => new PeerBook({ authorizePeer: true }), TypeError);
});

test('discovery authorizer: revocation purges on next use, never served', () => {
  const admitted = new Set();
  const book = new PeerBook({ authorizePeer: id => admitted.has(id) });
  const id = createNodeIdentity(); admitted.add(id.nodeId);
  const t = Date.now() - 10_000;
  assert.equal(book.add(annOf(id, '45.33.10.20', 7000, { issuedAt: t }),
    { introducedBy: introducer }).accepted, true);
  assert.equal(book.get(id.nodeId).port, 7000);
  admitted.delete(id.nodeId); // voucher revoked upstream
  assert.equal(book.get(id.nodeId), null);
  assert.equal(book.size, 0);
  assert.deepEqual(book.select(8), []);
  const resp = handlePeerDiscoveryFrame(book,
    { type: 'PEER_EXCHANGE_REQUEST', requestId: 'a'.repeat(32), want: 8 },
    { introducedBy: introducer });
  assert.deepEqual(resp.response.announcements, []);
  // A newer announcement does not resurrect a revoked peer.
  assert.equal(book.add(annOf(id, '45.33.10.20', 7001, { issuedAt: t + 1000 }),
    { introducedBy: introducer }).reason, 'not-admitted');
  const wire = handlePeerDiscoveryFrame(book,
    { type: 'PEER_ANNOUNCE', announcement: annOf(id, '45.33.10.20', 7002, { issuedAt: t + 2000 }) },
    { introducedBy: introducer });
  assert.equal(wire.accepted, 0);
});

test('discovery authorizer: revokePeer purges and tombstones', () => {
  const book = new PeerBook(); // no authorizer: manual revocation still works
  const id = createNodeIdentity();
  book.add(annOf(id, '45.33.10.20'), { introducedBy: introducer });
  assert.equal(book.revokePeer(id.nodeId), true);
  assert.equal(book.get(id.nodeId), null);
  assert.equal(book.size, 0);
  assert.equal(book.add(annOf(id, '45.33.10.20', 7001,
    { issuedAt: Date.now() + 1000 }), { introducedBy: introducer }).reason, 'revoked');
  assert.equal(book.add(annOf(id, '45.33.10.20'), { source: 'bootstrap' }).reason, 'revoked');
  assert.equal(book.revokePeer(createNodeIdentity().nodeId), false);
  assert.throws(() => book.revokePeer('nope'), TypeError);
  // Tombstone wins even over an admitting authorizer.
  const gated = new PeerBook({ authorizePeer: () => true });
  gated.revokePeer(id.nodeId);
  assert.equal(gated.add(annOf(id, '45.33.10.20'),
    { introducedBy: introducer }).reason, 'revoked');
});

test('discovery authorizer: admitted/absent authorizer unchanged', () => {
  const id = createNodeIdentity();
  const gated = new PeerBook({ authorizePeer: () => true });
  assert.equal(gated.add(annOf(id, '45.33.10.20'),
    { introducedBy: introducer }).reason, 'added');
  assert.equal(gated.select(1)[0].nodeId, id.nodeId);
  const plain = new PeerBook();
  assert.equal(plain.add(annOf(id, '45.33.10.20'),
    { introducedBy: introducer }).reason, 'added');
  assert.equal(plain.size, 1);
});
