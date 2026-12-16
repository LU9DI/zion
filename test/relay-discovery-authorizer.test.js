import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { RelayBook, createRelayAnnouncement,
  handleRelayDiscoveryFrame } from '../src/relay-discovery.js';

// Gates: docs/relay-discovery-authorizer.md (pre-registered).
const ann = (id, host = '45.30.0.1', extra = {}) => createRelayAnnouncement({
  identity: id, announcement: createPeerAnnouncement({ identity: id, host, port: 7000 }), ...extra });

test('authorizeRelay: not-admitted refused pre-slot, all sources, fail-closed', () => {
  const admitted = new Set(); const intro = createNodeIdentity().nodeId;
  const book = new RelayBook({ maxRelays: 4, maxPerSubnet: 1, maxPerIntroducer: 1,
    authorizeRelay: id => admitted.has(id) });
  for (let i = 0; i < 10; i++) {
    assert.equal(book.add(ann(createNodeIdentity()), { introducedBy: intro }).reason, 'not-admitted');
  }
  assert.equal(book.add(ann(createNodeIdentity()), { source: 'bootstrap' }).reason, 'not-admitted');
  assert.equal(book.add(ann(createNodeIdentity()), { source: 'direct' }).reason, 'not-admitted');
  assert.equal(book.size, 0);
  const good = createNodeIdentity(); admitted.add(good.nodeId);
  assert.equal(book.add(ann(good), { introducedBy: intro }).accepted, true);
  // Non-true / Promise / throw all fail closed.
  for (const authorizeRelay of [() => 1, () => Promise.resolve(true),
      () => { throw new Error('x'); }]) {
    const b = new RelayBook({ authorizeRelay });
    assert.equal(b.add(ann(createNodeIdentity()), { source: 'direct' }).reason, 'not-admitted');
    assert.equal(b.size, 0);
  }
  assert.throws(() => new RelayBook({ authorizeRelay: true }), TypeError);
});

test('revocation via authorizer: purged on use, never served/selected, re-add refused', () => {
  const admitted = new Set(); const id = createNodeIdentity(); admitted.add(id.nodeId);
  const book = new RelayBook({ authorizeRelay: x => admitted.has(x) });
  assert.equal(book.add(ann(id), { source: 'direct' }).accepted, true);
  assert.equal(book.candidates().length, 1);
  admitted.delete(id.nodeId);
  assert.equal(book.get(id.nodeId), null);
  assert.equal(book.size, 0);
  assert.deepEqual(book.list(8), []);
  assert.equal(book.candidates().length, 0);
  assert.equal(book.select().selected.length, 0);
  const r = handleRelayDiscoveryFrame(book,
    { type: 'RELAY_DISCOVERY_REQUEST', requestId: 'a'.repeat(32), want: 8 },
    { introducedBy: createNodeIdentity().nodeId });
  assert.deepEqual(r.response.relayAnns, []);
  const newer = ann(id, '45.30.0.1', { issuedAt: Date.now() + 1000 });
  assert.equal(book.add(newer, { source: 'direct' }).reason, 'not-admitted');
});

test('revokeRelay: immediate purge + tombstone beats authorizer and no-authorizer', () => {
  const id = createNodeIdentity();
  for (const opts of [{ authorizeRelay: () => true }, {}]) {
    const book = new RelayBook(opts);
    assert.equal(book.add(ann(id), { source: 'direct' }).accepted, true);
    assert.equal(book.revokeRelay(id.nodeId), true);
    assert.equal(book.get(id.nodeId), null);
    assert.equal(book.size, 0);
    for (const source of ['bootstrap', 'direct']) {
      assert.equal(book.add(ann(id), { source }).reason, 'revoked');
    }
    assert.equal(book.add(ann(id),
      { introducedBy: createNodeIdentity().nodeId }).reason, 'revoked');
    assert.throws(() => book.revokeRelay('nope'), TypeError);
    assert.throws(() => book.revokeRelay(null), TypeError);
  }
});
