import test from 'node:test';
import assert from 'node:assert/strict';
import { GossipForwardScheduler } from '../src/gossip-forward-scheduler.js';
import { PeerBook, createPeerAnnouncement } from '../src/peer-discovery.js';
import { createNodeIdentity } from '../src/peer-security.js';
import { P2PBootstrapCoordinator } from '../src/p2p-bootstrap-coordinator.js';

// Criteria: docs/ingress-tombstone-seeds.md
const id = c => c.repeat(64);
const rich = { bytesPerSecond: 1_000_000, burstBytes: 1_000_000,
  perOriginBytesPerSecond: 1_000_000, perSenderBytesPerSecond: 1_000_000,
  perPeerBytesPerSecond: 1_000_000, now: () => 1_000_000 };

test('scheduler: seed wins over exact-true authorizer (origin/dest), live Set revokes', () => {
  const live = new Set([id('d')]);
  const s = new GossipForwardScheduler({ ...rich, authorizePeer: () => true, revokedNodeIds: live });
  const sent = []; const deliver = n => { sent.push(n); return true; };
  const ev = o => ({ originId: o, createdAt: 1_000_000, ttlMs: 60_000 });
  assert.equal(s.enqueue({ event: ev(id('a')), senderId: id('b'),
    destinations: [id('d'), id('c')], bytes: 600, deliver }), 1);
  assert.deepEqual(sent, [id('c')]); assert.equal(s.peers.has(id('d')), false);
  live.add(id('a')); // external live-Set tombstone on origin
  assert.equal(s.enqueue({ event: ev(id('a')), senderId: id('b'),
    destinations: [id('c')], bytes: 600, deliver }), 0);
  assert.equal(s.pendingJobs, 0);
  assert.throws(() => new GossipForwardScheduler({ revokedNodeIds: ['nope'] }), TypeError);
  assert.throws(() => new GossipForwardScheduler({ revokedNodeIds: 'x' }), TypeError);
});

test('PeerBook: seed refused revoked pre-slot, admits/isRevoked, live Set prunes', () => {
  const bad = createNodeIdentity(), good = createNodeIdentity();
  const live = new Set([bad.nodeId]);
  const book = new PeerBook({ authorizePeer: () => true, revokedNodeIds: live });
  const ann = (i, h) => createPeerAnnouncement({ identity: i, host: h, port: 7000 });
  assert.equal(book.add(ann(bad, '45.33.20.1'), { source: 'direct' }).reason, 'revoked');
  assert.equal(book.size, 0); assert.equal(book.admits(bad.nodeId), false);
  assert.equal(book.isRevoked(bad.nodeId), true);
  assert.equal(book.add(ann(good, '45.33.20.2'), { source: 'direct' }).accepted, true);
  live.add(good.nodeId);
  assert.equal(book.size, 0); assert.equal(book.admits(good.nodeId), false);
  assert.throws(() => new PeerBook({ revokedNodeIds: [42] }), TypeError);
  assert.throws(() => new PeerBook({ revokedNodeIds: Array(4097).fill(id('e')) }), TypeError);
});

test('bootstrap: seeded peer never dialed despite exact-true authorizer; validation', async () => {
  const peers = ['peer-a', 'peer-b', 'peer-c'].map((peerId, i) => ({
    peerId, failureDomain: `region-${i}`, multiaddrs: [`/ip4/192.0.2.${i + 1}/tcp/4001`] }));
  const dialed = [];
  const c = new P2PBootstrapCoordinator({ bootstrapPeers: peers, minConnected: 2,
    authorizePeer: () => true, revokedNodeIds: ['peer-a'],
    dialPeer: async p => { dialed.push(p.peerId); return { peerId: p.peerId, authenticated: true }; } });
  const st = await c.start();
  assert.deepEqual(new Set(dialed), new Set(['peer-b', 'peer-c']));
  assert.equal(st.connectedCount, 2); assert.equal(c.isRevoked('peer-a'), true);
  await c.stop();
  assert.throws(() => new P2PBootstrapCoordinator({ bootstrapPeers: peers,
    dialPeer: async () => {}, revokedNodeIds: ['bad\nid'] }), TypeError);
});
