import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';
import { DhtProviderDiscovery } from '../src/dht-provider-discovery.js';
import { GossipRelay } from '../src/gossip-relay.js';
import { RelayBook, createRelayAnnouncement } from '../src/relay-discovery.js';

// Gate: docs/discovery-relay-tombstone-seeds.md (pre-registered).
const chunk = 'a'.repeat(64);

test('DHT seed wins over authorizer pre-slot; live Set mid-scan drops collected', async () => {
  const routing = { async provideChunk() {},
    async *findChunkProviders() { yield { peerId: 'peer-a', multiaddrs: [] };
      yield { peerId: 'peer-b', multiaddrs: [] }; } };
  const d = new DhtProviderDiscovery({ routing, hasChunk: async () => true,
    maxProviders: 1, authorizeProvider: () => true, revokedNodeIds: ['peer-a'] });
  assert.deepEqual((await d.findProviders(chunk)).map(p => p.peerId), ['peer-b']);
  const live = new Set();
  const revoking = { async provideChunk() {},
    async *findChunkProviders() { yield { peerId: 'peer-a', multiaddrs: [] };
      live.add('peer-a'); yield { peerId: 'peer-b', multiaddrs: [] }; } };
  const d2 = new DhtProviderDiscovery({ routing: revoking,
    hasChunk: async () => true, authorizeProvider: () => true,
    revokedNodeIds: live });
  assert.deepEqual((await d2.findProviders(chunk)).map(p => p.peerId), ['peer-b']);
  for (const bad of [['bad\nid'], 'peer-a', [42], Array(4097).fill('x')]) {
    assert.throws(() => new DhtProviderDiscovery({ routing,
      hasChunk: async () => true, revokedNodeIds: bad }), TypeError);
  }
});

test('gossip seed refuses origin and peer-* subject; live add hides transitions', () => {
  const bad = createNodeIdentity(); const good = createNodeIdentity();
  const src = () => new GossipRelay({ now: () => 1000 });
  const badEvent = src().create({ identity: bad, type: 'chunk-available', chunkId: chunk });
  const subjectEvent = src().create({ identity: good, type: 'peer-seen', peerId: bad.nodeId });
  const relay = new GossipRelay({ now: () => 1000, authorizeOrigin: () => true,
    revokedNodeIds: [bad.nodeId] });
  assert.equal(relay.accept(badEvent).reason, 'not-admitted');
  assert.equal(relay.accept(subjectEvent).reason, 'not-admitted');
  assert.deepEqual(relay.snapshot(), []);
  const live = new Set();
  const relay2 = new GossipRelay({ now: () => 1000, authorizeOrigin: () => true,
    revokedNodeIds: live });
  assert.equal(relay2.accept(src().create({ identity: good,
    type: 'chunk-available', chunkId: chunk })).accepted, true);
  assert.equal(relay2.transitionSnapshot().length, 1);
  live.add(good.nodeId);
  assert.deepEqual(relay2.transitionSnapshot(), []);
  assert.throws(() => new GossipRelay({ revokedNodeIds: ['nope'] }), TypeError);
});

test('RelayBook seed: revoked all sources pre-slot; live add purges booked relay', () => {
  const ann = id => createRelayAnnouncement({ identity: id,
    announcement: createPeerAnnouncement({ identity: id, host: '45.30.0.1', port: 7000 }) });
  const bad = createNodeIdentity(); const intro = createNodeIdentity().nodeId;
  const book = new RelayBook({ authorizeRelay: () => true,
    revokedNodeIds: [bad.nodeId] });
  for (const source of ['bootstrap', 'direct']) {
    assert.equal(book.add(ann(bad), { source }).reason, 'revoked');
  }
  assert.equal(book.add(ann(bad), { introducedBy: intro }).reason, 'revoked');
  assert.equal(book.size, 0);
  const live = new Set(); const good = createNodeIdentity();
  const book2 = new RelayBook({ authorizeRelay: () => true, revokedNodeIds: live });
  assert.equal(book2.add(ann(good), { source: 'direct' }).accepted, true);
  live.add(good.nodeId);
  assert.equal(book2.get(good.nodeId), null);
  assert.equal(book2.size, 0);
  assert.throws(() => new RelayBook({ revokedNodeIds: new Set(['nope']) }), TypeError);
});

test('relay endpoint seed refuses registration; live add beats pending authorizer', async t => {
  const ann = (identity, port) =>
    createPeerAnnouncement({ identity, host: '127.0.0.1', port });
  const node = (identity, extra = {}) => createBootstrapNode({ identity,
    bookOptions: { allowPrivateAddresses: true }, ...extra });
  const setup = async relayOptions => {
    const idR = createNodeIdentity();
    const relay = node(idR, { relayOptions });
    const addr = await relay.listen(); t.after(() => relay.close());
    const attempt = async identity => {
      const n = node(identity, { relayOptions: {} }); t.after(() => n.close());
      const sess = await n.registerWithRelay(ann(idR, addr.port),
        { timeoutMs: 2000, keepalive: false });
      if (sess.ok) t.after(() => sess.close());
      return sess;
    };
    return { relay, attempt };
  };
  const bad = createNodeIdentity();
  const seeded = await setup({ serve: true, authorizeRegistration: () => true,
    revokedNodeIds: [bad.nodeId] });
  assert.equal((await seeded.attempt(bad)).reason, 'not-admitted');
  assert.equal((await seeded.attempt(createNodeIdentity())).ok, true);
  // Live add while async authorizer decision pending wins over late true.
  const live = new Set(); const pendingId = createNodeIdentity();
  let release; const gate = new Promise(r => { release = r; });
  const pending = await setup({ serve: true, revokedNodeIds: live,
    authorizeRegistration: async () => { await gate; return true; } });
  const attemptPromise = pending.attempt(pendingId);
  await new Promise(r => setTimeout(r, 100));
  live.add(pendingId.nodeId); release();
  assert.equal((await attemptPromise).reason, 'not-admitted');
  assert.throws(() => node(createNodeIdentity(),
    { relayOptions: { serve: true, revokedNodeIds: ['nope'] } }), TypeError);
});
