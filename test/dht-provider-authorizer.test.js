import test from 'node:test';
import assert from 'node:assert/strict';
import { DhtProviderDiscovery } from '../src/dht-provider-discovery.js';

// Gate: docs/dht-provider-authorizer.md (pre-registered).
const chunk = 'a'.repeat(64);
const routingOf = providers => ({
  async provideChunk() {},
  async *findChunkProviders() { yield* providers; }
});
const make = (providers, extra = {}) => new DhtProviderDiscovery({
  routing: routingOf(providers), hasChunk: async () => true, ...extra
});

test('not-admitted provider dropped pre-slot, multiaddrs unread, scan budget intact', async () => {
  let addrReads = 0;
  const bad = { peerId: 'peer-bad', get multiaddrs() { addrReads += 1; return ['/ip4/127.0.0.1/tcp/1']; } };
  const d = make([bad, { peerId: 'peer-good', multiaddrs: ['/ip4/127.0.0.1/tcp/2'] }],
    { maxProviders: 1, authorizeProvider: id => id === 'peer-good' });
  const found = await d.findProviders(chunk);
  assert.deepEqual(found.map(p => p.peerId), ['peer-good']);
  assert.equal(addrReads, 0);
  // Flood of not-admitted providers still exhausts the scan budget:
  // maxProviders 1 -> 16 scanned, so the admitted 17th is never seen.
  const flood = Array.from({ length: 16 }, (_, i) => ({ peerId: `bad-${i}`, multiaddrs: [] }));
  const d2 = make([...flood, { peerId: 'peer-good', multiaddrs: [] }],
    { maxProviders: 1, authorizeProvider: id => id === 'peer-good' });
  assert.deepEqual(await d2.findProviders(chunk), []);
});

test('revokeProvider tombstone wins over authorizer, incl. mid-scan; verdict flip too', async () => {
  const d = make([{ peerId: 'peer-a', multiaddrs: [] }, { peerId: 'peer-b', multiaddrs: [] }],
    { authorizeProvider: () => true });
  d.revokeProvider('peer-a');
  assert.deepEqual((await d.findProviders(chunk)).map(p => p.peerId), ['peer-b']);
  assert.throws(() => d.revokeProvider('bad\nid'), TypeError);

  let d2;
  const revoking = {
    async provideChunk() {},
    async *findChunkProviders() {
      yield { peerId: 'peer-a', multiaddrs: [] };
      d2.revokeProvider('peer-a');
      yield { peerId: 'peer-b', multiaddrs: [] };
    }
  };
  d2 = new DhtProviderDiscovery({ routing: revoking, hasChunk: async () => true, authorizeProvider: () => true });
  assert.deepEqual((await d2.findProviders(chunk)).map(p => p.peerId), ['peer-b']);

  let admitted = true;
  const flipping = {
    async provideChunk() {},
    async *findChunkProviders() {
      yield { peerId: 'peer-a', multiaddrs: [] };
      admitted = false;
      yield { peerId: 'peer-b', multiaddrs: [] };
    }
  };
  const d3 = new DhtProviderDiscovery({ routing: flipping, hasChunk: async () => true, authorizeProvider: () => admitted });
  assert.deepEqual(await d3.findProviders(chunk), []);
});

test('fail-closed authorizer admits nobody; non-function throws; absent = unchanged', async () => {
  const providers = [{ peerId: 'peer-a', multiaddrs: [] }];
  for (const authorizeProvider of [() => { throw new Error('x'); }, () => 'yes', async () => true, () => 1]) {
    assert.deepEqual(await make(providers, { authorizeProvider }).findProviders(chunk), []);
  }
  assert.throws(() => make(providers, { authorizeProvider: 'peer-a' }), TypeError);
  assert.deepEqual((await make(providers).findProviders(chunk)).map(p => p.peerId), ['peer-a']);
  assert.deepEqual(
    (await make(providers, { authorizeProvider: () => true }).findProviders(chunk)).map(p => p.peerId),
    ['peer-a']);
});
