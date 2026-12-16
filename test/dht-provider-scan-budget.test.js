import test from 'node:test';
import assert from 'node:assert/strict';
import { DhtProviderDiscovery } from '../src/dht-provider-discovery.js';

// Gate: docs/dht-provider-scan-budget.md (pre-registered).
const chunk = 'a'.repeat(64);

function routingFrom(iterator) {
  return {
    async provideChunk() {},
    findChunkProviders() { return { [Symbol.asyncIterator]: () => iterator }; }
  };
}

test('invalid/duplicate flood is cut at scan cap, returns found, closes iterator', async () => {
  let scanned = 0, returned = 0;
  const iterator = {
    async next() {
      scanned += 1;
      if (scanned === 1) return { done: false, value: { peerId: 'peer-a', multiaddrs: [] } };
      return { done: false, value: { peerId: 'bad\npeer', multiaddrs: [] } };
    },
    async return() { returned += 1; return { done: true }; }
  };
  const discovery = new DhtProviderDiscovery({
    routing: routingFrom(iterator), hasChunk: async () => true,
    maxProviders: 2, timeoutMs: 5_000
  });
  const result = await discovery.findProviders(chunk);
  assert.deepEqual(result.map(p => p.peerId), ['peer-a']);
  assert.equal(scanned, 32); // maxProviders * 16
  assert.equal(returned, 1);
});

test('result cap early exit closes iterator', async () => {
  let returned = 0;
  const providers = [{ peerId: 'p1', multiaddrs: [] }, { peerId: 'p2', multiaddrs: [] }];
  const iterator = {
    async next() {
      const value = providers.shift();
      return value ? { done: false, value } : new Promise(() => {});
    },
    async return() { returned += 1; return { done: true }; }
  };
  const discovery = new DhtProviderDiscovery({
    routing: routingFrom(iterator), hasChunk: async () => true, maxProviders: 1
  });
  assert.deepEqual((await discovery.findProviders(chunk)).map(p => p.peerId), ['p1']);
  assert.equal(returned, 1);
});

test('throwing id/multiaddr conversions are skipped, later valid kept', async () => {
  const providers = [
    { id: { toString() { throw new Error('boom'); } }, multiaddrs: [] },
    { peerId: 'peer-ok', multiaddrs: [{ toString() { throw new Error('boom'); } }, '/ip4/127.0.0.1/tcp/1'] }
  ];
  const routing = {
    async provideChunk() {},
    async *findChunkProviders() { yield* providers; }
  };
  const discovery = new DhtProviderDiscovery({ routing, hasChunk: async () => true });
  const result = await discovery.findProviders(chunk);
  assert.deepEqual(result.map(p => p.peerId), ['peer-ok']);
  assert.deepEqual(result[0].multiaddrs, ['/ip4/127.0.0.1/tcp/1']);
});

test('multiaddr examination capped at 64 entries', async () => {
  let converted = 0;
  const multiaddrs = Array.from({ length: 200 }, () => ({
    toString() { converted += 1; return '/ip4/127.0.0.1/tcp/1'; }
  }));
  const routing = {
    async provideChunk() {},
    async *findChunkProviders() { yield { peerId: 'peer-a', multiaddrs }; }
  };
  const discovery = new DhtProviderDiscovery({ routing, hasChunk: async () => true });
  const result = await discovery.findProviders(chunk);
  assert.equal(converted, 64);
  assert.deepEqual(result[0].multiaddrs, ['/ip4/127.0.0.1/tcp/1']);
});
