import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { fetchChunksParallel } from '../src/parallel-chunk-fetcher.js';

// Criteria: docs/parallel-fetch-authorizer.md (registered before impl).
const sha = b => createHash('sha256').update(b).digest('hex');
const id = c => c.repeat(64);
const socket = () => ({ destroyed: false, writable: true });

function harness(chunksByPeer, onCall) {
  const calls = [];
  const storageService = {
    identity: { nodeId: id('0') },
    async fetchChunk(_transport, _socket, nodeId, chunkId) {
      calls.push({ nodeId, chunkId });
      onCall?.(nodeId, chunkId);
      const bytes = chunksByPeer.get(nodeId)?.get(chunkId);
      if (!bytes) throw new Error('not held');
      return bytes;
    },
  };
  return { calls, transport: { send() {} }, storageService };
}
const peer = nodeId => ({ nodeId, socket: socket() });
const held = (...bufs) => new Map(bufs.map(b => [sha(b), b]));

test('not-admitted peer is never asked and consumes no worker slot', async () => {
  const a = Buffer.from('chunk-a'), b = Buffer.from('chunk-b');
  const bad = id('b'), good = id('9');
  const { calls, transport, storageService } = harness(new Map([
    [bad, held(a, b)], [good, held(a, b)],
  ]));
  const got = await fetchChunksParallel({
    transport, storageService, peers: [peer(bad), peer(good)],
    chunks: [sha(a), sha(b)], maxWorkers: 1,
    authorizePeer: nodeId => nodeId === good,
  });
  assert.deepEqual(got, [a, b]);
  assert.ok(calls.length > 0 && calls.every(c => c.nodeId === good));
});

test('chunk restricted to not-admitted peers fails with zero dispatch', async () => {
  const a = Buffer.from('chunk-a');
  const bad = id('b');
  const { calls, transport, storageService } = harness(new Map([[bad, held(a)]]));
  await assert.rejects(fetchChunksParallel({
    transport, storageService, peers: [peer(bad)],
    chunks: [{ chunkId: sha(a), peerIds: [bad] }],
    authorizePeer: () => false,
  }), AggregateError);
  assert.equal(calls.length, 0);
});

test('revocation mid-fetch stops further dispatch to that peer', async () => {
  const a = Buffer.from('chunk-a'), b = Buffer.from('chunk-b');
  const only = id('a');
  let admitted = true;
  const { calls, transport, storageService } = harness(
    new Map([[only, held(a, b)]]), () => { admitted = false; });
  await assert.rejects(fetchChunksParallel({
    transport, storageService, peers: [peer(only)],
    chunks: [sha(a), sha(b)], concurrencyPerPeer: 1,
    authorizePeer: () => admitted,
  }), AggregateError);
  assert.equal(calls.length, 1);
});

test('fail-closed authorizer admits nobody; non-function throws; absent is unchanged', async () => {
  const a = Buffer.from('chunk-a');
  const only = id('a');
  for (const authorizePeer of [() => { throw new Error('down'); }, () => 'yes', () => Promise.resolve(true)]) {
    const { calls, transport, storageService } = harness(new Map([[only, held(a)]]));
    await assert.rejects(fetchChunksParallel({
      transport, storageService, peers: [peer(only)], chunks: [sha(a)], authorizePeer,
    }), AggregateError);
    assert.equal(calls.length, 0);
  }
  const { transport, storageService } = harness(new Map([[only, held(a)]]));
  await assert.rejects(fetchChunksParallel({
    transport, storageService, peers: [peer(only)], chunks: [sha(a)], authorizePeer: 'yes',
  }), TypeError);
  assert.deepEqual(await fetchChunksParallel({
    transport, storageService, peers: [peer(only)], chunks: [sha(a)],
  }), [a]);
});
