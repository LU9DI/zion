import test from 'node:test';
import { EventEmitter } from 'node:events';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { OpaqueReplicaStore, PeerStorageService } from '../src/peer-storage-service.js';
import { fetchChunksParallel } from '../src/parallel-chunk-fetcher.js';

const MAX = 512 * 1024;
const envelope = size => Buffer.concat([Buffer.from('REAC1'), randomBytes(28), randomBytes(size)]);
const sha = b => createHash('sha256').update(b).digest('hex');

async function startPeer(t, chunks) {
  const root = await mkdtemp(path.join(tmpdir(), 'zion-par-')); t.after(() => rm(root, { recursive: true, force: true }));
  const identity = createNodeIdentity();
  const store = new OpaqueReplicaStore(root, { maxChunkBytes: MAX, maxStorageBytes: 16 * MAX }); await store.init();
  for (const bytes of chunks) await store.put(sha(bytes), bytes);
  const service = new PeerStorageService({ identity, store, maxChunkBytes: MAX, partBytes: 32 * 1024 });
  const server = new PeerTransport({ identity, onMessage: (m, s) => service.handle(m, s, server) });
  const addr = await server.listen(); t.after(() => server.close());
  return { identity, addr };
}

async function client(t, peerInfos) {
  const identity = createNodeIdentity();
  const service = new PeerStorageService({ identity, store: {}, maxChunkBytes: MAX, partBytes: 32 * 1024 });
  const sockets = [];
  const transport = new PeerTransport({ identity, onMessage: async (m, socket) => { if (m.payload.type === 'CHUNK_DATA') await service.handle(m, socket, transport); } });
  const peers = [];
  for (const { identity: peerIdentity, addr } of peerInfos) {
    const socket = await transport.connect('127.0.0.1', addr.port); sockets.push(socket);
    peers.push({ nodeId: peerIdentity.nodeId, socket });
  }
  t.after(() => { sockets.forEach(s => s.destroy()); transport.close(); });
  return { transport, service, peers };
}

test('fetches chunks from several peers in parallel and returns them in request order', async t => {
  const chunks = Array.from({ length: 6 }, () => envelope(100_000));
  const a = await startPeer(t, chunks.slice(0, 4)); const b = await startPeer(t, chunks.slice(2));
  const { transport, service, peers } = await client(t, [a, b]);
  const wanted = [chunks[5], chunks[0], chunks[3], chunks[1], chunks[4], chunks[2]];
  const holders = chunk => [a, b].filter((_, i) => (i === 0 ? chunks.slice(0, 4) : chunks.slice(2)).includes(chunk)).map(p => p.identity.nodeId);
  const got = await fetchChunksParallel({ transport, storageService: service, peers, chunks: wanted.map(chunk => ({ chunkId: sha(chunk), peerIds: holders(chunk) })), concurrencyPerPeer: 2 });
  assert.equal(got.length, 6);
  got.forEach((bytes, i) => assert.deepEqual(bytes, wanted[i]));
});

test('retries a chunk on the next candidate peer when the first one drops the connection, and reports unrecoverable chunks', async t => {
  const have = envelope(80_000); const missing = envelope(80_000);
  const empty = await startPeer(t, []); const full = await startPeer(t, [have]);
  const { transport, service, peers } = await client(t, [empty, full]);
  const both = [empty.identity.nodeId, full.identity.nodeId];
  const started = Date.now();
  const [bytes] = await fetchChunksParallel({ transport, storageService: service, peers, chunks: [{ chunkId: sha(have), peerIds: both }], timeoutMs: 10_000 });
  assert.deepEqual(bytes, have);
  assert.ok(Date.now() - started < 1_000, 'retry should not wait for the closed peer request timeout');
  await assert.rejects(fetchChunksParallel({ transport, storageService: service, peers: [peers[1]], chunks: [{ chunkId: sha(missing), peerIds: [full.identity.nodeId] }], timeoutMs: 10_000 }),
    error => error instanceof AggregateError && error.errors.length === 1);
});

test('aborting an in-flight chunk request cleans up pending state promptly', async t => {
  const { service, peers } = await client(t, []);
  const controller = new AbortController();
  const socket = new EventEmitter();
  socket.destroyed = false;
  socket.writable = true;
  const sent = [];
  const transport = { send(_socket, message) { sent.push(message); } };
  const peerNodeId = peers[0]?.nodeId ?? createNodeIdentity().nodeId;
  const lateBytes = envelope(100);
  const pending = service.fetchChunk(transport, socket, peerNodeId,
    sha(lateBytes), { timeoutMs: 10_000, signal: controller.signal });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(service.pendingGets.size, 1);
  controller.abort();
  await assert.rejects(pending, error => error.name === 'AbortError');
  assert.equal(service.pendingGets.size, 0);
  assert.equal(socket.listenerCount('close'), 0);

  // A response already on the wire after cancellation must not be treated as an unsolicited attack
  // and destroy the shared socket, which may carry other parallel chunk requests.
  await assert.doesNotReject(service.handle({ nodeId: peerNodeId, payload: {
    type: 'CHUNK_DATA', transferId: 'd'.repeat(32), requestId: sent[0].requestId,
    chunkId: sha(lateBytes), totalBytes: lateBytes.length, partIndex: 0, partCount: 1,
    data: lateBytes.toString('base64')
  } }, socket, transport));
});

test('rejects invalid requests and unusable peers without touching the network', async t => {
  const { transport, service } = await client(t, []);
  await assert.rejects(fetchChunksParallel({ transport, storageService: service, peers: [], chunks: ['nope'] }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport: {}, storageService: service, peers: [], chunks: [] }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport, storageService: {}, peers: [], chunks: [] }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport, storageService: service, peers: [], chunks: [], timeoutMs: 1 }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport, storageService: service, peers: [], chunks: [], signal: {} }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport, storageService: service, peers: [], chunks: [{ chunkId: 'a'.repeat(64), peerIds: 'malformed' }] }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport, storageService: service, peers: [], chunks: ['a'.repeat(64)] }), AggregateError);
});


test('parallel fetch rejects with AbortError when cancelled in flight', async () => {
  const controller = new AbortController();
  const nodeId = 'a'.repeat(64);
  const storageService = {
    identity: { nodeId: 'b'.repeat(64) },
    maxTransfers: 1,
    maxBufferedBytes: 1024,
    maxChunkBytes: 1024,
    fetchChunk(_transport, _socket, _peerNodeId, _chunkId, { signal }) {
      return new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(Object.assign(new Error('cancelled'), { name: 'AbortError' })), { once: true });
      });
    }
  };
  const promise = fetchChunksParallel({
    transport: { send() {} }, storageService,
    peers: [{ nodeId, socket: { destroyed: false, writable: true } }],
    chunks: ['c'.repeat(64)], signal: controller.signal
  });
  await new Promise(resolve => setImmediate(resolve));
  controller.abort();
  await assert.rejects(promise, error => error.name === 'AbortError');
});

test('direct chunk fetch rejects a pre-aborted signal before a blocked integrity check', async () => {
  const controller = new AbortController();
  controller.abort();
  const identity = createNodeIdentity();
  const service = new PeerStorageService({
    identity, store: {},
    integrityGuard: {
      assertHealthy() {},
      checkHealthy() { return new Promise(() => {}); }
    }
  });
  await assert.rejects(
    service.fetchChunk({ send() { throw new Error('must not send'); } },
      { destroyed: false, writable: true }, 'a'.repeat(64), 'b'.repeat(64),
      { signal: controller.signal }),
    error => error.name === 'AbortError'
  );
});

test('direct chunk fetch cancellation interrupts a pending integrity check', async () => {
  const controller = new AbortController();
  const identity = createNodeIdentity();
  const service = new PeerStorageService({
    identity, store: {},
    integrityGuard: {
      assertHealthy() {},
      checkHealthy() { return new Promise(() => {}); }
    }
  });
  const pending = service.fetchChunk({ send() { throw new Error('must not send'); } },
    { destroyed: false, writable: true }, 'a'.repeat(64), 'b'.repeat(64),
    { signal: controller.signal });
  controller.abort();
  await assert.rejects(pending, error => error.name === 'AbortError');
});

test('parallel fetch honors a signal already aborted before scheduling', async () => {
  const controller = new AbortController(); controller.abort();
  await assert.rejects(fetchChunksParallel({
    transport: { send() {} }, storageService: { identity: { nodeId: 'b'.repeat(64) }, fetchChunk() { throw new Error('must not fetch'); } },
    peers: [], chunks: [], signal: controller.signal
  }), error => error.name === 'AbortError');
});


test('keeps failures separate for duplicate chunk IDs with different peer restrictions', async () => {
  const chunkId = 'c'.repeat(64);
  const storageService = {
    identity: { nodeId: 'z'.repeat(64) },
    maxTransfers: 2, maxBufferedBytes: 2048, maxChunkBytes: 1024,
    async fetchChunk(_transport, _socket, peerNodeId) {
      throw new Error(`failure-${peerNodeId[0]}`);
    }
  };
  const peers = ['a', 'b'].map(letter => ({
    nodeId: letter.repeat(64),
    socket: { destroyed: false, writable: true }
  }));
  await assert.rejects(fetchChunksParallel({
    transport: { send() {} }, storageService, peers,
    chunks: [
      { chunkId, peerIds: [peers[0].nodeId] },
      { chunkId, peerIds: [peers[1].nodeId] }
    ]
  }), error => {
    assert.ok(error instanceof AggregateError);
    assert.deepEqual(error.errors.map(item => item.message), ['failure-a', 'failure-b']);
    return true;
  });
});

test('parallel fetch rejects a non-Buffer response even when its bytes would hash correctly', async () => {
  const bytes = Buffer.from('x');
  const nodeId = 'a'.repeat(64);
  const storageService = {
    identity: { nodeId: 'b'.repeat(64) }, maxTransfers: 1, maxBufferedBytes: 1024, maxChunkBytes: 1024,
    async fetchChunk() { return bytes.toString(); }
  };
  await assert.rejects(fetchChunksParallel({
    transport: { send() {} }, storageService,
    peers: [{ nodeId, socket: { destroyed: false, writable: true } }],
    chunks: [sha(bytes)]
  }), error => error instanceof AggregateError && error.errors.some(item => /not a Buffer/.test(item.message)));
});

test('parallel fetch rejects non-numeric service limits instead of deadlocking on NaN slots', async () => {
  const storageService = {
    identity: { nodeId: 'b'.repeat(64) }, maxTransfers: 'many', maxBufferedBytes: 1024, maxChunkBytes: 1024,
    async fetchChunk() { throw new Error('must not fetch'); }
  };
  await assert.rejects(fetchChunksParallel({
    transport: { send() {} }, storageService,
    peers: [{ nodeId: 'a'.repeat(64), socket: { destroyed: false, writable: true } }],
    chunks: ['c'.repeat(64)]
  }), TypeError);
});

test('late frames for a cancelled request are dropped even with a mismatched chunkId, and partial transfers free their buffer', async t => {
  const service = new PeerStorageService({ identity: createNodeIdentity(), store: {}, maxChunkBytes: MAX, partBytes: 1024 });
  const controller = new AbortController();
  const socket = new EventEmitter();
  socket.destroyed = false;
  socket.writable = true;
  const sent = [];
  const transport = { send(_socket, message) { sent.push(message); } };
  const peerNodeId = createNodeIdentity().nodeId;
  const bytes = envelope(2000);
  const pending = service.fetchChunk(transport, socket, peerNodeId, sha(bytes), { timeoutMs: 10_000, signal: controller.signal });
  await new Promise(resolve => setImmediate(resolve));
  // One of two parts arrives before the abort: buffer is reserved.
  const part = bytes.subarray(0, 1024);
  await service.handle({ nodeId: peerNodeId, payload: {
    type: 'CHUNK_DATA', transferId: 'e'.repeat(32), requestId: sent[0].requestId,
    chunkId: sha(bytes), totalBytes: bytes.length, partIndex: 0, partCount: 2,
    data: part.toString('base64')
  } }, socket, transport);
  assert.equal(service.bufferedBytes, bytes.length);
  controller.abort();
  await assert.rejects(pending, error => error.name === 'AbortError');
  assert.equal(service.bufferedBytes, 0, 'partial transfer buffer must be freed on abort');
  assert.equal(service.transfers.size, 0);
  // Remaining part, and a frame reusing the requestId with another chunkId,
  // are both dropped without allocating buffer or throwing unsolicited.
  for (const chunkId of [sha(bytes), 'f'.repeat(64)]) {
    await assert.doesNotReject(service.handle({ nodeId: peerNodeId, payload: {
      type: 'CHUNK_DATA', transferId: 'e'.repeat(32), requestId: sent[0].requestId,
      chunkId, totalBytes: bytes.length, partIndex: 1, partCount: 2,
      data: bytes.subarray(1024).toString('base64')
    } }, socket, transport));
  }
  assert.equal(service.bufferedBytes, 0);
  assert.equal(service.transfers.size, 0);
});

test('B4: parallel fetch enforces caller-input ceilings before touching the network', async () => {
  const storageService = {
    identity: { nodeId: 'b'.repeat(64) }, maxTransfers: 2, maxBufferedBytes: 2048, maxChunkBytes: 1024,
    async fetchChunk() { throw new Error('must not fetch'); }
  };
  const peer = { nodeId: 'a'.repeat(64), socket: { destroyed: false, writable: true } };
  const chunkId = 'c'.repeat(64);
  await assert.rejects(fetchChunksParallel({ transport: { send() {} }, storageService, peers: [peer],
    chunks: [chunkId, chunkId, chunkId], maxChunks: 2 }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport: { send() {} }, storageService, peers: [peer, peer],
    chunks: [chunkId], maxPeers: 1 }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport: { send() {} }, storageService, peers: [peer],
    chunks: [{ chunkId, peerIds: [peer.nodeId, peer.nodeId] }], maxPeers: 1 }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport: { send() {} }, storageService, peers: [peer],
    chunks: [chunkId], maxWorkers: 0 }), TypeError);
  await assert.rejects(fetchChunksParallel({ transport: { send() {} }, storageService, peers: [peer],
    chunks: [chunkId], maxChunks: 100_001 }), TypeError);
});

test('B4: duplicate chunk requests are fetched once and every position is filled', async () => {
  const bytes = envelope(500); const chunkId = sha(bytes);
  let fetches = 0;
  const storageService = {
    identity: { nodeId: 'b'.repeat(64) }, maxTransfers: 2, maxBufferedBytes: 2048, maxChunkBytes: 1024,
    async fetchChunk() { fetches++; return Buffer.from(bytes); }
  };
  const peer = { nodeId: 'a'.repeat(64), socket: { destroyed: false, writable: true } };
  const got = await fetchChunksParallel({ transport: { send() {} }, storageService, peers: [peer],
    chunks: [chunkId, { chunkId, peerIds: [peer.nodeId] }, chunkId] });
  // The unrestricted duplicates coalesce; the peer-restricted entry is a
  // separate request because its failure mode differs.
  assert.equal(fetches, 2);
  assert.equal(got.length, 3);
  got.forEach(entry => assert.deepEqual(entry, bytes));
  got[0][0] ^= 0xff;
  assert.notDeepEqual(got[2], got[0], 'duplicate positions must not alias the same Buffer');
});

test('B4: worker ceiling bounds concurrent fetches across many peers', async () => {
  let active = 0; let peak = 0;
  const storageService = {
    identity: { nodeId: 'f'.repeat(64) }, maxTransfers: 64, maxBufferedBytes: 64 * 1024, maxChunkBytes: 1024,
    async fetchChunk() { throw new Error('replaced below'); }
  };
  const peers = Array.from({ length: 8 }, (_, i) => ({
    nodeId: String(i).repeat(64).replaceAll('0', 'a'),
    socket: { destroyed: false, writable: true }
  }));
  const payloads = Array.from({ length: 8 }, (_, i) => Buffer.from(`chunk-${i}`));
  storageService.fetchChunk = async (_t, _s, _p, chunkId) => {
    active++; peak = Math.max(peak, active);
    await new Promise(resolve => setTimeout(resolve, 10));
    active--;
    return payloads.find(payload => sha(payload) === chunkId);
  };
  const got = await fetchChunksParallel({ transport: { send() {} }, storageService, peers,
    chunks: payloads.map(sha), concurrencyPerPeer: 4, maxWorkers: 3 });
  assert.equal(got.length, 8);
  assert.ok(peak <= 3, `peak concurrency ${peak} exceeded maxWorkers`);
});

test('B4: fetchChunk bounds pending requests globally and per peer', async () => {
  const service = new PeerStorageService({ identity: createNodeIdentity(), store: {},
    maxPendingGets: 2, maxPendingGetsPerPeer: 1 });
  const socket = new EventEmitter(); socket.destroyed = false; socket.writable = true;
  const transport = { send() {} };
  const peerA = createNodeIdentity().nodeId; const peerB = createNodeIdentity().nodeId;
  const controller = new AbortController();
  const first = service.fetchChunk(transport, socket, peerA, 'a'.repeat(64), { signal: controller.signal });
  await new Promise(resolve => setImmediate(resolve));
  await assert.rejects(service.fetchChunk(transport, socket, peerA, 'b'.repeat(64)),
    error => error.code === 'REA_PENDING_GET_CAPACITY');
  const second = service.fetchChunk(transport, socket, peerB, 'c'.repeat(64), { signal: controller.signal });
  await new Promise(resolve => setImmediate(resolve));
  await assert.rejects(service.fetchChunk(transport, socket, createNodeIdentity().nodeId, 'd'.repeat(64)),
    error => error.code === 'REA_PENDING_GET_CAPACITY');
  controller.abort();
  await assert.rejects(first, error => error.name === 'AbortError');
  await assert.rejects(second, error => error.name === 'AbortError');
  assert.equal(service.pendingGets.size, 0);
});

test('parallel fetch refuses extra presented option fields', async () => {
  const base = { transport: { send() {} }, storageService: { fetchChunk() {} }, peers: [], chunks: [] };
  const hidden = { ...base };
  Object.defineProperty(hidden, 'bogus', { value: 1 });
  for (const args of [{ ...base, bogus: 1 }, hidden, { ...base, [Symbol('bogus')]: 1 }]) {
    await assert.rejects(fetchChunksParallel(args), /Unknown parallel fetch option/);
  }
});

test('rejects chunk entries with unknown fields or duplicate peerIds', async () => {
  const chunkId = 'a'.repeat(64), peerId = 'b'.repeat(64);
  const base = { transport: { send() {} }, storageService: { fetchChunk() {} }, peers: [] };
  await assert.rejects(fetchChunksParallel({ ...base, chunks: [{ chunkId, peerIds: [peerId], extra: 1 }] }), TypeError);
  await assert.rejects(fetchChunksParallel({ ...base, chunks: [{ chunkId, peerIds: [peerId, peerId] }] }), TypeError);
});
