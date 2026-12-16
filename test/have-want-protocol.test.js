import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { OpaqueReplicaStore, PeerStorageService } from '../src/peer-storage-service.js';

// Optimization cycle 5: have/want as a protocol frame (opt-in).
const envelope = size => Buffer.concat(
  [Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(size)]);
const fakeSocket = () => Object.assign(new EventEmitter(), { writable: true, destroyed: false });
const factory = ({ chunkId, bytes, targetNodeId }) => ({ chunkId, bytes, targetNodeId });

// Two services wired through in-process transports; log records every frame.
function wire(a, b, aId, bId, log) {
  const toB = { send: (socket, frame) => { log.push({ from: 'a', frame });
    queueMicrotask(() => b.handle({ nodeId: aId, payload: frame }, socket, toA).catch(() => {})); } };
  const toA = { send: (socket, frame) => { log.push({ from: 'b', frame });
    queueMicrotask(() => a.handle({ nodeId: bId, payload: frame }, socket, toB).catch(() => {})); } };
  return { toB, toA };
}

test('have/want protocol: duplicate 0 data frames, wanted sends, timeout falls back', async (t) => {
  const root = await mkdtemp(path.join(tmpdir(), 'rea-have-want-proto-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const storeB = new OpaqueReplicaStore(root,
    { maxChunkBytes: 1024 * 1024, maxStorageBytes: 4 * 1024 * 1024 });
  await storeB.init();
  const idA = createNodeIdentity(); const idB = createNodeIdentity();
  const opts = { maxChunkBytes: 1024 * 1024, partBytes: 16 * 1024, allowHaveWant: true };
  const a = new PeerStorageService({ identity: idA, store: {}, ...opts });
  const b = new PeerStorageService({ identity: idB, store: storeB, ...opts });
  const bytes = envelope(200_000);
  const chunkId = createHash('sha256').update(bytes).digest('hex');
  await storeB.put(chunkId, bytes);

  const log = [];
  const { toB } = wire(a, b, idA.nodeId, idB.nodeId, log);
  const dup = await a.sendStoreChunkWithHaveWant(toB, fakeSocket(), bytes, idB.nodeId, factory);
  assert.equal(dup.alreadyPresent, true);
  assert.equal(dup.framesSent, 0);
  assert.equal(log.filter(e => e.frame.type === 'STORE_CHUNK').length, 0,
    'duplicate must transfer 0 data frames');
  const probe = log.find(e => e.frame.type === 'HAVE_CHUNK').frame;
  const probeBytes = Buffer.byteLength(JSON.stringify(probe));
  console.log(`have/want protocol: envelope=${bytes.length}B probe=${probeBytes}B duplicateData=0B`);
  assert.ok(probeBytes <= 256);

  const fresh = envelope(50_000);
  const wanted = await a.sendStoreChunkWithHaveWant(toB, fakeSocket(), fresh, idB.nodeId, factory);
  assert.equal(wanted.alreadyPresent, false);
  assert.equal(wanted.framesSent, Math.ceil(fresh.length / (16 * 1024)));

  // Peer that never answers: probe times out, send falls back.
  const silent = { send: () => {} };
  const fallback = await a.sendStoreChunkWithHaveWant(silent, fakeSocket(), bytes,
    idB.nodeId, factory, { timeoutMs: 100 });
  assert.equal(fallback.probeFailed, true);
  assert.ok(fallback.framesSent > 0);
});

test('have/want protocol: default off, unverified store, adversarial results', async () => {
  const idA = createNodeIdentity(); const idB = createNodeIdentity();
  const chunkId = 'a'.repeat(64);
  const plain = new PeerStorageService({ identity: idB, store: {} });
  await assert.rejects(plain.handle({ nodeId: idA.nodeId,
    payload: { type: 'HAVE_CHUNK', requestId: 'b'.repeat(32), chunkId } },
    fakeSocket(), { send: () => {} }), /Unsupported storage operation/);
  await assert.rejects(plain.probePeerHas({ send: () => {} }, fakeSocket(),
    idB.nodeId, chunkId), /not enabled/);

  // Store without hasVerified never claims presence; bad shapes rejected.
  const b = new PeerStorageService({ identity: idB, store: {}, allowHaveWant: true });
  const replies = [];
  await b.handle({ nodeId: idA.nodeId,
    payload: { type: 'HAVE_CHUNK', requestId: 'b'.repeat(32), chunkId } },
    fakeSocket(), { send: (s, f) => replies.push(f) });
  assert.equal(replies[0].present, false);
  await assert.rejects(b.handle({ nodeId: idA.nodeId,
    payload: { type: 'HAVE_CHUNK', requestId: 'b'.repeat(32), chunkId, extra: 1 } },
    fakeSocket(), { send: () => {} }), /Invalid have\/want probe/);
  await assert.rejects(b.handle({ nodeId: 'nope',
    payload: { type: 'HAVE_CHUNK', requestId: 'b'.repeat(32), chunkId } },
    fakeSocket(), { send: () => {} }), /Invalid have\/want probe/);

  // Unsolicited / mismatched / duplicated results never resolve a probe.
  const a = new PeerStorageService({ identity: idA, store: {}, allowHaveWant: true });
  await a.handle({ nodeId: idB.nodeId, payload: { type: 'HAVE_CHUNK_RESULT',
    requestId: 'c'.repeat(32), chunkId, present: true } }, fakeSocket(), { send: () => {} });
  let sent;
  const probePromise = a.probePeerHas({ send: (s, f) => { sent = f; } },
    fakeSocket(), idB.nodeId, chunkId, { timeoutMs: 5_000 });
  await new Promise(r => setImmediate(r));
  await a.handle({ nodeId: idB.nodeId, payload: { type: 'HAVE_CHUNK_RESULT',
    requestId: sent.requestId, chunkId: 'd'.repeat(64), present: true } },
    fakeSocket(), { send: () => {} });
  await a.handle({ nodeId: idB.nodeId, payload: { type: 'HAVE_CHUNK_RESULT',
    requestId: sent.requestId, chunkId, present: true } }, fakeSocket(), { send: () => {} });
  assert.equal(await probePromise, true);
  // Duplicate after resolution: dropped, no state.
  await a.handle({ nodeId: idB.nodeId, payload: { type: 'HAVE_CHUNK_RESULT',
    requestId: sent.requestId, chunkId, present: false } }, fakeSocket(), { send: () => {} });
  assert.equal(a.pendingProbes.size, 0);
});
