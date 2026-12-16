import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerStorageService } from '../src/peer-storage-service.js';
import { createStoreRequest } from '../src/replication-receipts.js';

const sha = b => createHash('sha256').update(b).digest('hex');
const envelope = size => Buffer.concat([Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(size)]);

function fixture({ authorizePeer, allowHaveWant = true, maxTransfers = 1 } = {}) {
  const identity = createNodeIdentity();
  const bytes = envelope(2000); const chunkId = sha(bytes);
  const calls = { get: 0, chunkSize: 0, put: 0, hasVerified: 0 };
  const store = {
    async get(id) { calls.get++; return id === chunkId ? bytes : null; },
    async chunkSize(id) { calls.chunkSize++; return id === chunkId ? bytes.length : null; },
    async put(id, blob) { calls.put++; return { id, bytes: blob.length }; },
    async hasVerified(id) { calls.hasVerified++; return id === chunkId; },
  };
  const service = new PeerStorageService({ identity, store, maxChunkBytes: 4096,
    partBytes: 1024, maxTransfers, allowHaveWant, authorizePeer });
  const frames = [];
  const transport = { send: (socket, payload) => frames.push(payload) };
  const socket = new EventEmitter(); socket.writable = true; socket.destroyed = false;
  return { identity, bytes, chunkId, calls, store, service, frames, transport, socket };
}
const reqId = () => randomBytes(16).toString('hex');

test('not-admitted STORE/GET/HAVE dropped silently, no slot/budget/read, admitted still served', async () => {
  const bad = 'a'.repeat(64); const good = 'b'.repeat(64);
  const f = fixture({ authorizePeer: id => id === good });
  await f.service.handle({ nodeId: bad, payload: { type: 'STORE_CHUNK', transferId: reqId(),
    chunkId: f.chunkId, totalBytes: f.bytes.length, partIndex: 0, partCount: 2,
    data: f.bytes.subarray(0, 1024).toString('base64') } }, f.socket, f.transport);
  await f.service.handle({ nodeId: bad, payload: { type: 'GET_CHUNK', requestId: reqId(), chunkId: f.chunkId } }, f.socket, f.transport);
  await f.service.handle({ nodeId: bad, payload: { type: 'HAVE_CHUNK', requestId: reqId(), chunkId: f.chunkId } }, f.socket, f.transport);
  assert.equal(f.service.transfers.size, 0);
  assert.equal(f.service.bufferedBytes, 0);
  assert.equal(f.service.activeGets, 0);
  assert.deepEqual(f.calls, { get: 0, chunkSize: 0, put: 0, hasVerified: 0 });
  assert.equal(f.service.getBudgets.size, 0);
  assert.equal(f.service.probeBudgets.size, 0);
  assert.deepEqual(f.frames, []);
  await f.service.handle({ nodeId: good, payload: { type: 'GET_CHUNK', requestId: reqId(), chunkId: f.chunkId } }, f.socket, f.transport);
  assert.equal(f.frames.filter(p => p.type === 'CHUNK_DATA').length, 2);
});

test('outbound fetch/store/probe to not-admitted refuse pre-frame, no leak, no pending slot', async () => {
  const bad = 'a'.repeat(64);
  const f = fixture({ authorizePeer: () => false });
  const notAdmitted = e => e.code === 'ZION_STORAGE_NOT_ADMITTED';
  await assert.rejects(f.service.fetchChunk(f.transport, f.socket, bad, f.chunkId), notAdmitted);
  let factory = 0; let peerHas = 0;
  await assert.rejects(f.service.sendStoreChunk(f.transport, f.socket, f.bytes, bad,
    () => { factory++; }), notAdmitted);
  await assert.rejects(f.service.sendStoreChunkIfWanted(f.transport, f.socket, f.bytes, bad,
    () => { factory++; }, { peerHas: async () => { peerHas++; return false; } }), notAdmitted);
  await assert.rejects(f.service.probePeerHas(f.transport, f.socket, bad, f.chunkId), notAdmitted);
  assert.equal(factory, 0); assert.equal(peerHas, 0);
  assert.equal(f.service.pendingGets.size, 0);
  assert.equal(f.service.pendingProbes.size, 0);
  assert.deepEqual(f.frames, []);
});

test('revokePeer purges partial transfer, rejects pending get/probe, tombstone wins', async () => {
  const peer = 'c'.repeat(64);
  const f = fixture({ authorizePeer: () => true });
  const request = createStoreRequest({ chunkId: f.chunkId, bytes: f.bytes.length, targetNodeId: f.identity.nodeId });
  await f.service.handle({ nodeId: peer, payload: { type: 'STORE_CHUNK', transferId: reqId(),
    chunkId: f.chunkId, totalBytes: f.bytes.length, partIndex: 0, partCount: 2, request,
    data: f.bytes.subarray(0, 1024).toString('base64') } }, f.socket, f.transport);
  assert.equal(f.service.transfers.size, 1);
  assert.equal(f.service.bufferedBytes, f.bytes.length);
  const fetching = f.service.fetchChunk(f.transport, f.socket, peer, f.chunkId, { timeoutMs: 5000 });
  const probing = f.service.probePeerHas(f.transport, f.socket, peer, f.chunkId, { timeoutMs: 5000 });
  const fetchRejects = assert.rejects(fetching, e => e.code === 'ZION_STORAGE_NOT_ADMITTED');
  const probeRejects = assert.rejects(probing, e => e.code === 'ZION_STORAGE_NOT_ADMITTED');
  f.service.revokePeer(peer);
  await fetchRejects; await probeRejects;
  assert.equal(f.service.transfers.size, 0);
  assert.equal(f.service.bufferedBytes, 0);
  assert.equal(f.service.pendingGets.size, 0);
  assert.equal(f.service.pendingProbes.size, 0);
  const framesBefore = f.frames.length; const callsBefore = { ...f.calls };
  await f.service.handle({ nodeId: peer, payload: { type: 'GET_CHUNK', requestId: reqId(), chunkId: f.chunkId } }, f.socket, f.transport);
  await assert.rejects(f.service.fetchChunk(f.transport, f.socket, peer, f.chunkId),
    e => e.code === 'ZION_STORAGE_NOT_ADMITTED');
  assert.equal(f.frames.length, framesBefore);
  assert.deepEqual(f.calls, callsBefore);
});

test('authorizer flip during GET store read sends no frames', async () => {
  const peer = 'd'.repeat(64);
  let admitted = true;
  const f = fixture({ authorizePeer: () => admitted });
  const origGet = f.store.get.bind(f.store);
  f.store.get = async id => { const bytes = await origGet(id); admitted = false; return bytes; };
  await assert.rejects(
    f.service.handle({ nodeId: peer, payload: { type: 'GET_CHUNK', requestId: reqId(), chunkId: f.chunkId } }, f.socket, f.transport),
    e => e.code === 'ZION_STORAGE_NOT_ADMITTED');
  assert.deepEqual(f.frames, []);
  assert.equal(f.service.activeGets, 0);
});

test('fail-closed authorizer and non-function authorizePeer', async () => {
  const peer = 'e'.repeat(64);
  for (const authorizePeer of [() => { throw new Error('down'); }, () => 1, async () => true]) {
    const f = fixture({ authorizePeer });
    await f.service.handle({ nodeId: peer, payload: { type: 'GET_CHUNK', requestId: reqId(), chunkId: f.chunkId } }, f.socket, f.transport);
    await assert.rejects(f.service.fetchChunk(f.transport, f.socket, peer, f.chunkId),
      e => e.code === 'ZION_STORAGE_NOT_ADMITTED');
    assert.deepEqual(f.frames, []);
    assert.equal(f.calls.get, 0);
  }
  assert.throws(() => fixture({ authorizePeer: 'yes' }), TypeError);
});
