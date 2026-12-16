import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ReplicaRecoveryService } from '../src/replica-recovery-service.js';

// Criteria: docs/replica-recovery-authorizer.md (registered before impl).
const sha = b => createHash('sha256').update(b).digest('hex');
const id = c => c.repeat(64);
const socket = () => ({ destroyed: false, writable: true });
const peer = nodeId => ({ nodeId, socket: socket() });

function harness(heldByPeer, onCall) {
  const calls = [];
  const puts = [];
  const storageService = {
    identity: { nodeId: id('0') },
    async fetchChunk(_transport, _socket, nodeId, chunkId) {
      calls.push({ nodeId, chunkId });
      onCall?.(nodeId, chunkId);
      const bytes = heldByPeer.get(nodeId)?.get(chunkId);
      if (!bytes) throw new Error('not held');
      return bytes;
    },
  };
  const destinationStore = { async put(chunkId, envelope) { puts.push({ chunkId, envelope }); } };
  return { calls, puts, transport: {}, storageService, destinationStore };
}
const held = (...bufs) => new Map(bufs.map(b => [sha(b), b]));

test('not-admitted peer is never asked and consumes no candidate slot', async () => {
  const a = Buffer.from('chunk-a');
  const bad = id('b'), good = id('9');
  const { calls, transport, storageService } = harness(new Map([
    [bad, held(a)], [good, held(a)],
  ]));
  const recovery = new ReplicaRecoveryService({
    transport, storageService, maxPeers: 1,
    authorizePeer: nodeId => nodeId === good,
  });
  const got = await recovery.recover({ chunkId: sha(a), peers: [peer(bad), peer(good)] });
  assert.equal(got.ok, true);
  assert.equal(got.sourceNodeId, good);
  assert.deepEqual(calls.map(c => c.nodeId), [good]);
});

test('recovery from not-admitted peers only dispatches nothing', async () => {
  const a = Buffer.from('chunk-a');
  const bad = id('b');
  const { calls, transport, storageService } = harness(new Map([[bad, held(a)]]));
  const recovery = new ReplicaRecoveryService({
    transport, storageService, authorizePeer: () => false,
  });
  const got = await recovery.recover({ chunkId: sha(a), peers: [peer(bad)] });
  assert.equal(got.ok, false);
  assert.equal(got.attemptedPeers, 0);
  assert.equal(calls.length, 0);
});

test('peer revoked while an earlier peer is tried is never asked', async () => {
  const a = Buffer.from('chunk-a');
  const first = id('a'), second = id('c');
  let secondAdmitted = true;
  const { calls, transport, storageService } = harness(
    new Map([[second, held(a)]]),
    nodeId => { if (nodeId === first) secondAdmitted = false; });
  const recovery = new ReplicaRecoveryService({
    transport, storageService,
    authorizePeer: nodeId => nodeId === first || secondAdmitted,
  });
  const got = await recovery.recover({ chunkId: sha(a), peers: [peer(first), peer(second)] });
  assert.equal(got.ok, false);
  assert.deepEqual(calls.map(c => c.nodeId), [first]);
});

test('envelope from a peer revoked mid-fetch is discarded, not persisted', async () => {
  const a = Buffer.from('chunk-a');
  const revoked = id('a'), good = id('9');
  let revokedAdmitted = true;
  const { calls, puts, transport, storageService, destinationStore } = harness(
    new Map([[revoked, held(a)], [good, held(a)]]),
    nodeId => { if (nodeId === revoked) revokedAdmitted = false; });
  const recovery = new ReplicaRecoveryService({
    transport, storageService, destinationStore,
    authorizePeer: nodeId => nodeId === good || revokedAdmitted,
  });
  const got = await recovery.recover({ chunkId: sha(a), peers: [peer(revoked), peer(good)] });
  assert.equal(got.ok, true);
  assert.equal(got.sourceNodeId, good);
  assert.deepEqual(calls.map(c => c.nodeId), [revoked, good]);
  assert.equal(puts.length, 1);
});

test('fail-closed authorizer admits nobody; non-function throws; absent is unchanged', async () => {
  const a = Buffer.from('chunk-a');
  const only = id('a');
  for (const authorizePeer of [() => { throw new Error('down'); }, () => 'yes', () => Promise.resolve(true)]) {
    const { calls, transport, storageService } = harness(new Map([[only, held(a)]]));
    const recovery = new ReplicaRecoveryService({ transport, storageService, authorizePeer });
    const got = await recovery.recover({ chunkId: sha(a), peers: [peer(only)] });
    assert.equal(got.ok, false);
    assert.equal(calls.length, 0);
  }
  const { transport, storageService } = harness(new Map([[only, held(a)]]));
  assert.throws(
    () => new ReplicaRecoveryService({ transport, storageService, authorizePeer: 'yes' }),
    TypeError);
  const recovery = new ReplicaRecoveryService({ transport, storageService });
  const got = await recovery.recover({ chunkId: sha(a), peers: [peer(only)] });
  assert.equal(got.ok, true);
  assert.deepEqual(got.envelope, a);
});
