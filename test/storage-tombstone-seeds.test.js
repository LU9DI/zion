import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, generateKeyPairSync } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerStorageService } from '../src/peer-storage-service.js';
import { ReplicationCoordinator } from '../src/replication-coordinator.js';
import { createStoreReceipt } from '../src/replication-receipts.js';
import { StorageAuditSessions, signStorageAuditResponse } from '../src/storage-audit-sessions.js';
import { createStorageCommitment, answerStorageChallenge } from '../src/storage-challenge.js';
import { ReplicaMaintenanceService } from '../src/replica-maintenance-service.js';

// Criteria: docs/storage-tombstone-seeds.md
const sha = b => createHash('sha256').update(b).digest('hex');
const BAD = 'a'.repeat(64), GOOD = 'b'.repeat(64), OLD = 'c'.repeat(64);

test('peer-storage: seed wins over exact-true authorizer inbound+outbound, live Set revokes', async () => {
  const bytes = Buffer.concat([Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(2000)]);
  const chunkId = sha(bytes); let gets = 0;
  const store = { async get(id) { gets++; return id === chunkId ? bytes : null; },
    async chunkSize() { return bytes.length; }, async put() {}, async hasVerified() { return true; } };
  const live = new Set([BAD]);
  const service = new PeerStorageService({ identity: createNodeIdentity(), store,
    maxChunkBytes: 4096, partBytes: 1024, authorizePeer: () => true, revokedNodeIds: live });
  const frames = []; const transport = { send: (_s, p) => frames.push(p) };
  const socket = new EventEmitter(); socket.writable = true; socket.destroyed = false;
  const get = nodeId => service.handle({ nodeId, payload: { type: 'GET_CHUNK',
    requestId: randomBytes(16).toString('hex'), chunkId } }, socket, transport);
  await get(BAD);
  assert.equal(gets, 0); assert.deepEqual(frames, []); assert.equal(service.activeGets, 0);
  await assert.rejects(service.fetchChunk(transport, socket, BAD, chunkId),
    e => e.code === 'ZION_STORAGE_NOT_ADMITTED');
  await get(GOOD);
  assert.equal(frames.filter(p => p.type === 'CHUNK_DATA').length, 2);
  live.add(GOOD); frames.length = 0; const before = gets;
  await get(GOOD);
  assert.equal(gets, before); assert.deepEqual(frames, []);
});

test('replication: seeded destination never sent to despite exact-true authorizer; live Set', async () => {
  const owner = createNodeIdentity(), bad = createNodeIdentity(), good = createNodeIdentity();
  const byId = new Map([[bad.nodeId, bad], [good.nodeId, good]]);
  const sent = []; let coordinator;
  const storageService = { sendStoreChunk(_t, _s, env, targetNodeId, requestFactory) {
    sent.push(targetNodeId);
    const request = requestFactory({ chunkId: sha(env), bytes: env.length, targetNodeId });
    queueMicrotask(() => {
      const signed = createStoreReceipt(byId.get(targetNodeId), request, { storedBytes: request.bytes });
      void coordinator.handleMessage({ nodeId: targetNodeId, payload: signed.payload, envelope: signed }, {});
    });
  } };
  const live = new Set([bad.nodeId]);
  coordinator = new ReplicationCoordinator({ identity: owner, transport: {}, storageService,
    requestTimeoutMs: 1000, maxChunkBytes: 1_000_000, authorizePeer: () => true, revokedNodeIds: live });
  const peerOf = i => ({ nodeId: i.nodeId, socket: { destroyed: false }, availableBytes: 2_000_000,
    online: true, acceptingStorage: true, resourceBudget: { enabled: true }, failureDomain: i.nodeId });
  const env = () => Buffer.concat([Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(1024)]);
  const r = await coordinator.replicate({ envelope: env(), peers: [bad, good].map(peerOf), replicaCount: 1 });
  assert.equal(r.confirmedReplicas, 1); assert.deepEqual(sent, [good.nodeId]);
  live.add(good.nodeId);
  const r2 = await coordinator.replicate({ envelope: env(), peers: [bad, good].map(peerOf), replicaCount: 1 });
  assert.equal(r2.attempted, 0); assert.deepEqual(sent, [good.nodeId]);
});

function auditIdentity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }), privateKey,
    nodeId: sha(publicKey.export({ type: 'spki', format: 'der' })) };
}

test('storage-audit: seed blocks issue, purges persisted pending, live Set blocks verify', () => {
  const auditor = auditIdentity(), peer = auditIdentity(), good = auditIdentity();
  const data = Buffer.alloc(9000, 31);
  const commitment = () => createStorageCommitment(data, { leafSize: 512 });
  let saved = { pending: [], consumed: [] };
  const stateStore = { load: () => saved, save: s => { saved = s; } };
  const first = new StorageAuditSessions({ auditorIdentity: auditor, stateStore, authorizePeer: () => true });
  first.issue({ commitment: commitment(), peerNodeId: peer.nodeId });
  assert.equal(saved.pending.length, 1);
  const live = new Set([peer.nodeId]);
  const sessions = new StorageAuditSessions({ auditorIdentity: auditor, stateStore,
    authorizePeer: () => true, revokedNodeIds: live });
  assert.equal(sessions.pendingCount, 0); // seeded tombstone purged persisted session
  assert.throws(() => sessions.issue({ commitment: commitment(), peerNodeId: peer.nodeId }),
    { code: 'ZION_AUDIT_NOT_ADMITTED' });
  const envelope = sessions.issue({ commitment: commitment(), peerNodeId: good.nodeId });
  live.add(good.nodeId);
  const signedResponse = signStorageAuditResponse({
    response: answerStorageChallenge(data, envelope.challenge), peerIdentity: good });
  assert.deepEqual(sessions.verify({ envelope, signedResponse }),
    { ok: false, reason: 'peer-not-admitted' });
});

test('replica-maintenance: seeded holder/destination excluded despite exact-true; live Set', async () => {
  const envelope = Buffer.concat([Buffer.from('REAC1'), randomBytes(64)]);
  const chunkId = sha(envelope); const sock = () => ({ destroyed: false, writable: true });
  const receipt = nodeId => ({ chunkId, nodeId, storedBytes: envelope.length,
    storedAt: Date.now(), requestId: randomBytes(16).toString('hex') });
  const replicateArgs = [];
  const live = new Set([BAD]);
  const service = new ReplicaMaintenanceService({
    catalog: { get: async () => ({ chunkId, bytes: envelope.length, desiredReplicas: 1,
        receipts: [receipt(BAD)] }),
      recordReplication: async a => ({ ...a, status: 'replication-confirmed' }) },
    coordinator: { identity: { nodeId: OLD }, replicate: async args => {
      replicateArgs.push(args); return { receipts: args.peers.map(p => receipt(p.nodeId)) }; } },
    recoveryService: {}, sourceStore: { get: async () => envelope },
    authorizePeer: () => true, revokedNodeIds: live });
  const peers = [{ nodeId: BAD, socket: sock() }, { nodeId: GOOD, socket: sock() }];
  const r = await service.repairChunk({ chunkId, peers });
  assert.equal(r.ok, true); // seeded holder did not count toward target
  assert.deepEqual(replicateArgs[0].peers.map(p => p.nodeId), [GOOD]);
  live.add(GOOD);
  const r2 = await service.repairChunk({ chunkId, peers });
  assert.equal(r2.ok, false); assert.equal(replicateArgs.length, 1);
});

test('invalid/oversized/non-collection seeds throw TypeError at construction (all four)', () => {
  const auditor = auditIdentity();
  const makers = [
    revokedNodeIds => new PeerStorageService({ identity: createNodeIdentity(), store: {}, revokedNodeIds }),
    revokedNodeIds => new ReplicationCoordinator({ identity: { nodeId: OLD }, transport: {},
      storageService: {}, revokedNodeIds }),
    revokedNodeIds => new StorageAuditSessions({ auditorIdentity: auditor, revokedNodeIds }),
    revokedNodeIds => new ReplicaMaintenanceService({ catalog: {}, recoveryService: {},
      coordinator: {}, revokedNodeIds }),
  ];
  for (const make of makers) {
    assert.throws(() => make('x'), TypeError);
    assert.throws(() => make([42]), TypeError);
    assert.throws(() => make(['bad\nid']), TypeError);
    assert.throws(() => make(['']), TypeError);
    assert.throws(() => make(Array(4097).fill(GOOD)), TypeError);
    assert.throws(() => make(new Set(Array.from({ length: 4097 }, (_, i) => `p${i}`))), TypeError);
    make([GOOD]); make(new Set([GOOD])); make(null); // valid seeds / absent construct fine
  }
});
