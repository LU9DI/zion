import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { OpaqueReplicaStore, PeerStorageService } from '../src/peer-storage-service.js';
import { ReplicationCoordinator } from '../src/replication-coordinator.js';
import { ReplicaCatalog } from '../src/replica-catalog.js';
import { FairSharePolicy } from '../src/fair-share-policy.js';
import { encodeShardBlob, decodeShardBlob, parseShardBlobHeader,
  SHARD_BLOB_OVERHEAD_BYTES } from '../src/erasure-wire.js';
import { ContentRevocationRegistry, createContentRevocation,
  handleContentRevocationFrame, sendContentRevocation } from '../src/content-safety.js';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';

const sha = b => createHash('sha256').update(b).digest('hex');
const envelope = size => Buffer.concat(
  [Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(size)]);
const waitFor = async (pred, label) => {
  const start = Date.now();
  while (Date.now() - start < 3000) {
    if (pred()) return;
    await new Promise(r => setTimeout(r, 5));
  }
  throw new Error(`timeout: ${label}`);
};

// Live loopback network: 1 owner + N holder nodes, each with its own
// identity, transport, opaque store and storage service. Shards travel as
// opaque blobs over STORE_CHUNK/GET_CHUNK via ReplicationCoordinator.
async function makeNetwork(t, holderCount, { fairSharePolicy = null, revoker = null } = {}) {
  const root = await mkdtemp(path.join(tmpdir(), 'zion-erasure-wire-'));
  const transports = []; const sockets = [];
  t.after(async () => {
    for (const s of sockets) s.destroy();
    await Promise.allSettled(transports.map(tr => tr.close()));
    await rm(root, { recursive: true, force: true });
  });
  const pem = revoker?.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const holders = [];
  for (let i = 0; i < holderCount; i++) {
    const identity = createNodeIdentity();
    const store = new OpaqueReplicaStore(path.join(root, `holder-${i}`),
      { maxChunkBytes: 64 * 1024, maxStorageBytes: 64 * 1024 });
    await store.init();
    const registry = revoker
      ? new ContentRevocationRegistry({ trustedRevokerPublicKeyPems: [pem] }) : null;
    const svc = new PeerStorageService({ identity, store, maxChunkBytes: 64 * 1024,
      partBytes: 16 * 1024, revocationRegistry: registry });
    const holder = { i, identity, store, svc, registry, revocations: [] };
    holder.transport = new PeerTransport({ identity, allowContentRevocation: true,
      onMessage: async (m, socket) => {
        if (m.payload.type === 'CONTENT_REVOCATION') {
          holder.revocations.push(handleContentRevocationFrame(registry, m.payload));
          return;
        }
        await svc.handle(m, socket, holder.transport);
      } });
    holder.addr = await holder.transport.listen();
    transports.push(holder.transport);
    holders.push(holder);
  }
  const ownerId = createNodeIdentity();
  const ownerSvc = new PeerStorageService({ identity: ownerId, store: {},
    maxChunkBytes: 64 * 1024, partBytes: 16 * 1024 });
  let coordinator;
  const ownerTransport = new PeerTransport({ identity: ownerId,
    allowContentRevocation: true,
    onMessage: (m, socket) => coordinator.handleMessage(m, socket) });
  transports.push(ownerTransport);
  coordinator = new ReplicationCoordinator({ identity: ownerId,
    transport: ownerTransport, storageService: ownerSvc, fairSharePolicy,
    requestTimeoutMs: 5_000 });
  const peersById = new Map();
  for (const holder of holders) {
    holder.socket = await ownerTransport.connect('127.0.0.1', holder.addr.port);
    sockets.push(holder.socket);
    holder.peer = { nodeId: holder.identity.nodeId, socket: holder.socket,
      failureDomain: `domain-${holder.i}`, availableBytes: 1024 * 1024,
      online: true, acceptingStorage: true, resourceBudget: { enabled: true } };
    peersById.set(holder.identity.nodeId, holder.peer);
  }
  const catalog = new ReplicaCatalog(path.join(root, 'catalog'));
  await catalog.init();
  const wire = coordinator.erasureWire({ transport: ownerTransport, catalog,
    peersById, fetchTimeoutMs: 2_000 });
  return { root, holders, ownerId, coordinator, ownerTransport, catalog, wire };
}

test('shard blob codec: roundtrip, header parse, tamper rejected', () => {
  const chunkId = sha(Buffer.from('parent'));
  const data = randomBytes(1000);
  const blob = encodeShardBlob({ chunkId, index: 17, k: 10, n: 20, data });
  assert.equal(blob.length, 1000 + SHARD_BLOB_OVERHEAD_BYTES);
  assert.deepEqual(parseShardBlobHeader(blob),
    { chunkId, index: 17, k: 10, n: 20, shardBytes: 1000 });
  const decoded = decodeShardBlob(blob);
  assert.deepEqual(decoded.data, data);
  assert.equal(decoded.blobId, sha(blob));
  assert.equal(parseShardBlobHeader(envelope(100)), null);
  const truncated = blob.subarray(0, blob.length - 1);
  assert.equal(parseShardBlobHeader(truncated), null);
  assert.throws(() => encodeShardBlob({ chunkId, index: 20, k: 10, n: 20, data }));
  // Official-mode validator accepts the new rejection code, rejects junk.
  const genesis = { limits: { maxMessageBytes: 262144, maxTtlMs: 86400000 }, replay: { maxClockSkewMs: 300000 } };
  const frame = { type: 'STORE_REJECTED', requestId: 'b'.repeat(32),
    chunkId: 'a'.repeat(64), code: 'CONTENT_REVOKED', availableBytes: 0 };
  assert.equal(validateProtocolOperation(frame, { genesis }).ok, true);
  assert.equal(validateProtocolOperation({ ...frame, code: 'NOPE' }, { genesis }).ok, false);
});

test('live erasure wire: place k=10/n=20, quota rejection, loss of 10, recover, repair, revocation',
  { timeout: 120_000 }, async t => {
    const revoker = generateKeyPairSync('ed25519');
    const { holders, catalog, wire, coordinator, ownerTransport } =
      await makeNetwork(t, 31, { revoker });
    const env = envelope(99_967); // 100_000 bytes total
    const chunkId = sha(env);
    const shardBytes = Math.ceil(env.length / 10);

    // Holder 0 is quota-full (60_000 of 64 KiB used): its shard must be
    // rejected CAPACITY_EXHAUSTED over the wire, leaving 19/20 placed.
    const junk = envelope(59_967);
    await holders[0].store.put(sha(junk), junk);
    const placed = await wire.place({ envelope: env,
      peers: holders.slice(0, 20).map(h => h.peer) });
    assert.equal(placed.chunkId, chunkId);
    assert.equal(placed.k, 10); assert.equal(placed.n, 20);
    assert.equal(placed.shardBytes, shardBytes);
    assert.equal(placed.placed, 19);
    assert.equal(placed.ok, false);
    assert.ok(placed.failures.some(f => f.reason === 'store-failed'));
    let set = await catalog.getErasureSet(chunkId);
    assert.equal(set.status, 'under-placed');
    assert.equal(set.shards.length, 19);
    assert.ok(set.shards.every(s => /^[a-f0-9]{64}$/.test(s.blobId)));
    assert.equal(new Set(set.shards.map(s => s.failureDomain)).size, 19);
    // Every catalog blob is really on its holder, header naming the parent.
    for (const record of set.shards) {
      const holder = holders.find(h => h.identity.nodeId === record.nodeId);
      const blob = await holder.store.get(record.blobId);
      assert.equal(parseShardBlobHeader(blob).chunkId, chunkId);
      assert.equal(parseShardBlobHeader(blob).index, record.index);
    }

    // Repair the missing shard onto a spare domain: full 20/20.
    const repaired1 = await wire.repair({ chunkId,
      peers: holders.slice(20).map(h => h.peer) });
    assert.equal(repaired1.ok, true);
    assert.equal(repaired1.repaired, 1);
    set = await catalog.getErasureSet(chunkId);
    assert.equal(set.status, 'erasure-confirmed');
    assert.equal(set.shards.length, 20);

    // Lose 10 of 20: kill 9 holder nodes, delete 1 shard file.
    const byNode = new Map(holders.map(h => [h.identity.nodeId, h]));
    const current = set.shards.map(s => ({ record: s, holder: byNode.get(s.nodeId) }));
    for (const { holder } of current.slice(0, 9)) {
      holder.socket.destroy();
      await holder.transport.close();
    }
    const deleted = current[9];
    await rm(path.join(deleted.holder.store.root,
      deleted.record.blobId.slice(0, 2), deleted.record.blobId.slice(2)));
    const recovered = await wire.recover(chunkId);
    assert.equal(recovered.ok, true);
    assert.equal(recovered.validShards, 10);
    assert.equal(recovered.missingIndexes.length, 10);
    assert.deepEqual(recovered.envelope, env);

    // Repair all 10 onto the remaining spares; digests byte-identical.
    const digestsBefore = new Map(set.shards.map(s => [s.index, s.digest]));
    const repaired2 = await wire.repair({ chunkId,
      peers: holders.slice(20).map(h => h.peer) });
    assert.equal(repaired2.ok, true);
    assert.equal(repaired2.repaired, 10);
    set = await catalog.getErasureSet(chunkId);
    assert.equal(set.shards.length, 20);
    for (const s of set.shards) assert.equal(s.digest, digestsBefore.get(s.index));
    const recovered2 = await wire.recover(chunkId);
    assert.equal(recovered2.ok, true);
    assert.equal(recovered2.validShards, 20);
    assert.deepEqual(recovered2.envelope, env);

    // Revocation: trusted signed revocation for the parent chunk reaches
    // 11 current holders; they must refuse to serve their shards, so
    // recovery drops to 9 valid and fails closed. A revoked holder also
    // refuses new shard stores with CONTENT_REVOKED (socket stays up).
    const now = Date.now();
    const revocation = createContentRevocation({ cid: chunkId,
      contentSha256: chunkId, reasonCode: 'policy', issuedAt: now,
      expiresAt: now + 60_000,
      revokerPublicKeyPem: revoker.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      privateKeyPem: revoker.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() });
    const current2 = set.shards.map(s => byNode.get(s.nodeId));
    for (const holder of current2.slice(0, 11)) {
      sendContentRevocation(ownerTransport, holder.socket, revocation);
    }
    await waitFor(() => current2.slice(0, 11)
      .every(h => h.revocations[0]?.applied === true), 'revocations applied');
    const recovered3 = await wire.recover(chunkId);
    assert.equal(recovered3.ok, false);
    assert.equal(recovered3.reason, 'insufficient-valid-shards');
    assert.equal(recovered3.validShards, 9);

    const revokedHolder = current2[0];
    // Its socket was destroyed by the refused GET; reconnect for the store.
    revokedHolder.socket = await ownerTransport.connect('127.0.0.1', revokedHolder.addr.port);
    revokedHolder.peer.socket = revokedHolder.socket;
    const blob = encodeShardBlob({ chunkId, index: 0, k: 10, n: 20,
      data: randomBytes(shardBytes) });
    const storeAttempt = await coordinator.replicate({ envelope: blob,
      peers: [revokedHolder.peer], replicaCount: 1 });
    assert.equal(storeAttempt.confirmedReplicas, 0);
    assert.equal(storeAttempt.failures[0].reason, 'content-revoked');
    assert.equal(revokedHolder.socket.destroyed, false);
  });

test('live erasure wire: fair-share quota charges cumulative shard bytes',
  { timeout: 120_000 }, async t => {
    const env = envelope(99_967);
    const blobBytes = Math.ceil(env.length / 10) + SHARD_BLOB_OVERHEAD_BYTES;
    const fairSharePolicy = new FairSharePolicy({ contributionRatio: 0.5 });
    // Quota = exactly 12 shard blobs; the 13th store must be refused.
    fairSharePolicy.setVerifiedContributionBytes(2 * 12 * blobBytes);
    const { holders, catalog, wire } = await makeNetwork(t, 20, { fairSharePolicy });
    const placed = await wire.place({ envelope: env, peers: holders.map(h => h.peer) });
    assert.equal(placed.placed, 12);
    assert.equal(placed.ok, false);
    const set = await catalog.getErasureSet(sha(env));
    assert.equal(set.status, 'under-placed');
    assert.equal(set.shards.length, 12);
    assert.equal(wire.committedShardBytes, 12 * blobBytes);
  });

// Pre-registered criteria: docs/erasure-mutation-serialization.md (M4).
test('M4: concurrent live wire repairs serialize, store each missing shard once',
  { timeout: 120_000 }, async t => {
    const { holders, catalog, wire } = await makeNetwork(t, 30);
    const env = envelope(49_967);
    const chunkId = sha(env);
    const placed = await wire.place({ envelope: env,
      peers: holders.slice(0, 20).map(h => h.peer) });
    assert.equal(placed.ok, true);
    const set = await catalog.getErasureSet(chunkId);
    const byNode = new Map(holders.map(h => [h.identity.nodeId, h]));
    for (const shard of set.shards.slice(0, 10)) byNode.get(shard.nodeId).socket.destroy();
    const committedBefore = wire.committedShardBytes;
    const peers = holders.map(h => h.peer);
    const [a, b] = await Promise.all([
      wire.repair({ chunkId, peers }), wire.repair({ chunkId, peers })]);
    assert.deepEqual([a.repaired, b.repaired].sort((x, y) => x - y), [0, 10]);
    assert.equal(wire.committedShardBytes - committedBefore,
      10 * (placed.shardBytes + SHARD_BLOB_OVERHEAD_BYTES),
      'quota charged once per missing shard, not once per caller');
    const after = await catalog.getErasureSet(chunkId);
    assert.equal(after.shards.length, 20);
    assert.equal(new Set(after.shards.map(s => s.failureDomain)).size, 20);
    const recovered = await wire.recover(chunkId);
    assert.equal(recovered.ok, true);
    assert.ok(recovered.envelope.equals(env));
  });
