import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { PeerStorageService } from '../src/peer-storage-service.js';
import { ReplicationCoordinator } from '../src/replication-coordinator.js';
import { ReplicaCatalog } from '../src/replica-catalog.js';
import { encodeShardBlob } from '../src/erasure-wire.js';
import { createContentRevocation, sendContentRevocation } from '../src/content-safety.js';

// Pre-registered criteria: docs/chaos-durability-loopback.md (C1-C4).
// Loopback, cooperative holders, single host only.
const sha = b => createHash('sha256').update(b).digest('hex');
const fixture = fileURLToPath(new URL('./fixtures/chaos-holder.mjs', import.meta.url));

function spawnHolder(root, pemFile) {
  const child = spawn(process.execPath, [fixture, root, pemFile],
    { stdio: ['ignore', 'pipe', 'pipe'] });
  const lines = [];
  let buf = '';
  child.stdout.on('data', d => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); }
  });
  let err = '';
  child.stderr.on('data', d => { err += d; });
  const waitLine = async prefix => {
    const start = Date.now();
    while (Date.now() - start < 15_000) {
      const line = lines.find(l => l.startsWith(prefix));
      if (line) return JSON.parse(line.slice(prefix.length));
      if (child.exitCode !== null) throw new Error(`holder exited: ${err}`);
      await new Promise(r => setTimeout(r, 5));
    }
    throw new Error(`timeout waiting ${prefix}: ${err}`);
  };
  return { child, root, waitLine };
}

test('chaos durability loopback: 20 holder processes, kill+corrupt, revoke fail-closed',
  { timeout: 180_000 }, async t => {
    const root = await mkdtemp(path.join(tmpdir(), 'zion-chaos-'));
    const revoker = generateKeyPairSync('ed25519');
    const pemFile = path.join(root, 'revoker.pem');
    await writeFile(pemFile,
      revoker.publicKey.export({ type: 'spki', format: 'pem' }).toString());
    const holders = [];
    const sockets = [];
    let ownerTransport;
    t.after(async () => {
      for (const s of sockets) s.destroy();
      for (const h of holders) h.child.kill('SIGKILL');
      await ownerTransport?.close().catch(() => {});
      await rm(root, { recursive: true, force: true });
    });

    // C1: 20 real holder processes, distinct PIDs.
    for (let i = 0; i < 20; i++) {
      const h = spawnHolder(path.join(root, `holder-${i}`), pemFile);
      h.info = await h.waitLine('READY ');
      holders.push(h);
    }
    assert.equal(new Set(holders.map(h => h.info.pid)).size, 20);
    assert.ok(!holders.some(h => h.info.pid === process.pid));

    const ownerId = createNodeIdentity();
    const ownerSvc = new PeerStorageService({ identity: ownerId, store: {},
      maxChunkBytes: 64 * 1024, partBytes: 16 * 1024 });
    let coordinator;
    ownerTransport = new PeerTransport({ identity: ownerId,
      allowContentRevocation: true,
      onMessage: (m, socket) => coordinator.handleMessage(m, socket) });
    coordinator = new ReplicationCoordinator({ identity: ownerId,
      transport: ownerTransport, storageService: ownerSvc, requestTimeoutMs: 5_000 });
    const peersById = new Map();
    for (const [i, h] of holders.entries()) {
      h.socket = await ownerTransport.connect('127.0.0.1', h.info.port);
      sockets.push(h.socket);
      h.peer = { nodeId: h.info.nodeId, socket: h.socket,
        failureDomain: `domain-${i}`, availableBytes: 1024 * 1024,
        online: true, acceptingStorage: true, resourceBudget: { enabled: true } };
      peersById.set(h.info.nodeId, h.peer);
    }
    const catalog = new ReplicaCatalog(path.join(root, 'catalog'));
    await catalog.init();
    const wire = coordinator.erasureWire({ transport: ownerTransport, catalog,
      peersById, fetchTimeoutMs: 2_000 });

    const env = Buffer.concat(
      [Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(99_967)]);
    const chunkId = sha(env);
    const placed = await wire.place({ envelope: env, peers: holders.map(h => h.peer) });
    assert.equal(placed.ok, true);
    assert.equal(placed.placed, 20);
    const set = await catalog.getErasureSet(chunkId);
    assert.equal(set.shards.length, 20);
    const byNode = new Map(holders.map(h => [h.info.nodeId, h]));
    const current = set.shards.map(s => ({ record: s, holder: byNode.get(s.nodeId) }));

    // C2: SIGKILL 6 processes; bit-flip on-disk shard files of 4 live holders.
    for (const { holder } of current.slice(0, 6)) {
      holder.child.kill('SIGKILL');
      await new Promise(r => holder.child.once('exit', r));
      holder.socket.destroy();
    }
    for (const { record, holder } of current.slice(6, 10)) {
      const file = path.join(holder.root, record.blobId.slice(0, 2), record.blobId.slice(2));
      const bytes = await readFile(file);
      for (let j = 60; j < bytes.length; j += 997) bytes[j] ^= 0xff;
      await writeFile(file, bytes);
    }
    const recovered = await wire.recover(chunkId);
    assert.equal(recovered.ok, true);
    assert.equal(recovered.validShards, 10);
    assert.equal(sha(recovered.envelope), chunkId);
    assert.deepEqual(recovered.envelope, env);

    // C3: revoke 1 of the remaining valid holders -> 9 valid, fail closed.
    const now = Date.now();
    const revocation = createContentRevocation({ cid: chunkId,
      contentSha256: chunkId, reasonCode: 'policy', issuedAt: now,
      expiresAt: now + 60_000,
      revokerPublicKeyPem: revoker.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      privateKeyPem: revoker.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() });
    const revokedHolder = current[10].holder;
    sendContentRevocation(ownerTransport, revokedHolder.socket, revocation);
    const applied = await revokedHolder.waitLine('REVOCATION ');
    assert.equal(applied.applied, true);
    const recovered2 = await wire.recover(chunkId);
    assert.equal(recovered2.ok, false);
    assert.equal(recovered2.reason, 'insufficient-valid-shards');
    assert.equal(recovered2.validShards, 9);
    assert.equal(recovered2.envelope, undefined);

    // C4: revoked holder refuses new shard store, socket stays up.
    revokedHolder.socket = await ownerTransport.connect('127.0.0.1', revokedHolder.info.port);
    sockets.push(revokedHolder.socket);
    revokedHolder.peer.socket = revokedHolder.socket;
    const blob = encodeShardBlob({ chunkId, index: 0, k: 10, n: 20,
      data: randomBytes(Math.ceil(env.length / 10)) });
    const attempt = await coordinator.replicate({ envelope: blob,
      peers: [revokedHolder.peer], replicaCount: 1 });
    assert.equal(attempt.confirmedReplicas, 0);
    assert.equal(attempt.failures[0].reason, 'content-revoked');
    assert.equal(revokedHolder.socket.destroyed, false);
  });
