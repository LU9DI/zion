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

// Pre-registered criteria: docs/chaos-heal-loopback.md (H1-H3).
// Loopback, cooperative holders, single host only.
const sha = b => createHash('sha256').update(b).digest('hex');
const fixture = fileURLToPath(new URL('./fixtures/chaos-holder.mjs', import.meta.url));

function spawnHolder(root, pemFile) {
  const child = spawn(process.execPath, [fixture, root, pemFile],
    { stdio: ['ignore', 'pipe', 'pipe'] });
  let buf = '', err = '';
  const lines = [];
  child.stdout.on('data', d => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); }
  });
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

test('chaos heal loopback: kill+corrupt, repair to fresh processes, kill survivors, recover',
  { timeout: 180_000 }, async t => {
    const root = await mkdtemp(path.join(tmpdir(), 'zion-heal-'));
    const revoker = generateKeyPairSync('ed25519');
    const pemFile = path.join(root, 'revoker.pem');
    await writeFile(pemFile,
      revoker.publicKey.export({ type: 'spki', format: 'pem' }).toString());
    const holders = [], sockets = [];
    let ownerTransport;
    t.after(async () => {
      for (const s of sockets) s.destroy();
      for (const h of holders) h.child.kill('SIGKILL');
      await ownerTransport?.close().catch(() => {});
      await rm(root, { recursive: true, force: true });
    });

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
    const addHolder = async (name, domain) => {
      const h = spawnHolder(path.join(root, name), pemFile);
      h.info = await h.waitLine('READY ');
      h.socket = await ownerTransport.connect('127.0.0.1', h.info.port);
      sockets.push(h.socket);
      h.peer = { nodeId: h.info.nodeId, socket: h.socket, failureDomain: domain,
        availableBytes: 1024 * 1024, online: true, acceptingStorage: true,
        resourceBudget: { enabled: true } };
      peersById.set(h.info.nodeId, h.peer);
      holders.push(h);
      return h;
    };

    // H1: 20 holder processes, place k=10/n=20.
    const original = [];
    for (let i = 0; i < 20; i++) original.push(await addHolder(`holder-${i}`, `domain-${i}`));
    assert.equal(new Set(original.map(h => h.info.pid)).size, 20);
    const catalog = new ReplicaCatalog(path.join(root, 'catalog'));
    await catalog.init();
    const wire = coordinator.erasureWire({ transport: ownerTransport, catalog,
      peersById, fetchTimeoutMs: 2_000 });
    const env = Buffer.concat(
      [Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(99_967)]);
    const chunkId = sha(env);
    const placed = await wire.place({ envelope: env, peers: original.map(h => h.peer) });
    assert.equal(placed.ok, true);
    assert.equal(placed.placed, 20);
    const set = await catalog.getErasureSet(chunkId);
    const byNode = new Map(original.map(h => [h.info.nodeId, h]));
    const current = set.shards.map(s => ({ record: s, holder: byNode.get(s.nodeId) }));

    // H2: SIGKILL 6, corrupt 4 on disk, repair onto 10 fresh processes.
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
    const fresh = [];
    for (let i = 0; i < 10; i++) fresh.push(await addHolder(`fresh-${i}`, `fresh-domain-${i}`));
    const repaired = await wire.repair({ chunkId,
      peers: [...original.map(h => h.peer), ...fresh.map(h => h.peer)] });
    assert.equal(repaired.ok, true, JSON.stringify(repaired.failures));
    assert.equal(repaired.repaired, 10);
    assert.equal(repaired.validShards, 10);
    const after = await catalog.getErasureSet(chunkId);
    assert.equal(after.shards.length, 20);
    assert.equal(new Set(after.shards.map(s => s.failureDomain)).size, 20);
    const freshIds = new Set(fresh.map(h => h.info.nodeId));
    assert.equal(after.shards.filter(s => freshIds.has(s.nodeId)).length, 10,
      'every repaired shard landed on a fresh process');

    // H3: SIGKILL the 10 original survivors; recover from repaired shards only.
    for (const { holder } of current.slice(10)) {
      holder.child.kill('SIGKILL');
      await new Promise(r => holder.child.once('exit', r));
      holder.socket.destroy();
    }
    const recovered = await wire.recover(chunkId);
    assert.equal(recovered.ok, true);
    assert.equal(recovered.validShards, 10);
    assert.equal(sha(recovered.envelope), chunkId);
    assert.deepEqual(recovered.envelope, env);
  });
