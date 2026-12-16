import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { OpaqueReplicaStore, PeerStorageService } from '../src/peer-storage-service.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { classifyReachability, createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/PEER_DISCOVERY.md ("Bootstrap join and NAT", pre-registered
// 2026-12-15). Loopback only (allowPrivateAddresses opt-in); a public
// endpoint additionally needs mutual TLS in the transport, unchanged.
const ann = (identity, port) =>
  createPeerAnnouncement({ identity, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true },
  transportOptions: { allowHaveWant: true }, ...extra });

async function deadPort(t) {
  const probe = new PeerTransport({ identity: createNodeIdentity() });
  const { port } = await probe.listen();
  await probe.close();
  return port;
}

test('bootstrap join E2E: fresh A learns C via B only, dials C verified, fetches chunk', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'zion-bootstrap-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const [idA, idB, idC] = [createNodeIdentity(), createNodeIdentity(), createNodeIdentity()];
  const storeC = new OpaqueReplicaStore(root,
    { maxChunkBytes: 1024 * 1024, maxStorageBytes: 4 * 1024 * 1024 });
  await storeC.init();
  const chunk = Buffer.concat([Buffer.from('REAC1'), randomBytes(12),
    randomBytes(16), randomBytes(40_000)]);
  const chunkId = createHash('sha256').update(chunk).digest('hex');
  await storeC.put(chunkId, chunk);
  const svcOpts = { maxChunkBytes: 1024 * 1024, partBytes: 16 * 1024, allowHaveWant: true };
  const svcA = new PeerStorageService({ identity: idA, store: {}, ...svcOpts });
  const svcC = new PeerStorageService({ identity: idC, store: storeC, ...svcOpts });

  const nodeC = node(idC, { onMessage: (m, s) => svcC.handle(m, s, nodeC.transport) });
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());
  const nodeB = node(idB); // bootstrap: book seeded by operator with C
  assert.equal(nodeB.book.add(ann(idC, addrC.port), { source: 'bootstrap' }).accepted, true);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());

  // A is outbound-only (behind NAT): no selfAnnouncement, knows only B.
  let sockC;
  const nodeA = node(idA, { onMessage: m => svcA.handle(m, sockC, nodeA.transport) });
  t.after(() => nodeA.close());
  const joined = await nodeA.join([ann(idB, addrB.port)], { timeoutMs: 2000 });
  assert.equal(joined.ok, true);
  assert.equal(joined.bootstrapNodeId, idB.nodeId);
  assert.equal(joined.learned, 1);
  assert.equal(nodeA.book.get(idC.nodeId).port, addrC.port);

  const dialed = await nodeA.dialDiscovered({ count: 4, timeoutMs: 2000,
    excludeNodeIds: [idB.nodeId] });
  assert.equal(dialed.length, 1);
  assert.equal(dialed[0].ok, true);
  assert.equal(dialed[0].reachability, 'direct');
  sockC = dialed[0].socket;
  t.after(() => sockC.destroy());
  const recovered = await svcA.fetchChunk(nodeA.transport, sockC,
    idC.nodeId, chunkId, { timeoutMs: 2000 });
  assert.deepEqual(recovered, chunk);
});

test('bootstrap join: impostor endpoint and dead bootstrap fail closed, fallback works', async t => {
  const [idA, idB, idC] = [createNodeIdentity(), createNodeIdentity(), createNodeIdentity()];
  const nodeC = node(idC);
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());
  nodeC.book.add(ann(createNodeIdentity(), 7000), { source: 'bootstrap' });
  const nodeB = node(idB);
  const addrB = await nodeB.listen(); t.after(() => nodeB.close());
  const nodeA = node(idA); t.after(() => nodeA.close());

  // Announcement promises B but points at C: C answers as itself, so the
  // exchange must be refused and nothing learned from the impostor.
  const impostor = await nodeA.join([ann(idB, addrC.port)], { timeoutMs: 2000 });
  assert.equal(impostor.ok, false);
  assert.equal(impostor.failures[0].reason, 'identity-mismatch');
  assert.equal(impostor.learned, 0);

  // Dead bootstrap first, real one second: fallback joins via B.
  const joined = await nodeA.join(
    [ann(createNodeIdentity(), await deadPort(t)), ann(idB, addrB.port)],
    { timeoutMs: 2000 });
  assert.equal(joined.ok, true);
  assert.equal(joined.failures.length, 1);
});

test('NAT honesty: unreachable/private/mismatched endpoints are classified, never dialed as direct', async t => {
  const idA = createNodeIdentity(); const idC = createNodeIdentity();
  const nodeC = node(idC);
  const addrC = await nodeC.listen(); t.after(() => nodeC.close());
  const nodeA = node(idA); t.after(() => nodeA.close());

  // Behind-NAT / dead endpoint: direct dial fails, relay would be needed.
  const dead = await nodeA.dialPeer(ann(idC, await deadPort(t)), { timeoutMs: 1000 });
  assert.equal(dead.ok, false);
  assert.equal(dead.socket, null);
  assert.equal(dead.reachability, 'unreachable-relay-required');

  // Endpoint answers but as a different identity than announced.
  const wrong = await nodeA.dialPeer(ann(createNodeIdentity(), addrC.port),
    { timeoutMs: 2000 });
  assert.equal(wrong.ok, false);
  assert.equal(wrong.reachability, 'identity-mismatch');

  // Pure classification: private endpoints are not publicly dialable.
  const priv = createPeerAnnouncement({ identity: idC, host: '192.168.1.5', port: 7000 });
  assert.equal(classifyReachability(priv), 'private-endpoint');
  const pub = createPeerAnnouncement({ identity: idC, host: '45.33.10.20', port: 7000 });
  assert.equal(classifyReachability(pub), 'untested');
  assert.equal(classifyReachability(pub, { ok: false, reason: 'ETIMEDOUT' }),
    'unreachable-relay-required');
  // A node without the private-address opt-in refuses to dial one at all.
  const strict = createBootstrapNode({ identity: createNodeIdentity() });
  t.after(() => strict.close());
  const refused = await strict.dialPeer(priv, { timeoutMs: 1000 });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, 'private-address');
});

test('bootstrap join: unsolicited exchange response does not populate the book', async t => {
  const idA = createNodeIdentity();
  const nodeA = node(idA);
  const addrA = await nodeA.listen(); t.after(() => nodeA.close());
  const attacker = new PeerTransport({ identity: createNodeIdentity(),
    allowPeerDiscovery: true });
  t.after(() => attacker.close());
  const socket = await attacker.connect('127.0.0.1', addrA.port);
  t.after(() => socket.destroy());
  attacker.send(socket, { type: 'PEER_EXCHANGE_RESPONSE',
    requestId: 'a'.repeat(32),
    announcements: [ann(createNodeIdentity(), 7001)] });
  await new Promise(r => setTimeout(r, 100));
  assert.equal(nodeA.book.size, 0);
  await assert.rejects(nodeA.join([], {}), /1\.\.8/);
});
