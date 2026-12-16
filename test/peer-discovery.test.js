import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { OpaqueReplicaStore, PeerStorageService } from '../src/peer-storage-service.js';
import { PeerBook, createPeerAnnouncement, verifyPeerAnnouncement,
  handlePeerDiscoveryFrame, sendPeerExchangeRequest } from '../src/peer-discovery.js';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';

// Gate: docs/PEER_DISCOVERY.md (pre-registered 2026-12-15).
const ann = (host, port = 7000, extra = {}) =>
  createPeerAnnouncement({ identity: createNodeIdentity(), host, port, ...extra });
const introducer = createNodeIdentity().nodeId;

test('discovery: forged/tampered/expired/hostname/private rejected', () => {
  const book = new PeerBook(); // private refused by default
  const good = ann('45.33.10.20');
  assert.equal(book.add(good, { introducedBy: introducer }).accepted, true);
  assert.equal(book.add({ ...ann('45.33.11.20'), port: 9999 },
    { introducedBy: introducer }).reason, 'invalid-signature'); // tampered endpoint
  const other = ann('45.33.12.20');
  assert.equal(book.add({ ...other, signature: good.signature },
    { introducedBy: introducer }).accepted, false); // forged
  assert.equal(book.add(ann('45.33.13.20', 7000,
    { issuedAt: Date.now() - 7_200_000, ttlMs: 60_000 }),
    { introducedBy: introducer }).reason, 'expired-or-time-invalid');
  assert.throws(() => ann('evil.example.com'), /IP literal/);
  assert.equal(verifyPeerAnnouncement({ ...good, host: 'evil.example.com' }).ok, false);
  for (const host of ['127.0.0.1', '10.0.0.5', '192.168.1.5', '169.254.1.1',
    '100.64.0.1', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1']) {
    assert.equal(book.add(ann(host), { introducedBy: introducer }).reason,
      'private-address', host);
  }
  const lan = new PeerBook({ allowPrivateAddresses: true });
  assert.equal(lan.add(ann('127.0.0.1'), { introducedBy: introducer }).accepted, true);
  assert.equal(book.size, 1);
});

test('discovery: newer replaces, stale rollback and conflict refused', () => {
  const id = createNodeIdentity(); const book = new PeerBook();
  const t = Date.now() - 10_000;
  const mk = (port, issuedAt) => createPeerAnnouncement(
    { identity: id, host: '45.33.10.20', port, issuedAt });
  assert.equal(book.add(mk(7000, t), { introducedBy: introducer }).reason, 'added');
  assert.equal(book.add(mk(7001, t + 1000), { introducedBy: introducer }).reason, 'updated');
  assert.equal(book.get(id.nodeId).port, 7001);
  assert.equal(book.add(mk(7000, t), { introducedBy: introducer }).reason, 'stale-rollback');
  assert.equal(book.add(mk(7002, t + 1000), { introducedBy: introducer }).reason,
    'conflicting-announcement');
  assert.equal(book.get(id.nodeId).port, 7001);
});

test('discovery: Sybil flood bounded by subnet, introducer, and book caps', () => {
  const sameSubnet = new PeerBook();
  for (let i = 0; i < 200; i++) {
    sameSubnet.add(ann(`45.33.10.${i % 250 + 1}`, 7000 + i), { introducedBy: introducer });
  }
  assert.equal(sameSubnet.size, 4); // maxPerSubnet default
  assert.equal(sameSubnet.stats.rejected['subnet-cap'], 196);

  const oneIntroducer = new PeerBook();
  for (let i = 0; i < 200; i++) {
    oneIntroducer.add(ann(`45.${i}.10.20`), { introducedBy: introducer });
  }
  assert.equal(oneIntroducer.size, 32); // maxPerIntroducer default
  assert.equal(oneIntroducer.stats.rejected['introducer-cap'], 168);

  const small = new PeerBook({ maxPeers: 8, maxPerSubnet: 100, maxPerIntroducer: 100 });
  for (let i = 0; i < 50; i++) small.add(ann(`45.${i}.10.20`), { introducedBy: introducer });
  assert.equal(small.size, 8);
  assert.equal(small.stats.rejected['book-full'], 42);
});

test('discovery: selection round-robins subnets; expiry prunes', () => {
  let now = Date.now();
  const book = new PeerBook({ maxPerSubnet: 100, maxPerIntroducer: 100, now: () => now });
  for (let i = 0; i < 20; i++) book.add(ann('45.33.10.20', 7000 + i), { introducedBy: introducer });
  for (let i = 0; i < 3; i++) book.add(ann(`45.44.${i}.20`), { introducedBy: introducer });
  const picked = book.select(4);
  const subnets = new Set(picked.map(a => a.host.split('.').slice(0, 3).join('.')));
  assert.equal(subnets.size, 4, 'one subnet must not fill the dial list');
  now += 901_000; // past default 15-min TTL
  assert.equal(book.size, 0);
});

test('discovery: wire opt-in and validator shapes', async () => {
  const id = createNodeIdentity();
  const plain = new PeerTransport({ identity: id });
  assert.throws(() => plain.send({ writable: true, destroyed: false },
    { type: 'PEER_EXCHANGE_REQUEST', requestId: 'b'.repeat(32), want: 4 }),
    /Unsupported protocol message type/);
  assert.throws(() => new PeerTransport({ identity: id, allowPeerDiscovery: 'yes' }),
    /must be boolean/);
  await plain.close();
  const genesis = { limits: { maxMessageBytes: 262144, maxTtlMs: 86400000 },
    replay: { maxClockSkewMs: 300000 } };
  const now = Date.now(); const good = ann('45.33.10.20');
  assert.equal(validateProtocolOperation({ type: 'PEER_ANNOUNCE', announcement: good },
    { genesis, now }).ok, true);
  assert.equal(validateProtocolOperation({ type: 'PEER_EXCHANGE_REQUEST',
    requestId: 'b'.repeat(32), want: 999 }, { genesis, now }).ok, false);
  assert.equal(validateProtocolOperation({ type: 'PEER_EXCHANGE_RESPONSE',
    requestId: 'b'.repeat(32), announcements: Array(33).fill(good) },
    { genesis, now }).ok, false);
  assert.equal(handlePeerDiscoveryFrame(new PeerBook(), { type: 'PEER_ANNOUNCE' }).ok, false);
});

test('live discovery E2E: bootstrap-only A learns C via B, dials C, fetches chunk', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'zion-discovery-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const idA = createNodeIdentity(); const idB = createNodeIdentity(); const idC = createNodeIdentity();
  const storeC = new OpaqueReplicaStore(root,
    { maxChunkBytes: 1024 * 1024, maxStorageBytes: 4 * 1024 * 1024 });
  await storeC.init();
  const chunk = Buffer.concat([Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(40_000)]);
  const chunkId = createHash('sha256').update(chunk).digest('hex');
  await storeC.put(chunkId, chunk);
  const svcOpts = { maxChunkBytes: 1024 * 1024, partBytes: 16 * 1024, allowHaveWant: true };
  const svcA = new PeerStorageService({ identity: idA, store: {}, ...svcOpts });
  const svcC = new PeerStorageService({ identity: idC, store: storeC, ...svcOpts });

  // C listens; B's book knows C (operator seed). A knows nobody.
  const transportC = new PeerTransport({ identity: idC, allowHaveWant: true, allowPeerDiscovery: true,
    onMessage: (m, s) => svcC.handle(m, s, transportC) });
  const addrC = await transportC.listen(); t.after(() => transportC.close());
  const bookB = new PeerBook({ allowPrivateAddresses: true, selfNodeId: idB.nodeId });
  assert.equal(bookB.add(createPeerAnnouncement(
    { identity: idC, host: '127.0.0.1', port: addrC.port }),
    { source: 'bootstrap' }).accepted, true);

  const transportB = new PeerTransport({ identity: idB, allowPeerDiscovery: true,
    onMessage: async (m, s) => {
      const r = handlePeerDiscoveryFrame(bookB, m.payload, { introducedBy: m.nodeId });
      if (r.response) transportB.send(s, r.response);
    } });
  const addrB = await transportB.listen(); t.after(() => transportB.close());

  const bookA = new PeerBook({ allowPrivateAddresses: true, selfNodeId: idA.nodeId });
  let sockB; let sockC; let learned;
  const transportA = new PeerTransport({ identity: idA, allowHaveWant: true, allowPeerDiscovery: true,
    onMessage: async m => {
      if (m.payload.type === 'PEER_EXCHANGE_RESPONSE') {
        learned = handlePeerDiscoveryFrame(bookA, m.payload, { introducedBy: m.nodeId });
      } else await svcA.handle(m, sockC, transportA);
    } });
  t.after(() => transportA.close());
  sockB = await transportA.connect('127.0.0.1', addrB.port);
  t.after(() => { sockB.destroy(); sockC?.destroy(); });

  sendPeerExchangeRequest(transportA, sockB, { want: 8 });
  const deadline = Date.now() + 3000;
  while (!learned && Date.now() < deadline) await new Promise(r => setTimeout(r, 5));
  assert.equal(learned?.accepted, 1);
  const [discovered] = bookA.select(1);
  assert.equal(discovered.nodeId, idC.nodeId);
  assert.equal(discovered.port, addrC.port);

  sockC = await transportA.connect(discovered.host, discovered.port);
  const recovered = await svcA.fetchChunk(transportA, sockC, idC.nodeId, chunkId, { timeoutMs: 2000 });
  assert.deepEqual(recovered, chunk);
});
