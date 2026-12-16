import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { OpaqueReplicaStore, PeerStorageService } from '../src/peer-storage-service.js';
import { createStoreRequest, ReplicaReceiptTracker } from '../src/replication-receipts.js';
import { ContentRevocationRegistry, createContentRevocation,
  handleContentRevocationFrame, sendContentRevocation } from '../src/content-safety.js';
import { validateProtocolOperation } from '../src/protocol-operation-validator.js';

// Live local network: two real nodes over loopback TCP (signed frames),
// have/want dedup + wanted transfer + fetch-back, and signed revocation
// propagation. Both wire features are opt-in on transport AND service.
const envelope = size => Buffer.concat(
  [Buffer.from('REAC1'), randomBytes(12), randomBytes(16), randomBytes(size)]);
const sha = b => createHash('sha256').update(b).digest('hex');
const waitFor = async (pred, label) => {
  const start = Date.now();
  while (Date.now() - start < 3000) {
    if (pred()) return;
    await new Promise(r => setTimeout(r, 5));
  }
  throw new Error(`timeout: ${label}`);
};

test('live two-node: have/want dedup, wanted transfer, fetch, revocation propagation', async t => {
  const root = await mkdtemp(path.join(tmpdir(), 'zion-live-two-node-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const idA = createNodeIdentity(); const idB = createNodeIdentity();
  const storeB = new OpaqueReplicaStore(root,
    { maxChunkBytes: 1024 * 1024, maxStorageBytes: 4 * 1024 * 1024 });
  await storeB.init();
  const opts = { maxChunkBytes: 1024 * 1024, partBytes: 16 * 1024, allowHaveWant: true };
  const svcA = new PeerStorageService({ identity: idA, store: {}, ...opts });
  const svcB = new PeerStorageService({ identity: idB, store: storeB, ...opts });

  const revoker = generateKeyPairSync('ed25519');
  const attacker = generateKeyPairSync('ed25519');
  const pem = k => k.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const priv = k => k.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  // Only B's operator trusts this revoker; A merely relays the evidence.
  const registryB = new ContentRevocationRegistry(
    { trustedRevokerPublicKeyPems: [pem(revoker)] });
  const revocationResults = [];

  const seenByB = [];
  const transportB = new PeerTransport({ identity: idB,
    allowHaveWant: true, allowContentRevocation: true,
    onMessage: async (m, socket) => {
      seenByB.push(m.payload.type);
      if (m.payload.type === 'CONTENT_REVOCATION') {
        revocationResults.push(handleContentRevocationFrame(registryB, m.payload));
        return;
      }
      await svcB.handle(m, socket, transportB);
    } });
  const addr = await transportB.listen();
  t.after(() => transportB.close());

  const tracker = new ReplicaReceiptTracker();
  let accepted; let socket;
  const transportA = new PeerTransport({ identity: idA,
    allowHaveWant: true, allowContentRevocation: true,
    onMessage: async m => {
      if (m.payload.type === 'STORE_RECEIPT') accepted = tracker.accept(m.envelope);
      else await svcA.handle(m, socket, transportA);
    } });
  t.after(() => transportA.close());
  socket = await transportA.connect('127.0.0.1', addr.port);
  t.after(() => socket.destroy());

  // Duplicate: B already holds it verified -> probe only, 0 data frames.
  const dup = envelope(70_000); const dupId = sha(dup);
  await storeB.put(dupId, dup);
  const factory = ({ chunkId, bytes, targetNodeId }) => {
    const req = createStoreRequest({ chunkId, bytes, targetNodeId });
    tracker.register(req); return req;
  };
  const dupResult = await svcA.sendStoreChunkWithHaveWant(
    transportA, socket, dup, idB.nodeId, factory, { timeoutMs: 2000 });
  assert.equal(dupResult.alreadyPresent, true);
  assert.equal(dupResult.framesSent, 0);
  assert.equal(seenByB.filter(x => x === 'STORE_CHUNK').length, 0);
  assert.ok(seenByB.includes('HAVE_CHUNK'));

  // Wanted: fresh chunk transfers over the wire, receipt verifies, and
  // A fetches it back byte-identical.
  const fresh = envelope(50_000); const freshId = sha(fresh);
  const wanted = await svcA.sendStoreChunkWithHaveWant(
    transportA, socket, fresh, idB.nodeId, factory, { timeoutMs: 2000 });
  assert.equal(wanted.alreadyPresent, false);
  assert.ok(wanted.framesSent > 0);
  await waitFor(() => accepted?.ok === true, 'store receipt');
  assert.deepEqual(await storeB.get(freshId), fresh);
  const recovered = await svcA.fetchChunk(
    transportA, socket, idB.nodeId, freshId, { timeoutMs: 2000 });
  assert.deepEqual(recovered, fresh);

  // Revocation propagation: untrusted revoker changes nothing on B;
  // trusted signed revocation relayed by A applies on B; replay dropped.
  const now = Date.now();
  const mk = key => createContentRevocation({ cid: freshId,
    contentSha256: freshId, reasonCode: 'policy', issuedAt: now,
    expiresAt: now + 60_000, revokerPublicKeyPem: pem(key),
    privateKeyPem: priv(key) });
  sendContentRevocation(transportA, socket, mk(attacker));
  await waitFor(() => revocationResults.length === 1, 'untrusted revocation');
  assert.equal(revocationResults[0].applied, false);
  assert.equal(registryB.isRevokedCid(freshId), false);

  const valid = mk(revoker);
  sendContentRevocation(transportA, socket, valid);
  await waitFor(() => revocationResults.length === 2, 'trusted revocation');
  assert.equal(revocationResults[1].applied, true);
  assert.equal(registryB.isRevokedCid(freshId), true);

  sendContentRevocation(transportA, socket, valid); // replay, same nonce
  await waitFor(() => revocationResults.length === 3, 'replayed revocation');
  assert.equal(revocationResults[2].applied, false);
  assert.equal(socket.destroyed, false, 'bad revocations must not kill the link');
});

test('live wire opt-in: default transport refuses have/want and revocation frames', async () => {
  const id = createNodeIdentity();
  const plain = new PeerTransport({ identity: id });
  const fakeSocket = { writable: true, destroyed: false };
  assert.throws(() => plain.send(fakeSocket,
    { type: 'HAVE_CHUNK', requestId: 'b'.repeat(32), chunkId: 'a'.repeat(64) }),
    /Unsupported protocol message type/);
  assert.throws(() => sendContentRevocation(plain, fakeSocket, {}),
    /Unsupported protocol message type/);
  assert.throws(() => new PeerTransport({ identity: id, allowHaveWant: 'yes' }),
    /must be boolean/);
  await plain.close();

  // Official-mode shape validation accepts the new frames, rejects junk.
  const genesis = { limits: { maxMessageBytes: 262144, maxTtlMs: 86400000 },
    replay: { maxClockSkewMs: 300000 } };
  const now = Date.now();
  assert.equal(validateProtocolOperation(
    { type: 'HAVE_CHUNK', requestId: 'b'.repeat(32), chunkId: 'a'.repeat(64) },
    { genesis, now }).ok, true);
  assert.equal(validateProtocolOperation(
    { type: 'HAVE_CHUNK_RESULT', requestId: 'b'.repeat(32),
      chunkId: 'a'.repeat(64), present: 'yes' }, { genesis, now }).ok, false);
  assert.equal(validateProtocolOperation(
    { type: 'CONTENT_REVOCATION', revocation: { scope: 'global' } },
    { genesis, now }).ok, false);
});

test('live three-node: replicate to two peers, quota rejection, survive one loss', async t => {
  const roots = [];
  const mkRoot = async () => { const r = await mkdtemp(path.join(tmpdir(), 'zion-live3-')); roots.push(r); return r; };
  t.after(() => Promise.all(roots.map(r => rm(r, { recursive: true, force: true }))));
  const idA = createNodeIdentity(); const idB = createNodeIdentity(); const idC = createNodeIdentity();
  const storeB = new OpaqueReplicaStore(await mkRoot(),
    { maxChunkBytes: 1024 * 1024, maxStorageBytes: 4 * 1024 * 1024 }); await storeB.init();
  // C has a tight quota: room for roughly one 50k chunk, not two.
  const storeC = new OpaqueReplicaStore(await mkRoot(),
    { maxChunkBytes: 64 * 1024, maxStorageBytes: 64 * 1024 }); await storeC.init();
  const svcA = new PeerStorageService({ identity: idA, store: {},
    maxChunkBytes: 1024 * 1024, partBytes: 16 * 1024, allowHaveWant: true });
  const svcB = new PeerStorageService({ identity: idB, store: storeB,
    maxChunkBytes: 1024 * 1024, partBytes: 16 * 1024, allowHaveWant: true });
  const svcC = new PeerStorageService({ identity: idC, store: storeC,
    maxChunkBytes: 64 * 1024, partBytes: 16 * 1024, allowHaveWant: true });
  const transportB = new PeerTransport({ identity: idB, allowHaveWant: true,
    onMessage: (m, s) => svcB.handle(m, s, transportB) });
  const transportC = new PeerTransport({ identity: idC, allowHaveWant: true,
    onMessage: (m, s) => svcC.handle(m, s, transportC) });
  const addrB = await transportB.listen(); const addrC = await transportC.listen();
  t.after(() => transportC.close());
  const receipts = []; const rejections = [];
  let sockB; let sockC;
  const transportA = new PeerTransport({ identity: idA, allowHaveWant: true,
    onMessage: async m => {
      if (m.payload.type === 'STORE_RECEIPT') receipts.push(m.payload);
      else if (m.payload.type === 'STORE_REJECTED') rejections.push(m.payload);
      else await svcA.handle(m, m.nodeId === idB.nodeId ? sockB : sockC, transportA);
    } });
  t.after(() => transportA.close());
  sockB = await transportA.connect('127.0.0.1', addrB.port);
  sockC = await transportA.connect('127.0.0.1', addrC.port);
  t.after(() => { sockB.destroy(); sockC.destroy(); });
  const factory = ({ chunkId, bytes, targetNodeId }) =>
    createStoreRequest({ chunkId, bytes, targetNodeId });

  const chunk = envelope(50_000); const chunkId = sha(chunk);
  await svcA.sendStoreChunkWithHaveWant(transportA, sockB, chunk, idB.nodeId, factory, { timeoutMs: 2000 });
  await svcA.sendStoreChunkWithHaveWant(transportA, sockC, chunk, idC.nodeId, factory, { timeoutMs: 2000 });
  await waitFor(() => receipts.length === 2, 'two replica receipts');
  assert.deepEqual(await storeB.get(chunkId), chunk);
  assert.deepEqual(await storeC.get(chunkId), chunk);

  // Quota: a second distinct chunk does not fit on C -> explicit rejection.
  const extra = envelope(50_000);
  await svcA.sendStoreChunkWithHaveWant(transportA, sockC, extra, idC.nodeId, factory, { timeoutMs: 2000 });
  await waitFor(() => rejections.length === 1, 'quota rejection');
  assert.equal(rejections[0].code, 'CAPACITY_EXHAUSTED');
  assert.equal(await storeC.hasVerified(sha(extra)), false);

  // Chaos-lite: kill B entirely; the replica on C still serves the chunk.
  sockB.destroy(); await transportB.close();
  const recovered = await svcA.fetchChunk(transportA, sockC, idC.nodeId, chunkId, { timeoutMs: 2000 });
  assert.deepEqual(recovered, chunk);
});
