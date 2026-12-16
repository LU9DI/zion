import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { fetchChunksParallel } from '../src/parallel-chunk-fetcher.js';
import { raceValidatedRequests } from '../src/sdk-transport.js';
import { ErasureWireService } from '../src/erasure-wire.js';

// Criteria: docs/fetch-race-erasure-wire-tombstones.md.
const sha = b => createHash('sha256').update(b).digest('hex');
const id = c => c.repeat(64);
const peer = nodeId => ({ nodeId, socket: { destroyed: false, writable: true } });

function fetchHarness(onCall) {
  const calls = [];
  const storageService = { identity: { nodeId: id('0') },
    async fetchChunk(_t, _s, nodeId, chunkId) {
      calls.push(nodeId); onCall?.(nodeId);
      return Buffer.from('chunk-a');
    } };
  return { calls, transport: { send() {} }, storageService };
}

test('fetch: tombstone wins over authorizePeer, peer never asked', async () => {
  const a = Buffer.from('chunk-a');
  const { calls, transport, storageService } = fetchHarness();
  const got = await fetchChunksParallel({ transport, storageService,
    peers: [peer(id('b')), peer(id('9'))], chunks: [sha(a)],
    authorizePeer: () => true, revokedNodeIds: [id('b')] });
  assert.deepEqual(got, [a]); assert.deepEqual(calls, [id('9')]);
});

test('fetch: live-Set revoke during fetch discards envelope, retries elsewhere', async () => {
  const a = Buffer.from('chunk-a'); const revoked = new Set();
  const { calls, transport, storageService } = fetchHarness(
    nodeId => { if (nodeId === id('b')) revoked.add(id('b')); });
  const got = await fetchChunksParallel({ transport, storageService,
    peers: [peer(id('b')), peer(id('9'))], chunks: [sha(a)],
    authorizePeer: () => true, revokedNodeIds: revoked });
  assert.deepEqual(got, [a]); assert.deepEqual(calls, [id('b'), id('9')]);
});

test('race: tombstoned peer never sent message and cannot win', async () => {
  const sent = [];
  const transport = { async send(peerId) { sent.push(peerId); return { ok: true }; } };
  const winner = await raceValidatedRequests({ transport,
    peerIds: ['bad', 'good'], message: {}, validate: r => r.ok,
    authorizePeer: () => true, revokedNodeIds: new Set(['bad']) });
  assert.equal(winner.peerId, 'good'); assert.deepEqual(sent, ['good']);
});

test('race: live-Set revoke during validation discards the win', async () => {
  const revoked = new Set();
  const transport = { async send(peerId) { return { ok: true, peerId }; } };
  await assert.rejects(raceValidatedRequests({ transport,
    peerIds: ['only'], message: {},
    validate: () => { revoked.add('only'); return true; },
    revokedNodeIds: revoked }), /No peer returned a valid response/);
});

function wire(revokedNodeIds, storeCalls) {
  let set = null;
  const catalog = { async recordErasureSet(a) { set = a; return a; },
    async getErasureSet() { return set; } };
  const coordinator = { async replicate({ peers }) {
    storeCalls.push(peers[0].nodeId);
    return { confirmedReplicas: 1, chunkId: id('c'), receipts: [{}], failures: [] };
  } };
  const peersById = new Map([id('b'), id('1'), id('2'), id('3')].map(
    nodeId => [nodeId, { nodeId, socket: { destroyed: false } }]));
  return new ErasureWireService({ coordinator, catalog, peersById,
    storageService: { async fetchChunk() { throw new Error('unused'); } },
    transport: {}, authorizePeer: () => true, revokedNodeIds });
}
const mk = (nodeId, domain) => ({ nodeId, failureDomain: domain,
  availableBytes: 10 * 1024 * 1024, online: true, acceptingStorage: true,
  resourceBudget: { enabled: true } });

test('erasure-wire: revokedNodeIds forwarded, revoked peer never stored to', async () => {
  const storeCalls = [];
  const svc = wire([id('b')], storeCalls);
  const placed = await svc.place({ envelope: Buffer.alloc(200, 7),
    peers: [mk(id('b'), 'bad'), mk(id('1'), 'd1'), mk(id('2'), 'd2'), mk(id('3'), 'd3')],
    k: 2, n: 3 });
  assert.equal(placed.ok, true); assert.ok(!storeCalls.includes(id('b')));
});

test('erasure-wire: revokePeer forwards to shared placement set', async () => {
  const storeCalls = [];
  const svc = wire(null, storeCalls);
  assert.equal(svc.revokePeer(id('b')), true);
  assert.equal(svc.revokePeer(id('b')), false);
  assert.throws(() => svc.revokePeer('nope'), TypeError);
  const placed = await svc.place({ envelope: Buffer.alloc(200, 7),
    peers: [mk(id('b'), 'bad'), mk(id('1'), 'd1'), mk(id('2'), 'd2'), mk(id('3'), 'd3')],
    k: 2, n: 3 });
  assert.equal(placed.ok, true); assert.ok(!storeCalls.includes(id('b')));
});

test('invalid tombstone config fails closed on all three surfaces', async () => {
  const { transport, storageService } = fetchHarness();
  await assert.rejects(fetchChunksParallel({ transport, storageService,
    peers: [], chunks: [], revokedNodeIds: ['nope'] }), TypeError);
  await assert.rejects(raceValidatedRequests({ transport: { async send() {} },
    peerIds: ['x'], message: {}, validate: () => true,
    revokedNodeIds: new Array(4097).fill('x') }), TypeError);
  assert.throws(() => wire(['nope'], []), TypeError);
});
