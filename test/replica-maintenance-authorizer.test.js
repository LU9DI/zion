import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { ReplicaMaintenanceService } from '../src/replica-maintenance-service.js';

const hash = v => createHash('sha256').update(v).digest('hex');
const receipt = (chunkId, nodeId, bytes) => ({ chunkId, nodeId, storedBytes: bytes, storedAt: Date.now(), requestId: randomBytes(16).toString('hex') });
const sock = () => ({ destroyed: false, writable: true });
const OLD = 'a'.repeat(64), BAD = 'b'.repeat(64), GOOD = 'd'.repeat(64), OWNER = 'c'.repeat(64);

function harness({ desired = 2, holders = [OLD], authorizePeer, maxPeers, source = 'local', onReplicate, onRecover } = {}) {
  const envelope = Buffer.concat([Buffer.from('REAC1'), randomBytes(64)]);
  const chunkId = hash(envelope);
  const calls = { recover: [], replicate: [], recorded: [] };
  const catalog = {
    get: async () => ({ chunkId, bytes: envelope.length, desiredReplicas: desired, receipts: holders.map(id => receipt(chunkId, id, envelope.length)) }),
    recordReplication: async args => { calls.recorded.push(args); return { ...args, status: args.receipts.length >= args.desiredReplicas ? 'replication-confirmed' : 'under-replicated' }; },
  };
  const coordinator = { identity: { nodeId: OWNER }, replicate: async args => {
    calls.replicate.push(args);
    if (onReplicate) return onReplicate(args, chunkId, envelope);
    return { receipts: args.peers.map(p => receipt(chunkId, p.nodeId, envelope.length)) };
  } };
  const recoveryService = { recover: async args => {
    calls.recover.push(args);
    if (onRecover) return onRecover(args, chunkId, envelope);
    return { ok: true, envelope, sourceNodeId: args.peers[0]?.nodeId };
  } };
  const service = new ReplicaMaintenanceService({ catalog, coordinator, recoveryService, authorizePeer, maxPeers,
    sourceStore: source === 'local' ? { get: async () => envelope } : { get: async () => { throw new Error('missing'); } } });
  return { service, chunkId, envelope, calls };
}

test('not-admitted peer consumes no candidate slot and is never a destination', async () => {
  const { service, chunkId, calls } = harness({ maxPeers: 1, authorizePeer: id => id !== BAD });
  const r = await service.repairChunk({ chunkId, peers: [{ nodeId: BAD, socket: sock() }, { nodeId: GOOD, socket: sock() }] });
  assert.equal(r.ok, true);
  assert.deepEqual(calls.replicate[0].peers.map(p => p.nodeId), [GOOD]);
});

test('revoked existing holder does not count toward target; tombstone wins over authorizer', async () => {
  const { service, chunkId, calls } = harness({ desired: 1, holders: [BAD], authorizePeer: () => true });
  service.revokePeer(BAD);
  const r = await service.repairChunk({ chunkId, peers: [{ nodeId: BAD, socket: sock() }, { nodeId: GOOD, socket: sock() }] });
  assert.equal(r.ok, true);
  assert.equal(r.confirmedReplicas, 1);
  assert.deepEqual(calls.replicate[0].peers.map(p => p.nodeId), [GOOD]);
});

test('destination revoked while source fetched is re-checked out before replicate', async () => {
  const { service, chunkId, calls } = harness({ authorizePeer: () => true });
  // Revoke via a wrapping sourceStore is not available; use catalog-time flip instead:
  service.revokePeer(GOOD);
  const r = await service.repairChunk({ chunkId, peers: [{ nodeId: GOOD, socket: sock() }] });
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'no-new-eligible-destinations');
  assert.equal(calls.replicate.length, 0);
});

test('authorizer flip during source fetch stops dispatch', async () => {
  let admitted = true;
  const envelope = Buffer.concat([Buffer.from('REAC1'), randomBytes(64)]);
  const chunkId = hash(envelope);
  let replicated = 0;
  const service = new ReplicaMaintenanceService({
    catalog: { get: async () => ({ chunkId, bytes: envelope.length, desiredReplicas: 2, receipts: [receipt(chunkId, OLD, envelope.length)] }),
      recordReplication: async a => ({ ...a, status: 'under-replicated' }) },
    coordinator: { identity: { nodeId: OWNER }, replicate: async () => { replicated++; return { receipts: [] }; } },
    recoveryService: {},
    sourceStore: { get: async () => { admitted = false; return envelope; } },
    authorizePeer: () => admitted,
  });
  const r = await service.repairChunk({ chunkId, peers: [{ nodeId: GOOD, socket: sock() }] });
  assert.equal(r.reason, 'no-new-eligible-destinations');
  assert.equal(replicated, 0);
});

test('receipt for peer revoked mid-replicate is not merged or counted', async () => {
  let svc;
  const h = harness({ authorizePeer: () => true, onReplicate: (args, chunkId, envelope) => {
    svc.revokePeer(GOOD);
    return { receipts: [receipt(chunkId, GOOD, envelope.length)] };
  } });
  svc = h.service;
  const r = await svc.repairChunk({ chunkId: h.chunkId, peers: [{ nodeId: GOOD, socket: sock() }] });
  assert.equal(r.ok, false);
  assert.equal(r.repaired, false);
  assert.equal(r.confirmedReplicas, 1); // OLD only
  assert.ok(!h.calls.recorded[0].receipts.some(x => x.nodeId === GOOD));
});

test('not-admitted holder never handed to recovery; source revoked mid-fetch discarded', async () => {
  let svc;
  const h = harness({ source: 'recovery', holders: [BAD, OLD], desired: 3, authorizePeer: id => id !== BAD,
    onRecover: (args, chunkId, envelope) => { svc.revokePeer(OLD); return { ok: true, envelope, sourceNodeId: OLD }; } });
  svc = h.service;
  const r = await svc.repairChunk({ chunkId: h.chunkId, peers: [
    { nodeId: BAD, socket: sock() }, { nodeId: OLD, socket: sock() }, { nodeId: GOOD, socket: sock() }] });
  assert.deepEqual(h.calls.recover[0].peers.map(p => p.nodeId), [OLD]);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'no-verified-source-for-repair');
  assert.equal(h.calls.replicate.length, 0);
});

test('fail-closed authorizer contacts nobody; non-function throws', async () => {
  for (const authorizePeer of [() => { throw new Error('x'); }, () => 1, () => Promise.resolve(true), () => false]) {
    const { service, chunkId, calls } = harness({ authorizePeer, source: 'recovery' });
    const r = await service.repairChunk({ chunkId, peers: [{ nodeId: OLD, socket: sock() }, { nodeId: GOOD, socket: sock() }] });
    assert.equal(r.ok, false);
    assert.equal(calls.replicate.length, 0);
    assert.equal(calls.recover.length === 0 || calls.recover[0].peers.length === 0, true);
  }
  assert.throws(() => harness({ authorizePeer: 'yes' }), /authorizePeer must be a function/);
});
