import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerStorageService } from '../src/peer-storage-service.js';

// Optimization cycle 7: per-peer have/want probe byte budget.
const fakeSocket = () => Object.assign(new EventEmitter(),
  { writable: true, destroyed: false });
const CHUNK = 200_033;
function service({ budget, now }) {
  let verified = 0;
  const store = {
    chunkSize: async () => CHUNK,
    hasVerified: async () => { verified++; return true; },
  };
  const svc = new PeerStorageService({ identity: createNodeIdentity(), store,
    maxChunkBytes: 262_144, allowHaveWant: true, now,
    haveWantProbeByteBudgetPerPeerPerMinute: budget });
  return { svc, verified: () => verified };
}
async function probe(svc, nodeId, chunkId = 'a'.repeat(64)) {
  const replies = [];
  await svc.handle({ nodeId, payload: { type: 'HAVE_CHUNK',
    requestId: 'b'.repeat(32), chunkId } }, fakeSocket(),
    { send: (s, f) => replies.push(f) });
  return replies[0].present;
}

test('probe budget: flood bounded, honest peer served, refill, 0=control', async () => {
  const peerA = createNodeIdentity().nodeId;
  const peerB = createNodeIdentity().nodeId;
  let clock = 1_000_000;
  const { svc, verified } = service({ budget: 3 * CHUNK, now: () => clock });
  let present = 0;
  for (let i = 0; i < 20; i++) if (await probe(svc, peerA)) present++;
  console.log(`probe budget: flood20 present=${present} hasVerified=${verified()} ` +
    `rejected=${svc.probeStats.budgetRejected} charged=${svc.probeStats.chargedBytes}`);
  assert.ok(verified() <= 3, `hasVerified ${verified()} > 3`);
  assert.equal(present, verified());
  assert.ok(svc.probeStats.budgetRejected >= 17);
  // Honest peer has its own bucket.
  assert.equal(await probe(svc, peerB), true);
  // Clock rollback grants nothing; 60s refill restores service.
  clock -= 60_000;
  assert.equal(await probe(svc, peerA), false);
  clock += 120_000;
  assert.equal(await probe(svc, peerA), true);

  // Control: budget 0 = cycle-5 behaviour, all 20 served.
  const ctl = service({ budget: 0, now: () => clock });
  for (let i = 0; i < 20; i++) assert.equal(await probe(ctl.svc, peerA), true);
  assert.equal(ctl.verified(), 20);

  // Absent chunk: 64KiB floor bounds probe count.
  const absent = new PeerStorageService({ identity: createNodeIdentity(),
    store: { chunkSize: async () => { throw Object.assign(
      new Error('nope'), { code: 'ENOENT' }); },
      hasVerified: async () => false },
    maxChunkBytes: 131_072, allowHaveWant: true, now: () => clock,
    haveWantProbeByteBudgetPerPeerPerMinute: 3 * 64 * 1024 });
  for (let i = 0; i < 3; i++) await probe(absent, peerA);
  assert.equal(absent.probeStats.served, 3);
  await probe(absent, peerA);
  assert.equal(absent.probeStats.budgetRejected, 1);

  // Default intact: allowHaveWant off rejects.
  const plain = new PeerStorageService({ identity: createNodeIdentity(), store: {} });
  await assert.rejects(plain.handle({ nodeId: peerA,
    payload: { type: 'HAVE_CHUNK', requestId: 'b'.repeat(32),
      chunkId: 'a'.repeat(64) } }, fakeSocket(), { send: () => {} }),
    /Unsupported storage operation/);
  assert.throws(() => new PeerStorageService({ identity: createNodeIdentity(),
    store: {}, haveWantProbeByteBudgetPerPeerPerMinute: -1 }), /fair-share/);
});
