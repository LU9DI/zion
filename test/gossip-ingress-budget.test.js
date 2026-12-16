import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { GossipRelay } from '../src/gossip-relay.js';
import { GossipMesh } from '../src/gossip-mesh.js';
import { GossipIngressBudget } from '../src/gossip-ingress-budget.js';

const id = n => n.toString(16).padStart(64, '0');
const fakeTransport = { send() {} };

test('ingress budget: per-sender flood cannot starve another sender', () => {
  let now = 1_000_000;
  const budget = new GossipIngressBudget({ now: () => now,
    eventsPerSecond: 100, burstEvents: 100,
    perSenderEventsPerSecond: 2, perSenderBurstEvents: 2,
    perOriginEventsPerSecond: 100, perOriginBurstEvents: 100 });
  assert.equal(budget.tryAcquire({ senderId: id(1), originId: id(9) }), true);
  assert.equal(budget.tryAcquire({ senderId: id(1), originId: id(9) }), true);
  assert.equal(budget.tryAcquire({ senderId: id(1), originId: id(9) }), false);
  // A different authenticated sender still has its own share.
  assert.equal(budget.tryAcquire({ senderId: id(2), originId: id(9) }), true);
  // Denied frames charge nothing: refill after 500 ms admits one more.
  now += 500;
  assert.equal(budget.tryAcquire({ senderId: id(1), originId: id(9) }), true);
  assert.equal(budget.tryAcquire({ senderId: id(1), originId: id(9) }), false);
  assert.deepEqual(
    [budget.snapshot().admitted, budget.snapshot().denied], [4, 2]);
});

test('ingress budget: claimed-origin and global caps bind across senders', () => {
  const now = () => 1_000_000;
  const perOrigin = new GossipIngressBudget({ now,
    eventsPerSecond: 100, burstEvents: 100,
    perSenderEventsPerSecond: 100, perSenderBurstEvents: 100,
    perOriginEventsPerSecond: 1, perOriginBurstEvents: 1 });
  assert.equal(perOrigin.tryAcquire({ senderId: id(1), originId: id(9) }), true);
  // Same claimed origin via another sender is still capped...
  assert.equal(perOrigin.tryAcquire({ senderId: id(2), originId: id(9) }), false);
  // ...but a different claimed origin is not.
  assert.equal(perOrigin.tryAcquire({ senderId: id(2), originId: id(8) }), true);

  const global = new GossipIngressBudget({ now,
    eventsPerSecond: 1, burstEvents: 1,
    perSenderEventsPerSecond: 100, perSenderBurstEvents: 100,
    perOriginEventsPerSecond: 100, perOriginBurstEvents: 100 });
  assert.equal(global.tryAcquire({ senderId: id(1), originId: id(9) }), true);
  // Rotating sender and claimed origin cannot escape the global cap.
  assert.equal(global.tryAcquire({ senderId: id(2), originId: id(8) }), false);
});

test('ingress budget: zero rate fails closed, bad config throws, unknowns share', () => {
  const now = () => 1_000_000;
  const zero = new GossipIngressBudget({ now, eventsPerSecond: 0,
    burstEvents: 100 });
  assert.equal(zero.tryAcquire({ senderId: id(1), originId: id(9) }), false);
  const zeroSender = new GossipIngressBudget({ now,
    perSenderEventsPerSecond: 0, perSenderBurstEvents: 100 });
  assert.equal(zeroSender.tryAcquire({ senderId: id(1), originId: id(9) }), false);
  assert.throws(() => new GossipIngressBudget({ bogus: 1 }), /Unknown/);
  assert.throws(() => new GossipIngressBudget({ eventsPerSecond: -1 }),
    /Invalid eventsPerSecond/);
  assert.throws(() => new GossipIngressBudget({ now: 1 }), /now/);
  const shared = new GossipIngressBudget({ now,
    perSenderEventsPerSecond: 1, perSenderBurstEvents: 1,
    perOriginEventsPerSecond: 100, perOriginBurstEvents: 100 });
  assert.equal(shared.tryAcquire({ senderId: null, originId: 'junk' }), true);
  assert.equal(shared.tryAcquire({ senderId: 'junk', originId: null }), false);
});

test('mesh: forged flood exhausts only its sender; limited event retries later', () => {
  let now = Date.now();
  const identity = createNodeIdentity();
  const origin = createNodeIdentity();
  const relay = new GossipRelay({ now: () => now });
  const mesh = new GossipMesh({ transport: fakeTransport, identity, relay,
    ingressBudget: { now: () => now, eventsPerSecond: 100, burstEvents: 100,
      perSenderEventsPerSecond: 2, perSenderBurstEvents: 2,
      perOriginEventsPerSecond: 100, perOriginBurstEvents: 100 } });
  const source = new GossipRelay({ now: () => now });
  const event = source.create({ identity: origin, type: 'peer-seen',
    ttlMs: 60_000 });
  const forged = { ...event,
    originSignature: Buffer.alloc(64, 7).toString('base64') };
  const floodSender = createNodeIdentity().nodeId;
  // Forged frames pay the budget before any signature verification.
  for (let i = 0; i < 2; i++) {
    assert.equal(mesh.handleFrame({ type: 'GOSSIP_EVENT', event: forged },
      { fromNodeId: floodSender }).reason, 'invalid-event');
  }
  const limited = mesh.handleFrame({ type: 'GOSSIP_EVENT', event },
    { fromNodeId: floodSender });
  assert.deepEqual([limited.ok, limited.reason], [false, 'ingress-limited']);
  assert.equal(mesh.snapshot().stats.ingressLimited, 1);
  // Not marked seen: the same event from another sender is accepted,
  // and after refill the flooding sender is admitted again (duplicate
  // proves it reached the relay instead of the budget).
  assert.equal(mesh.handleFrame({ type: 'GOSSIP_EVENT', event },
    { fromNodeId: origin.nodeId }).ok, true);
  now += 500;
  assert.equal(mesh.handleFrame({ type: 'GOSSIP_EVENT', event },
    { fromNodeId: floodSender }).reason, 'duplicate');
});

test('relay: cheap rejections precede signature verification, mutate nothing', () => {
  const identity = createNodeIdentity();
  const source = new GossipRelay({ now: () => 10_000 });
  const newer = source.create({ identity, type: 'peer-expired',
    peerId: id(3), ttlMs: 60_000 });
  const older = new GossipRelay({ now: () => 9_000 })
    .create({ identity, type: 'peer-seen', peerId: id(3), ttlMs: 60_000 });
  const forgedSig = e => ({ ...e,
    originSignature: Buffer.alloc(64, 7).toString('base64') });
  let now = 10_000;
  const relay = new GossipRelay({ now: () => now });
  assert.equal(relay.accept(newer).accepted, true);
  // Forged signature, but duplicate/stale/expired is decided first.
  assert.equal(relay.accept(forgedSig(newer)).reason, 'duplicate');
  assert.equal(relay.accept(forgedSig(older)).reason, 'stale-transition');
  now += 61_000;
  assert.equal(relay.accept(forgedSig(newer)).reason, 'expired-event');
  // Capacity likewise precedes verification on a full relay.
  const small = new GossipRelay({ now: () => 10_000, maxEvents: 1 });
  assert.equal(small.accept(newer).accepted, true);
  const other = new GossipRelay({ now: () => 10_500 })
    .create({ identity, type: 'peer-seen', peerId: id(4), ttlMs: 60_000 });
  assert.equal(small.accept(forgedSig(other)).reason, 'capacity');
  // A forged novel event is still invalid and leaves no trace: the real
  // event is accepted afterwards.
  const fresh = new GossipRelay({ now: () => 10_000 });
  assert.equal(fresh.accept(forgedSig(newer)).reason, 'invalid-event');
  assert.equal(fresh.accept(newer).accepted, true);
});
