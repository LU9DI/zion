import test from 'node:test';
import assert from 'node:assert/strict';
import { GossipForwardScheduler } from '../src/gossip-forward-scheduler.js';

// Criteria: docs/gossip-forward-scheduler-authorizer.md (pre-registered).
const id = c => c.repeat(64);
const ORIGIN = id('a'), SENDER = id('b'), GOOD = id('c'), BAD = id('d');
const event = (originId = ORIGIN) =>
  ({ originId, createdAt: 1_000_000, ttlMs: 60_000 });
const zeroRate = { bytesPerSecond: 0, burstBytes: 0,
  perOriginBytesPerSecond: 0, perSenderBytesPerSecond: 0,
  perPeerBytesPerSecond: 0, now: () => 1_000_000 };
const rich = { bytesPerSecond: 1_000_000, burstBytes: 1_000_000,
  perOriginBytesPerSecond: 1_000_000, perSenderBytesPerSecond: 1_000_000,
  perPeerBytesPerSecond: 1_000_000, now: () => 1_000_000 };

test('not-admitted origin/sender: no queue slot; admitted behind still queues', () => {
  const admitted = new Set([ORIGIN, SENDER, GOOD]);
  const s = new GossipForwardScheduler({ ...zeroRate, maxQueuedJobs: 1,
    authorizePeer: n => admitted.has(n) });
  const sent = [];
  const deliver = n => { sent.push(n); return true; };
  assert.equal(s.enqueue({ event: event(BAD), senderId: SENDER,
    destinations: [GOOD], bytes: 600, deliver }), 0);
  assert.equal(s.enqueue({ event: event(), senderId: BAD,
    destinations: [GOOD], bytes: 600, deliver }), 0);
  assert.equal(s.pendingJobs, 0);
  assert.equal(s.snapshot().droppedNotAdmitted, 2);
  assert.equal(s.origins.size, 0);
  s.enqueue({ event: event(), senderId: SENDER,
    destinations: [GOOD], bytes: 600, deliver });
  assert.equal(s.pendingJobs, 1);
  assert.deepEqual(sent, []);
});

test('not-admitted destination: no copy, no peer bucket; admitted served', () => {
  const s = new GossipForwardScheduler({ ...rich,
    authorizePeer: n => n !== BAD });
  const sent = [];
  assert.equal(s.enqueue({ event: event(), senderId: SENDER,
    destinations: [BAD, GOOD], bytes: 600,
    deliver: n => { sent.push(n); return true; } }), 1);
  assert.deepEqual(sent, [GOOD]);
  assert.equal(s.peers.has(BAD), false);
  assert.equal(s.snapshot().droppedNotAdmitted, 1);
  assert.equal(s.pendingJobs, 0);
});

test('revokePeer mid-queue purges destination and origin jobs', () => {
  let now = 1_000_000;
  const s = new GossipForwardScheduler({ bytesPerSecond: 6000,
    burstBytes: 0, perOriginBytesPerSecond: 6000,
    perSenderBytesPerSecond: 6000, perPeerBytesPerSecond: 6000,
    now: () => now, authorizePeer: () => true });
  const sent = [];
  const deliver = n => { sent.push(n); return true; };
  s.enqueue({ event: event(), senderId: SENDER,
    destinations: [GOOD], bytes: 600, deliver });
  assert.equal(s.pendingJobs, 1);
  s.revokePeer(GOOD); // tombstone wins over authorizer true
  assert.equal(s.pendingJobs, 0);
  now += 10_000;
  assert.equal(s.drain(), 0);
  assert.deepEqual(sent, []);
  // Origin revocation purges the whole queued job; later jobs refused.
  s.enqueue({ event: event(), senderId: SENDER,
    destinations: [BAD], bytes: 600, deliver });
  s.revokePeer(ORIGIN);
  assert.equal(s.pendingJobs, 0);
  now += 10_000;
  assert.equal(s.drain(), 0);
  assert.equal(s.enqueue({ event: event(), senderId: SENDER,
    destinations: [BAD], bytes: 600, deliver }), 0);
  assert.deepEqual(sent, []);
});

test('authorizer flip while queued: drain delivers nothing, slot freed', () => {
  let now = 1_000_000, allowed = true;
  const s = new GossipForwardScheduler({ bytesPerSecond: 6000,
    burstBytes: 0, perOriginBytesPerSecond: 6000,
    perSenderBytesPerSecond: 6000, perPeerBytesPerSecond: 6000,
    now: () => now, authorizePeer: () => allowed });
  const sent = [];
  s.enqueue({ event: event(), senderId: SENDER,
    destinations: [GOOD], bytes: 600,
    deliver: n => { sent.push(n); return true; } });
  assert.equal(s.pendingJobs, 1);
  allowed = false;
  now += 10_000;
  assert.equal(s.drain(), 0);
  assert.equal(s.pendingJobs, 0);
  assert.deepEqual(sent, []);
  assert.equal(s.snapshot().droppedNotAdmitted, 1);
});

test('fail-closed authorizer; non-function throws; default unchanged', () => {
  for (const authorizePeer of [() => { throw new Error('x'); },
      () => 'yes', () => Promise.resolve(true), () => false]) {
    const s = new GossipForwardScheduler({ ...rich, authorizePeer });
    const sent = [];
    assert.equal(s.enqueue({ event: event(), senderId: SENDER,
      destinations: [GOOD], bytes: 600,
      deliver: n => { sent.push(n); return true; } }), 0);
    assert.equal(s.pendingJobs, 0);
    assert.deepEqual(sent, []);
  }
  assert.throws(() => new GossipForwardScheduler({ authorizePeer: 1 }),
    TypeError);
  assert.throws(() => new GossipForwardScheduler({}).revokePeer('nope'),
    TypeError);
  const plain = new GossipForwardScheduler(rich);
  const sent = [];
  assert.equal(plain.enqueue({ event: event(), senderId: SENDER,
    destinations: [GOOD], bytes: 600,
    deliver: n => { sent.push(n); return true; } }), 1);
  assert.deepEqual(sent, [GOOD]);
});
