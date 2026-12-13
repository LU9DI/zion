import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { GossipRelay } from '../src/gossip-relay.js';

const chunk = 'b'.repeat(64);

test('gossip verifies origin signature, deduplicates and decrements hop count without invalidating signature', () => {
  let now = 1000;
  const identity = createNodeIdentity();
  const source = new GossipRelay({ now: () => now });
  const event = source.create({ identity, type: 'chunk-available', chunkId: chunk, ttlMs: 5000, hopsRemaining: 3 });
  const relay = new GossipRelay({ now: () => now });
  const accepted = relay.accept(event);
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.forward.hopsRemaining, 2);
  const downstream = new GossipRelay({ now: () => now });
  const forwarded = downstream.accept(accepted.forward);
  assert.equal(forwarded.accepted, true, 'origin signature remains valid when hop budget changes');
  assert.equal(forwarded.forward.hopsRemaining, 1);
  assert.equal(relay.accept(event).reason, 'duplicate');
  now += 6000;
  assert.equal(relay.accept(event).reason, 'expired-event');
});

test('gossip rejects payload tampering, origin substitution and invalid hop metadata', () => {
  const identity = createNodeIdentity();
  const otherIdentity = createNodeIdentity();
  const source = new GossipRelay({ now: () => 1000 });
  const event = source.create({ identity, type: 'chunk-available', chunkId: chunk });
  const relay = new GossipRelay({ now: () => 1000 });
  assert.equal(relay.accept({ ...event, chunkId: 'c'.repeat(64) }).reason, 'invalid-event');
  assert.equal(relay.accept({ ...event, originId: otherIdentity.nodeId }).reason, 'invalid-event');
  assert.equal(relay.accept({ ...event, hopsRemaining: 99 }).reason, 'invalid-event');
  assert.equal(relay.accept({ ...event, unknown: true }).reason, 'invalid-event');
  const hidden = { ...event };
  Object.defineProperty(hidden, 'unknown', { value: true, enumerable: false });
  assert.equal(relay.accept(hidden).reason, 'invalid-event');
  const symbol = { ...event, [Symbol('unknown')]: true };
  assert.equal(relay.accept(symbol).reason, 'invalid-event');
  assert.equal(relay.accept({ ...event, originSignature: Buffer.from('forged').toString('base64') }).reason, 'invalid-event');
});

test('gossip fails closed on malformed fields and bounded-cache overflow', () => {
  const identity = createNodeIdentity();
  const source = new GossipRelay({ now: () => 1000 });
  const first = source.create({ identity, type: 'peer-seen' });
  const other = new GossipRelay({ maxEvents: 1, now: () => 1000 });
  assert.equal(other.accept(first).accepted, true);
  assert.equal(other.accept(first).reason, 'duplicate');
  const second = new GossipRelay({ now: () => 1001 }).create({ identity, type: 'peer-expired', peerId: 'c'.repeat(64) });
  assert.equal(other.accept(second).reason, 'capacity');
});

test('gossip rejects invalid identity and malformed event creation arguments', () => {
  const relay = new GossipRelay({ now: () => 1000 });
  assert.throws(() => relay.create({ originId: 'a'.repeat(64), type: 'peer-seen' }), /Unknown gossip create option/);
  assert.throws(() => relay.create({ identity: createNodeIdentity(), type: 'not-allowed' }), /Unsupported/);
  assert.throws(() => relay.create({ identity: createNodeIdentity(), type: 'peer-seen', hopsRemaining: 99 }), /TTL or hop/);
});

test('gossip refuses extra presented option fields', () => {
  const hidden = { now: () => 1000 };
  Object.defineProperty(hidden, 'bogus', { value: 1, enumerable: false });
  for (const options of [{ bogus: 1 }, hidden, { [Symbol('bogus')]: 1 }]) {
    assert.throws(() => new GossipRelay(options), /Unknown gossip relay option/);
  }
  const relay = new GossipRelay({ now: () => 1000 });
  const identity = createNodeIdentity();
  const hiddenArgs = { identity, type: 'peer-seen' };
  Object.defineProperty(hiddenArgs, 'bogus', { value: 1, enumerable: false });
  for (const args of [{ identity, type: 'peer-seen', bogus: 1 }, hiddenArgs,
      { identity, type: 'peer-seen', [Symbol('bogus')]: 1 }]) {
    assert.throws(() => relay.create(args), /Unknown gossip create option/);
  }
});
