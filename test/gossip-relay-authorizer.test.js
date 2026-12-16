import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { GossipRelay } from '../src/gossip-relay.js';

const chunk = 'b'.repeat(64);
const source = () => new GossipRelay({ now: () => 1000 });

test('not-admitted origin refused pre-slot: nothing recorded, no forward, no capacity consumed', () => {
  const bad = createNodeIdentity(); const good = createNodeIdentity();
  const badEvent = source().create({ identity: bad, type: 'chunk-available', chunkId: chunk });
  const goodEvent = source().create({ identity: good, type: 'chunk-available', chunkId: chunk });
  const relay = new GossipRelay({ maxEvents: 1, now: () => 1000,
    authorizeOrigin: id => id === good.nodeId });
  const refused = relay.accept(badEvent);
  assert.equal(refused.accepted, false);
  assert.equal(refused.reason, 'not-admitted');
  assert.equal(refused.forward, undefined);
  assert.deepEqual(relay.snapshot(), []);
  assert.deepEqual(relay.transitionSnapshot(), []);
  assert.equal(relay.accept(goodEvent).accepted, true, 'capacity untouched by refusal');
});

test('peer-* subject not admitted refused even from admitted origin', () => {
  const good = createNodeIdentity(); const revoked = createNodeIdentity();
  const event = source().create({ identity: good, type: 'peer-seen', peerId: revoked.nodeId });
  const relay = new GossipRelay({ now: () => 1000, authorizeOrigin: id => id === good.nodeId });
  assert.equal(relay.accept(event).reason, 'not-admitted');
  assert.deepEqual(relay.transitionSnapshot(), []);
});

test('revokeOrigin tombstone wins over authorizer, purges transitions, refuses later events', () => {
  const origin = createNodeIdentity();
  const relay = new GossipRelay({ now: () => 1000, authorizeOrigin: () => true });
  const first = source().create({ identity: origin, type: 'chunk-available', chunkId: chunk });
  assert.equal(relay.accept(first).accepted, true);
  assert.equal(relay.transitionSnapshot().length, 1);
  relay.revokeOrigin(origin.nodeId);
  assert.deepEqual(relay.transitionSnapshot(), []);
  const later = new GossipRelay({ now: () => 2000 })
    .create({ identity: origin, type: 'chunk-unavailable', chunkId: chunk });
  const at2000 = new GossipRelay({ now: () => 2000, authorizeOrigin: () => true });
  at2000.revokeOrigin(origin.nodeId);
  assert.equal(at2000.accept(later).reason, 'not-admitted');
  assert.throws(() => relay.revokeOrigin('nope'), TypeError);
});

test('authorizer verdict flipping to false hides recorded transitions and refuses new events', () => {
  const origin = createNodeIdentity(); let admitted = true;
  const relay = new GossipRelay({ now: () => 1000, authorizeOrigin: () => admitted });
  const event = source().create({ identity: origin, type: 'chunk-available', chunkId: chunk });
  assert.equal(relay.accept(event).accepted, true);
  admitted = false;
  assert.deepEqual(relay.transitionSnapshot(), []);
  const later = new GossipRelay({ now: () => 2000 })
    .create({ identity: origin, type: 'chunk-unavailable', chunkId: chunk });
  assert.equal(relay.accept(later).reason, 'not-admitted');
});

test('fail-closed authorizer admits nobody; non-function throws; no-authorizer unchanged', () => {
  const origin = createNodeIdentity();
  const event = source().create({ identity: origin, type: 'chunk-available', chunkId: chunk });
  for (const authorizeOrigin of [() => { throw new Error('down'); }, () => 1, async () => true]) {
    const relay = new GossipRelay({ now: () => 1000, authorizeOrigin });
    assert.equal(relay.accept(event).reason, 'not-admitted');
    assert.deepEqual(relay.snapshot(), []);
  }
  assert.throws(() => new GossipRelay({ authorizeOrigin: 'yes' }), TypeError);
  assert.equal(new GossipRelay({ now: () => 1000 }).accept(event).accepted, true);
});
