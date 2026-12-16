import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createRelayAnnouncement } from '../src/relay-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/relay-discovery-recheck.md (pre-registered). Loopback only.
const ann = (id, port) =>
  createPeerAnnouncement({ identity: id, host: '127.0.0.1', port });

// Bootstrap B whose RelayBook already holds relay R's signed ann.
async function setup(t, aExtra = {}) {
  const [idB, idR] = [createNodeIdentity(), createNodeIdentity()];
  const nodeB = createBootstrapNode({ identity: idB,
    bookOptions: { allowPrivateAddresses: true },
    relayDiscoveryOptions: {} });
  t.after(() => nodeB.close());
  assert.equal(nodeB.relayBook.add(createRelayAnnouncement(
    { identity: idR, announcement: ann(idR, 7443) }),
    { source: 'bootstrap' }).accepted, true);
  const addrB = await nodeB.listen();
  const nodeA = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true },
    relayDiscoveryOptions: {}, ...aExtra });
  t.after(() => nodeA.close());
  return { idB, idR, nodeA, seed: ann(idB, addrB.port) };
}

test('relay discovery re-check: admitted introducer relay is learned', async t => {
  const { idR, nodeA, seed } = await setup(t);
  const joined = await nodeA.join([seed], { timeoutMs: 2000 });
  assert.equal(joined.ok, true);
  assert.equal(joined.relaysLearned, 1);
  assert.equal(joined.relayReason, null);
  assert.notEqual(nodeA.relayBook.get(idR.nodeId), null);
});

test('relay discovery re-check: withdrawal in flight books no relay', async t => {
  const { idR, nodeA, seed } = await setup(t);
  // Seed checks: pre-seed, post-connect, exchange response,
  // pre-relay-discovery admit; the response re-check refuses.
  let checks = 0;
  const joined = await nodeA.join([seed],
    { timeoutMs: 2000, authorizePeer: () => ++checks <= 4 });
  assert.equal(joined.ok, true, 'relay failure never fails the join');
  assert.equal(joined.relaysLearned, 0);
  assert.equal(joined.relayReason, 'not-admitted');
  assert.equal(nodeA.relayBook.size, 0);
  assert.equal(nodeA.relayBook.get(idR.nodeId), null);
});

test('relay discovery re-check: tombstone in flight wins over authorizer', async t => {
  const { idB, nodeA, seed } = await setup(t);
  let checks = 0;
  const joined = await nodeA.join([seed], { timeoutMs: 2000,
    authorizePeer: () => { // tombstone lands at pre-relay check
      if (++checks === 4) nodeA.book.revokePeer(idB.nodeId);
      return true;
    } });
  assert.equal(joined.ok, true);
  assert.equal(joined.relaysLearned, 0);
  assert.equal(joined.relayReason, 'not-admitted');
  assert.equal(nodeA.relayBook.size, 0);
});

test('relay discovery re-check: RelayBook authorizer refuses relay at booking', async t => {
  const { nodeA, seed } = await setup(t,
    { relayDiscoveryOptions: { authorizeRelay: () => false } });
  const joined = await nodeA.join([seed], { timeoutMs: 2000 });
  assert.equal(joined.ok, true);
  assert.equal(joined.relaysOffered, 1);
  assert.equal(joined.relaysLearned, 0);
  assert.equal(nodeA.relayBook.size, 0);
});
