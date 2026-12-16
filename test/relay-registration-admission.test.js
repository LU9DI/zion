import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';
import { PeerAdmissionController } from '../src/peer-admission-controller.js';

// Gate: docs/relay-registration-admission.md. Loopback only.
const ann = (identity, port) =>
  createPeerAnnouncement({ identity, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });

async function setup(t, relayOptions) {
  const idR = createNodeIdentity();
  const relay = node(idR, { relayOptions });
  const addr = await relay.listen();
  t.after(() => relay.close());
  const attempt = async (identity = createNodeIdentity()) => {
    const n = node(identity, { relayOptions: {} });
    t.after(() => n.close());
    const sess = await n.registerWithRelay(ann(idR, addr.port),
      { timeoutMs: 2000, keepalive: false });
    if (sess.ok) t.after(() => sess.close());
    return { identity, node: n, sess };
  };
  return { relay, attempt };
}
const plain = (sess, to) => sess.send(to, { type: 'PING' }, { encrypt: false });

test('relay admission: Sybil flood cannot fill slots ahead of admitted peers', async t => {
  const admitted = new Set();
  const { relay, attempt } = await setup(t, { serve: true,
    maxRegistrations: 2,
    authorizeRegistration: async id => admitted.has(id) });
  // Five fresh identities first: all refused, no slot/budget consumed.
  for (let i = 0; i < 5; i++) {
    const sybil = await attempt();
    assert.deepEqual({ ok: sybil.sess.ok, reason: sybil.sess.reason },
      { ok: false, reason: 'not-admitted' });
  }
  assert.equal(relay.relayStats().registrations, 0);
  const idA = createNodeIdentity(); const idB = createNodeIdentity();
  admitted.add(idA.nodeId); admitted.add(idB.nodeId);
  const a = await attempt(idA); const b = await attempt(idB);
  assert.equal(a.sess.ok, true); assert.equal(b.sess.ok, true);
  assert.equal((await plain(a.sess, idB.nodeId)).ok, true);
  assert.ok(relay.relayStats().notAdmitted >= 5);
});

test('relay admission: throw / non-true authorizer fails closed; controller wiring', async t => {
  const bad = await setup(t, { serve: true,
    authorizeRegistration: () => { throw new Error('backend down'); } });
  assert.equal((await bad.attempt()).sess.reason, 'not-admitted');
  const truthy = await setup(t, { serve: true,
    authorizeRegistration: () => 'yes' });
  assert.equal((await truthy.attempt()).sess.reason, 'not-admitted');

  const idA = createNodeIdentity(); const issuer = createNodeIdentity();
  const controller = new PeerAdmissionController({
    trustedIssuerNodeIds: [issuer.nodeId], threshold: 1,
    capacityProvider: () => ({ activePeers: 0, storageHeadroomRatio: 1 }),
    stateStore: { load: () => ({ version: 1, consumed: [],
      admissions: [{ subjectNodeId: idA.nodeId,
        issuerNodeIds: [issuer.nodeId] }] }), save: () => {} } });
  const wired = await setup(t, { serve: true,
    authorizeRegistration: id => controller.isAdmitted(id) });
  assert.equal((await wired.attempt(idA)).sess.ok, true);
  assert.equal((await wired.attempt()).sess.reason, 'not-admitted');
});

test('relay admission: revocation and refused renewal drop live registration', async t => {
  const admitted = new Set();
  const { relay, attempt } = await setup(t, { serve: true,
    authorizeRegistration: id => admitted.has(id) });
  const idA = createNodeIdentity(); const idB = createNodeIdentity();
  admitted.add(idA.nodeId); admitted.add(idB.nodeId);
  const a = await attempt(idA); const b = await attempt(idB);
  assert.equal((await plain(a.sess, idB.nodeId)).ok, true);

  // Operator revocation: immediate, not at lease expiry.
  admitted.delete(idB.nodeId);
  assert.equal(relay.revokeRelayRegistration(idB.nodeId), true);
  assert.deepEqual(await plain(a.sess, idB.nodeId),
    { ok: false, reason: 'not-registered' });
  assert.deepEqual(await plain(b.sess, idA.nodeId),
    { ok: false, reason: 'sender-not-registered' });
  assert.equal((await attempt(idB)).sess.reason, 'not-admitted');

  // Tombstone wins even once the authorizer admits again
  // (docs/relay-tombstone-register-failover.md).
  admitted.add(idB.nodeId);
  assert.equal((await attempt(idB)).sess.reason, 'not-admitted');

  // Refused renewal drops the existing registration too.
  const idC = createNodeIdentity(); admitted.add(idC.nodeId);
  assert.equal((await attempt(idC)).sess.ok, true);
  admitted.delete(idC.nodeId);
  assert.equal((await attempt(idC)).sess.reason, 'not-admitted');
  assert.deepEqual(await plain(a.sess, idC.nodeId),
    { ok: false, reason: 'not-registered' });
  // A itself is unaffected throughout.
  assert.equal(relay.relayStats().registrations, 1);
});
