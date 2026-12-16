import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/relay-admission-recheck.md. Loopback only.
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

test('relay recheck: controller revocation stops live sender without renewal', async t => {
  const admitted = new Set();
  const { relay, attempt } = await setup(t, { serve: true,
    authorizeRegistration: id => admitted.has(id) });
  const idA = createNodeIdentity(); const idB = createNodeIdentity();
  admitted.add(idA.nodeId); admitted.add(idB.nodeId);
  const a = await attempt(idA); const b = await attempt(idB);
  assert.equal((await plain(a.sess, idB.nodeId)).ok, true);
  const forwarded = relay.relayStats().forwarded;

  // Revoke in the authorizer only: no revokeRelayRegistration, no renewal.
  admitted.delete(idA.nodeId);
  assert.deepEqual(await plain(a.sess, idB.nodeId),
    { ok: false, reason: 'not-admitted' });
  assert.equal(relay.relayStats().forwarded, forwarded);
  assert.equal(relay.relayStats().registrations, 1); // A dropped, B stays
  assert.deepEqual(await plain(b.sess, idA.nodeId),
    { ok: false, reason: 'not-registered' });

  // Revoked destination: dropped on send, key not served on lookup.
  admitted.add(idA.nodeId);
  const a2 = await attempt(idA);
  assert.equal(a2.sess.ok, true);
  admitted.delete(idB.nodeId);
  assert.deepEqual(await plain(a2.sess, idB.nodeId),
    { ok: false, reason: 'not-registered' });
  assert.equal(relay.relayStats().registrations, 1); // B dropped, A stays
  const enc = await a2.sess.send(idB.nodeId, { type: 'PING' });
  assert.equal(enc.ok, false);
  assert.equal(enc.reason, 'not-registered');
});

test('relay recheck: authorizer throw on send fails closed and drops sender', async t => {
  let down = false;
  const { relay, attempt } = await setup(t, { serve: true,
    authorizeRegistration: () => {
      if (down) throw new Error('backend down');
      return true;
    } });
  const idA = createNodeIdentity(); const idB = createNodeIdentity();
  const a = await attempt(idA); const b = await attempt(idB);
  assert.equal((await plain(a.sess, idB.nodeId)).ok, true);
  down = true;
  assert.deepEqual(await plain(a.sess, idB.nodeId),
    { ok: false, reason: 'not-admitted' });
  assert.equal(relay.relayStats().registrations, 1);
  assert.ok(relay.relayStats().notAdmitted >= 1);
});

test('relay recheck: revocation during pending authorizer wins', async t => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const { relay, attempt } = await setup(t, { serve: true,
    authorizeRegistration: async () => { await gate; return true; } });
  const idA = createNodeIdentity();
  const pending = attempt(idA);
  await new Promise(resolve => setTimeout(resolve, 100));
  relay.revokeRelayRegistration(idA.nodeId);
  release();
  const a = await pending;
  assert.deepEqual({ ok: a.sess.ok, reason: a.sess.reason },
    { ok: false, reason: 'not-admitted' });
  assert.equal(relay.relayStats().registrations, 0);
});
