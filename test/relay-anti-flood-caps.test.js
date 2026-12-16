import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/relay-anti-flood-caps.md. Loopback only.
const ann = (identity, port) =>
  createPeerAnnouncement({ identity, host: '127.0.0.1', port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });

async function setup(t, relayOptions) {
  const idR = createNodeIdentity();
  const relay = node(idR, { relayOptions });
  const addr = await relay.listen();
  t.after(() => relay.close());
  const join = async (onRelayMessage = () => {}) => {
    const identity = createNodeIdentity();
    const n = node(identity, { relayOptions: {}, onRelayMessage });
    t.after(() => n.close());
    const sess = await n.registerWithRelay(ann(idR, addr.port),
      { timeoutMs: 2000, keepalive: false });
    assert.equal(sess.ok, true);
    t.after(() => sess.close());
    return { identity, node: n, sess };
  };
  return { relay, relayAnn: ann(idR, addr.port), join };
}
const plain = (sess, to) => sess.send(to, { type: 'PING' }, { encrypt: false });

test('relay caps: per-destination inbound cap binds many in-budget senders', async t => {
  const { relay, join } = await setup(t,
    { serve: true, maxInboundMessagesPerMinute: 2 });
  const [a, b, c, d, e] = [await join(), await join(), await join(),
    await join(), await join()];
  assert.equal((await plain(a.sess, c.identity.nodeId)).ok, true);
  assert.equal((await plain(b.sess, c.identity.nodeId)).ok, true);
  // D is inside its own sender budget; C's inbound cap refuses it.
  assert.deepEqual(await plain(d.sess, c.identity.nodeId),
    { ok: false, reason: 'rate-limited' });
  // Not a global lockout: another destination still receives.
  assert.equal((await plain(d.sess, e.identity.nodeId)).ok, true);
  assert.ok(relay.relayStats().rateLimited >= 1);
});

test('relay caps: global cap binds aggregate egress; byte cap binds inbound', async t => {
  const g = await setup(t, { serve: true, maxGlobalMessagesPerMinute: 2 });
  const [a, c, e] = [await g.join(), await g.join(), await g.join()];
  assert.equal((await plain(a.sess, c.identity.nodeId)).ok, true);
  assert.equal((await plain(a.sess, e.identity.nodeId)).ok, true);
  assert.deepEqual(await plain(c.sess, e.identity.nodeId),
    { ok: false, reason: 'rate-limited' });

  const b = await setup(t, { serve: true, maxInboundBytesPerMinute: 1024 });
  const [x, y] = [await b.join(), await b.join()];
  const big = { type: 'CHUNK_DATA', data: 'A'.repeat(2000) };
  assert.deepEqual(await x.sess.send(y.identity.nodeId, big, { encrypt: false }),
    { ok: false, reason: 'rate-limited' });
});

test('relay caps: send + key budgets survive re-registration in-window', async t => {
  const { relayAnn, join } = await setup(t,
    { serve: true, maxMessagesPerMinute: 1 });
  const a = await join(); const c = await join();
  assert.equal((await plain(a.sess, c.identity.nodeId)).ok, true);
  assert.deepEqual(await plain(a.sess, c.identity.nodeId),
    { ok: false, reason: 'rate-limited' });
  // Fresh socket + re-registration must not reset the budget.
  a.sess.close();
  const sess2 = await a.node.registerWithRelay(relayAnn,
    { timeoutMs: 2000, keepalive: false });
  assert.equal(sess2.ok, true); t.after(() => sess2.close());
  assert.deepEqual(await plain(sess2, c.identity.nodeId),
    { ok: false, reason: 'rate-limited' });
  // Renewal (keepalive path) likewise keeps the exhausted budget.
  assert.equal((await sess2.renew()).ok, true);
  assert.deepEqual(await plain(sess2, c.identity.nodeId),
    { ok: false, reason: 'rate-limited' });

  // Key-query budget: one encrypted send spends it; a new session's
  // lookup is refused and the send fails closed (no plaintext).
  const k = await setup(t, { serve: true, maxMessagesPerMinute: 1 });
  const ka = await k.join(); const kc = await k.join();
  assert.equal((await ka.sess.send(kc.identity.nodeId, { type: 'PING' })).ok, true);
  ka.sess.close();
  const ks2 = await ka.node.registerWithRelay(k.relayAnn,
    { timeoutMs: 2000, keepalive: false });
  assert.equal(ks2.ok, true); t.after(() => ks2.close());
  assert.deepEqual(await ks2.send(kc.identity.nodeId, { type: 'PING' }),
    { ok: false, reason: 'rate-limited' });
});
