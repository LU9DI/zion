import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';
import { relayFailover, selectRelays } from '../src/relay-selection.js';

// Gates: docs/relay-tombstone-register-failover.md. Loopback/unit only.
const ann = (id, port = 9000, host = '45.33.10.1') =>
  createPeerAnnouncement({ identity: id, host, port });
const cand = (id, host, extra = {}) => ({ announcement: ann(id, 9000, host), ...extra });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });

test('tombstone register: revoke blocks re-register, no/admitting authorizer', async t => {
  for (const authorizeRegistration of [undefined, () => true]) {
    const idR = createNodeIdentity();
    const relay = node(idR, { relayOptions: { serve: true,
      ...(authorizeRegistration ? { authorizeRegistration } : {}) } });
    const addr = await relay.listen(); t.after(() => relay.close());
    const attempt = async identity => {
      const n = node(identity, { relayOptions: {} }); t.after(() => n.close());
      const sess = await n.registerWithRelay(ann(idR, addr.port, '127.0.0.1'),
        { timeoutMs: 2000, keepalive: false });
      if (sess.ok) t.after(() => sess.close());
      return sess;
    };
    const idA = createNodeIdentity(); const idB = createNodeIdentity();
    const a = await attempt(idA); const b = await attempt(idB);
    assert.equal(a.ok && b.ok, true);
    assert.equal((await a.send(idB.nodeId, { type: 'PING' }, { encrypt: false })).ok, true);
    relay.revokeRelayRegistration(idB.nodeId);
    assert.deepEqual(await a.send(idB.nodeId, { type: 'PING' }, { encrypt: false }),
      { ok: false, reason: 'not-registered' });
    assert.deepEqual(await b.send(idA.nodeId, { type: 'PING' }, { encrypt: false }),
      { ok: false, reason: 'sender-not-registered' });
    // Tombstone: fresh socket, authorizer absent/admitting — still refused.
    assert.equal((await attempt(idB)).reason, 'not-admitted');
    assert.equal(relay.relayStats().registrations, 1); // A unaffected
    // Revoking a never-registered identity also tombstones it.
    const idC = createNodeIdentity();
    relay.revokeRelayRegistration(idC.nodeId);
    assert.equal((await attempt(idC)).reason, 'not-admitted');
  }
});

test('tombstone selectRelays: pre-cap, wins over authorizer, malformed throws', () => {
  const intro = createNodeIdentity().nodeId;
  const bad = createNodeIdentity(); const good = createNodeIdentity();
  for (const revokedNodeIds of [[bad.nodeId], new Set([bad.nodeId])]) {
    const sel = selectRelays(
      [cand(bad, '45.33.10.1', { introducedBy: intro }),
       cand(good, '45.33.10.2', { introducedBy: intro })],
      { limit: 1, maxPerSubnet: 1, maxPerIntroducer: 1, minDistinctSubnets: 1,
        seed: 'tomb-seed-123', authorizeRelay: () => true, revokedNodeIds });
    assert.deepEqual(sel.selected.map(s => s.announcement.nodeId), [good.nodeId]);
    assert.ok(sel.rejected.some(r => r.nodeId === bad.nodeId && r.reason === 'not-admitted'));
  }
  for (const revokedNodeIds of ['x', [42], new Set([42]),
    Array(4097).fill('a')]) {
    assert.throws(() => selectRelays([], { revokedNodeIds }), TypeError);
  }
  assert.equal(selectRelays([cand(bad, '45.33.10.1')],
    { seed: 'tomb-seed-123' }).selected.length, 1); // no tombstone: unchanged
});

test('tombstone failover: never attempted, live/in-flight tombstone discards', async () => {
  const a = createNodeIdentity(); const b = createNodeIdentity();
  const c = createNodeIdentity();
  const sel = selectRelays(
    [cand(a, '45.33.10.1'), cand(b, '91.198.5.1'), cand(c, '193.0.14.1')],
    { limit: 3, seed: 'tomb-seed-123' });
  const [first, second, third] = sel.selected.map(s => s.announcement.nodeId);
  // Tombstoned first + tombstone landing during second's attempt:
  // second's win is discarded, failover reaches third.
  const revoked = new Set([first]);
  const tried = [];
  const out = await relayFailover(sel, { revokedNodeIds: revoked,
    authorizeRelay: () => true,
    attempt: async candArg => {
      const id = candArg.announcement.nodeId; tried.push(id);
      if (id === second) revoked.add(second);
      return { ok: true };
    } });
  assert.equal(out.ok, true); assert.equal(out.relayNodeId, third);
  assert.deepEqual(tried, [second, third]);
  assert.deepEqual(out.attempts.map(x => x.reason),
    ['not-admitted', 'not-admitted', undefined]);
  // All tombstoned: zero attempts, honest failure.
  const none = await relayFailover(sel,
    { revokedNodeIds: [first, second, third],
      attempt: async () => { throw new Error('must not be called'); } });
  assert.equal(none.ok, false);
  assert.ok(none.attempts.every(x => x.reason === 'not-admitted'));
  await assert.rejects(relayFailover(sel,
    { revokedNodeIds: 'x', attempt: async () => ({ ok: true }) }), TypeError);
});

test('tombstone registerWithRelay/Pool: refused pre-dial', async t => {
  const idR = createNodeIdentity();
  const relay = node(idR, { relayOptions: { serve: true } });
  const addr = await relay.listen(); t.after(() => relay.close());
  const relayAnn = ann(idR, addr.port, '127.0.0.1');
  const client = node(createNodeIdentity(), { relayOptions: {} });
  t.after(() => client.close());
  const refused = await client.registerWithRelay(relayAnn,
    { revokedNodeIds: new Set([idR.nodeId]), authorizeRelay: () => true,
      timeoutMs: 1000 });
  assert.deepEqual({ ok: refused.ok, reason: refused.reason },
    { ok: false, reason: 'not-admitted' });
  assert.equal(refused.reachability, 'private-endpoint'); // never dialed
  const pooled = await client.registerWithRelayPool(
    [{ announcement: relayAnn }],
    { revokedNodeIds: [idR.nodeId], timeoutMs: 1000, minDistinctSubnets: 1 });
  assert.equal(pooled.ok, false);
  assert.equal(relay.relayStats().registrations, 0);
  await assert.rejects(client.registerWithRelay(relayAnn,
    { revokedNodeIds: [42] }), TypeError);
  const ok = await client.registerWithRelay(relayAnn,
    { timeoutMs: 2000, keepalive: false });
  assert.equal(ok.ok, true); t.after(() => ok.close());
});
