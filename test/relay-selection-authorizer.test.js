import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';
import { relayFailover, selectRelays } from '../src/relay-selection.js';

// Gates: docs/relay-selection-authorizer.md. Loopback/unit only.
const ann = (id, port = 9000, host = '45.33.10.1') =>
  createPeerAnnouncement({ identity: id, host, port });
const cand = (id, host, extra = {}) => ({ announcement: ann(id, 9000, host), ...extra });

test('selectRelays authorizeRelay: not-admitted pre-cap, fail-closed', () => {
  const intro = createNodeIdentity().nodeId;
  const bad = createNodeIdentity(); const good = createNodeIdentity();
  const admitted = new Set([good.nodeId]);
  const sel = selectRelays(
    [cand(bad, '45.33.10.1', { introducedBy: intro }),
     cand(good, '45.33.10.2', { introducedBy: intro })],
    { limit: 1, maxPerSubnet: 1, maxPerIntroducer: 1, minDistinctSubnets: 1,
      seed: 'auth-seed-123', authorizeRelay: id => admitted.has(id) });
  assert.deepEqual(sel.selected.map(s => s.announcement.nodeId), [good.nodeId]);
  assert.ok(sel.rejected.some(r => r.nodeId === bad.nodeId && r.reason === 'not-admitted'));
  assert.equal(sel.distinctSubnets, 1);
  for (const authorizeRelay of [() => 1, () => Promise.resolve(true),
    () => { throw new Error('down'); }]) {
    const s = selectRelays([cand(good, '45.33.10.2')],
      { seed: 'auth-seed-123', authorizeRelay });
    assert.equal(s.selected.length, 0);
    assert.equal(s.rejected[0].reason, 'not-admitted');
  }
  assert.throws(() => selectRelays([], { authorizeRelay: true }), TypeError);
  // No authorizer: unchanged.
  assert.equal(selectRelays([cand(bad, '45.33.10.1')],
    { seed: 'auth-seed-123' }).selected.length, 1);
});

test('relayFailover authorizeRelay: revoked after selection never attempted', async () => {
  const a = createNodeIdentity(); const b = createNodeIdentity();
  const admitted = new Set([a.nodeId, b.nodeId]);
  const sel = selectRelays([cand(a, '45.33.10.1'), cand(b, '91.198.5.1')],
    { limit: 2, seed: 'auth-seed-123', authorizeRelay: id => admitted.has(id) });
  assert.equal(sel.selected.length, 2);
  admitted.delete(sel.selected[0].announcement.nodeId); // revoke post-selection
  const tried = [];
  const out = await relayFailover(sel, {
    authorizeRelay: id => admitted.has(id),
    attempt: async c => { tried.push(c.announcement.nodeId); return { ok: true }; } });
  assert.equal(out.ok, true);
  assert.deepEqual(tried, [sel.selected[1].announcement.nodeId]);
  assert.equal(out.attempts[0].reason, 'not-admitted');
  admitted.clear();
  const none = await relayFailover(sel, {
    authorizeRelay: id => admitted.has(id),
    attempt: async () => { throw new Error('must not be called'); } });
  assert.equal(none.ok, false);
  assert.ok(none.attempts.every(x => x.reason === 'not-admitted'));
  await assert.rejects(relayFailover(sel,
    { authorizeRelay: true, attempt: async () => ({ ok: true }) }), TypeError);
});

test('registerWithRelay/Pool authorizeRelay: refused pre-dial, admitted ok', async t => {
  const idR = createNodeIdentity();
  const relay = createBootstrapNode({ identity: idR,
    bookOptions: { allowPrivateAddresses: true },
    relayOptions: { serve: true } });
  const addr = await relay.listen(); t.after(() => relay.close());
  const relayAnn = ann(idR, addr.port, '127.0.0.1');
  const client = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true }, relayOptions: {} });
  t.after(() => client.close());

  const refused = await client.registerWithRelay(relayAnn,
    { authorizeRelay: () => false, timeoutMs: 1000 });
  assert.deepEqual({ ok: refused.ok, reason: refused.reason },
    { ok: false, reason: 'not-admitted' });
  assert.equal(refused.reachability, 'private-endpoint'); // never dialed
  const pooled = await client.registerWithRelayPool(
    [{ announcement: relayAnn }],
    { authorizeRelay: () => false, timeoutMs: 1000, minDistinctSubnets: 1 });
  assert.equal(pooled.ok, false);
  assert.equal(relay.relayStats().registrations ?? 0, 0);

  const sess = await client.registerWithRelay(relayAnn,
    { authorizeRelay: id => id === idR.nodeId, timeoutMs: 2000 });
  assert.equal(sess.ok, true); t.after(() => sess.close());
});
