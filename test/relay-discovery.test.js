import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';
import { RelayBook, createRelayAnnouncement, handleRelayDiscoveryFrame,
  verifyRelayAnnouncement } from '../src/relay-discovery.js';

// Gates: docs/PEER_DISCOVERY.md ("Relay discovery"). Loopback only;
// proves nothing about a public relay network or Sybil cost.
const relayAnn = (identity, host = '45.10.0.1', port = 7000, extra = {}) =>
  createRelayAnnouncement({ identity,
    announcement: createPeerAnnouncement({ identity, host, port }), ...extra });
const waitFor = async (fn, ms = 2000) => {
  const start = Date.now();
  while (!fn()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise(r => setTimeout(r, 10));
  }
};

test('relay announcement: signed capability, tamper/forgery/expiry rejected', () => {
  const id = createNodeIdentity();
  const ann = relayAnn(id, '45.10.0.1', 7000, { requireE2E: true });
  assert.equal(verifyRelayAnnouncement(ann).ok, true);
  assert.equal(ann.relay.requireE2E, true);
  // Capability flip, endpoint retarget, expiry extension: signature dies.
  assert.equal(verifyRelayAnnouncement(
    { ...ann, relay: { serve: true, requireE2E: false } }).ok, false);
  assert.equal(verifyRelayAnnouncement({ ...ann,
    announcement: { ...ann.announcement, host: '45.10.9.9' } }).ok, false);
  assert.equal(verifyRelayAnnouncement(
    { ...ann, expiresAt: ann.expiresAt + 60_000 }).ok, false);
  // Another identity cannot announce someone else's endpoint as its relay.
  const other = createNodeIdentity();
  assert.throws(() => createRelayAnnouncement({ identity: other,
    announcement: ann.announcement }), TypeError);
  assert.equal(verifyRelayAnnouncement(
    { ...ann, nodeId: other.nodeId }).ok, false);
  // Expired and private-by-default.
  const past = Date.now() - 120_000;
  const stale = relayAnn(id, '45.10.0.1', 7000,
    { issuedAt: past, ttlMs: 60_000 });
  assert.equal(verifyRelayAnnouncement(stale).reason, 'expired-or-time-invalid');
  const priv = relayAnn(id, '127.0.0.1', 7000);
  assert.equal(verifyRelayAnnouncement(priv).reason, 'private-address');
  assert.equal(verifyRelayAnnouncement(priv,
    { allowPrivateAddresses: true }).ok, true);
});

test('RelayBook caps: subnet/introducer/total, rollback, self, no eviction', () => {
  const introducer = createNodeIdentity().nodeId;
  const book = new RelayBook({ maxRelays: 10, maxPerSubnet: 2, maxPerIntroducer: 3 });
  // Flood one /24 via one introducer: at most maxPerSubnet.
  let accepted = 0;
  for (let i = 0; i < 20; i++) {
    if (book.add(relayAnn(createNodeIdentity(), '45.20.0.1', 7000 + i),
      { introducedBy: introducer }).accepted) accepted++;
  }
  assert.equal(accepted, 2);
  assert.equal(book.stats.rejected['subnet-cap'], 18);
  // Distinct subnets via same introducer: at most maxPerIntroducer total.
  for (let i = 0; i < 20; i++) {
    if (book.add(relayAnn(createNodeIdentity(), `45.21.${i}.1`),
      { introducedBy: introducer }).accepted) accepted++;
  }
  assert.equal(accepted, 3);
  assert.ok(book.stats.rejected['introducer-cap'] >= 19);
  // Missing introducer, self, stale rollback, conflict.
  const id = createNodeIdentity();
  assert.equal(book.add(relayAnn(id, '45.22.0.1')).reason, 'missing-introducer');
  const selfBook = new RelayBook({ selfNodeId: id.nodeId });
  assert.equal(selfBook.add(relayAnn(id, '45.22.0.1'),
    { introducedBy: introducer }).reason, 'self');
  const now = Date.now();
  const fresh = relayAnn(id, '45.22.0.1', 7000, { issuedAt: now });
  assert.equal(selfBook.add(fresh, { source: 'direct' }).reason, 'self');
  const book2 = new RelayBook();
  assert.equal(book2.add(fresh, { source: 'direct' }).accepted, true);
  const older = relayAnn(id, '45.22.0.2', 7000, { issuedAt: now - 60_000 });
  assert.equal(book2.add(older, { source: 'direct' }).reason, 'stale-rollback');
  const conflict = relayAnn(id, '45.22.0.3', 7000, { issuedAt: now });
  assert.equal(book2.add(conflict, { source: 'direct' }).reason,
    'conflicting-announcement');
  assert.equal(book2.add(fresh, { source: 'direct' }).reason, 'duplicate');
  // Full book rejects newcomers, keeps known relays.
  const tiny = new RelayBook({ maxRelays: 1 });
  const keep = relayAnn(createNodeIdentity(), '45.23.0.1');
  tiny.add(keep, { source: 'bootstrap' });
  assert.equal(tiny.add(relayAnn(createNodeIdentity(), '45.24.0.1'),
    { source: 'bootstrap' }).reason, 'book-full');
  assert.equal(tiny.get(keep.nodeId).nodeId, keep.nodeId);
});

test('RelayBook feeds existing selection: caps, requireE2E filter, diversity', () => {
  const book = new RelayBook({ maxPerSubnet: 4, maxPerIntroducer: 32 });
  const introA = createNodeIdentity().nodeId;
  const introB = createNodeIdentity().nodeId;
  // Three relays share one subnet/introducer; one diverse requireE2E relay.
  for (let i = 0; i < 3; i++) {
    book.add(relayAnn(createNodeIdentity(), '45.30.0.1', 7000 + i),
      { introducedBy: introA });
  }
  const diverse = relayAnn(createNodeIdentity(), '45.31.0.1', 7000,
    { requireE2E: true });
  book.add(diverse, { introducedBy: introB });
  assert.equal(book.candidates().length, 4);
  assert.deepEqual(book.candidates({ requireE2E: true })
    .map(c => c.announcement.nodeId), [diverse.nodeId]);
  const sel = book.select({ limit: 4, seed: 'relay-discovery-test' });
  assert.equal(sel.selected.length, 2); // maxPerSubnet=1 in selection
  assert.equal(sel.distinctSubnets, 2);
  assert.equal(sel.diversityOk, true);
  assert.ok(sel.rejected.some(r => r.reason === 'subnet-cap'));
});

test('relay discovery frames: bounded, invalid never throws', () => {
  const book = new RelayBook();
  const introducer = createNodeIdentity().nodeId;
  const ann = relayAnn(createNodeIdentity(), '45.40.0.1');
  assert.deepEqual(handleRelayDiscoveryFrame(book,
    { type: 'RELAY_DISCOVERY_ANNOUNCE', relayAnn: ann },
    { introducedBy: introducer }),
    { ok: true, accepted: 1, reason: 'added' });
  const req = handleRelayDiscoveryFrame(book,
    { type: 'RELAY_DISCOVERY_REQUEST', requestId: 'a'.repeat(32), want: 8 },
    { introducedBy: introducer });
  assert.equal(req.response.relayAnns.length, 1);
  assert.equal(handleRelayDiscoveryFrame(book, null).ok, false);
  assert.equal(handleRelayDiscoveryFrame(book,
    { type: 'RELAY_DISCOVERY_RESPONSE', requestId: 'b'.repeat(32),
      relayAnns: Array(17).fill(ann) }, { introducedBy: introducer }).ok, false);
  assert.equal(handleRelayDiscoveryFrame(book,
    { type: 'RELAY_DISCOVERY_REQUEST', requestId: 'x', want: 99 }).ok, false);
});

test('E2E loopback: discover relay via bootstrap, select, sealed exchange', async t => {
  const node = (identity, extra = {}) => {
    const n = createBootstrapNode({ identity,
      bookOptions: { allowPrivateAddresses: true }, ...extra });
    t.after(() => n.close());
    return n;
  };
  // Bootstrap B: discovery on, does not serve relay.
  const idB = createNodeIdentity();
  const b = node(idB, { relayDiscoveryOptions: {} });
  const bAddr = await b.listen();
  const bAnn = createPeerAnnouncement(
    { identity: idB, host: '127.0.0.1', port: bAddr.port });
  // Relay R: serves (opt-in), sets its signed announcement after listen
  // (port known then), and announces itself to B by joining.
  const idR = createNodeIdentity();
  const relay = node(idR, { relayOptions: { serve: true },
    relayDiscoveryOptions: {} });
  const rAddr = await relay.listen();
  const rAnn = createPeerAnnouncement(
    { identity: idR, host: '127.0.0.1', port: rAddr.port });
  relay.setSelfRelayAnnouncement(createRelayAnnouncement(
    { identity: idR, announcement: rAnn, requireE2E: true }));
  const joinedR = await relay.join([bAnn], { timeoutMs: 2000 });
  assert.equal(joinedR.ok, true);
  await waitFor(() => b.relayBook.size === 1);
  assert.equal(b.relayBook.get(idR.nodeId).relay.requireE2E, true);
  // A and C know only B; both learn R through signed discovery.
  const [idA, idC] = [createNodeIdentity(), createNodeIdentity()];
  const inboxC = [];
  const a = node(idA, { relayOptions: {}, relayDiscoveryOptions: {} });
  const c = node(idC, { relayOptions: { requireE2E: true },
    relayDiscoveryOptions: {}, onRelayMessage: m => inboxC.push(m) });
  for (const n of [a, c]) {
    const joined = await n.join([bAnn], { timeoutMs: 2000 });
    assert.equal(joined.ok, true);
    assert.equal(joined.relaysLearned, 1);
    assert.equal(n.relayBook.get(idR.nodeId).announcement.port, rAddr.port);
  }
  const regA = await a.registerWithDiscoveredRelays(
    { requireE2E: true, timeoutMs: 2000 });
  const regC = await c.registerWithDiscoveredRelays(
    { requireE2E: true, timeoutMs: 2000 });
  assert.equal(regA.ok, true); assert.equal(regC.ok, true);
  assert.equal(regA.relayNodeId, idR.nodeId);
  assert.equal(regA.diversityOk, false); // one loopback subnet: reported
  t.after(() => { regA.result.close(); regC.result.close(); });
  assert.deepEqual(await regA.result.send(idC.nodeId,
    { type: 'CHUNK_DATA', data: 'via-discovered-relay' }), { ok: true });
  await waitFor(() => inboxC.length === 1);
  assert.equal(inboxC[0].payload.data, 'via-discovered-relay');
  assert.equal(inboxC[0].encrypted, true);
});

test('discovery and relay stay off by default', async t => {
  const n = createBootstrapNode({ identity: createNodeIdentity(),
    bookOptions: { allowPrivateAddresses: true } });
  t.after(() => n.close());
  assert.equal(n.relayBook, null);
  await assert.rejects(() => n.registerWithDiscoveredRelays(),
    /relayDiscoveryOptions are required/);
  await assert.rejects(() => n.join([], { discoverRelays: true }),
    /discoverRelays requires relayDiscoveryOptions/);
});
