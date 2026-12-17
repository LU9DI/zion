import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createNodeIdentity, signPeerMessage } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';
import { isRelayMlKemSupported, sealRelayPayload, verifyRelayE2EKey,
  verifyRelayEnvelope } from '../src/peer-relay.js';
import { createRelayHealth, relayFailover, selectRelays }
  from '../src/relay-selection.js';

// Gates: docs/PEER_DISCOVERY.md ("Relay E2E encryption", "Relay
// selection"). Loopback only; proves nothing about a public relay,
// real NATs, or metadata-graph hiding (relay still sees from/to).
const ann = (identity, port, host = '127.0.0.1') =>
  createPeerAnnouncement({ identity, host, port });
const node = (identity, extra = {}) => createBootstrapNode({ identity,
  bookOptions: { allowPrivateAddresses: true }, ...extra });
const waitFor = async (fn, ms = 2000) => {
  const start = Date.now();
  while (!fn()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise(r => setTimeout(r, 10));
  }
};
async function relaySetup(t, relayOptions = { serve: true }) {
  const idR = createNodeIdentity();
  const relay = node(idR, { relayOptions });
  const addr = await relay.listen();
  t.after(() => relay.close());
  return { idR, relay, relayAnn: ann(idR, addr.port), port: addr.port };
}
const client = (t, identity, onRelayMessage, relayOptions = {}) => {
  const n = node(identity, { relayOptions, onRelayMessage });
  t.after(() => n.close());
  return n;
};

test('relay E2E encryption: relay forwards blind, recipient opens, tamper dropped', async t => {
  const { relay, relayAnn, port } = await relaySetup(t);
  const [idA, idC] = [createNodeIdentity(), createNodeIdentity()];
  const inboxC = [];
  const a = client(t, idA, () => {});
  const c = client(t, idC, m => inboxC.push(m), { requireE2E: true });
  const sessA = await a.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  const sessC = await c.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  t.after(() => { sessA.close(); sessC.close(); });

  const marker = `secret-${randomBytes(8).toString('hex')}`;
  assert.deepEqual(await sessA.send(idC.nodeId,
    { type: 'CHUNK_DATA', data: marker }), { ok: true });
  await waitFor(() => inboxC.length === 1);
  assert.equal(inboxC[0].payload.data, marker);
  assert.equal(inboxC[0].encrypted, true);
  assert.equal(inboxC[0].suite,
    isRelayMlKemSupported() ? 'x25519+ml-kem-768' : 'x25519');
  assert.equal(relay.relayStats().encryptedDelivered, 0); // counted at recipient
  assert.ok(relay.relayStats().keyQueries >= 1);

  // The sealed envelope the relay forwards carries neither the payload
  // marker nor the inner type, and is bucket-padded.
  const { key } = await sessA.recipientKey(idC.nodeId, 2000);
  const sealed = sealRelayPayload(idA, key, { type: 'CHUNK_DATA', data: marker });
  const wire = JSON.stringify(sealed);
  assert.ok(!wire.includes(marker) && !wire.includes('CHUNK_DATA'));
  assert.equal(Buffer.from(sealed.payload.ciphertext, 'base64').length, 1024);
  const v = verifyRelayEnvelope(sealed, { toNodeId: idC.nodeId });
  assert.equal(v.ok, true); assert.equal(v.encrypted, true);
  assert.equal(v.payload, undefined);

  // Tampered ciphertext (valid outer signature by attacker over a
  // mutated seal is impossible; mutate + keep signature = bad sig, so
  // re-seal garbage to C's key with a flipped tag via raw transport):
  const idAtk = createNodeIdentity();
  const atk = new PeerTransport({ identity: idAtk, allowRelay: true,
    onMessage: () => {} });
  t.after(() => atk.close());
  const sock = await atk.connect('127.0.0.1', port);
  t.after(() => sock.destroy());
  const rid = () => randomBytes(16).toString('hex');
  atk.send(sock, { type: 'RELAY_REGISTER', requestId: rid() }); // no E2E key
  await new Promise(r => setTimeout(r, 100));
  const forged = sealRelayPayload(idAtk, key, { type: 'PING' });
  const flipped = { ...forged, payload: { ...forged.payload,
    tag: Buffer.alloc(16, 7).toString('base64') } };
  // Outer signature no longer covers the payload: relay refuses.
  atk.send(sock, { type: 'RELAY_SEND', requestId: rid(),
    toNodeId: idC.nodeId, envelope: flipped });
  // Plaintext to a requireE2E recipient: relay forwards, C drops.
  atk.send(sock, { type: 'RELAY_SEND', requestId: rid(), toNodeId: idC.nodeId,
    envelope: signPeerMessage(idAtk, { type: 'RELAYED', toNodeId: idC.nodeId,
      payload: { type: 'PING' } }) });
  await new Promise(r => setTimeout(r, 200));
  assert.equal(inboxC.length, 1);

  // Fail closed: attacker registered without an E2E key, so an
  // encrypted send to it is refused, never downgraded to plaintext.
  assert.deepEqual(await sessA.send(idAtk.nodeId, { type: 'PING' }),
    { ok: false, reason: 'e2e-key-unavailable' });
  // Explicit plaintext opt-out still works to a non-requireE2E peer.
  assert.deepEqual(await sessA.send(idAtk.nodeId, { type: 'PING' },
    { encrypt: false }), { ok: true });
});

test('relay E2E key advertisement: substitution/expiry rejected', async t => {
  const { relayAnn } = await relaySetup(t);
  const [idA, idC, idAtk] = [createNodeIdentity(), createNodeIdentity(),
    createNodeIdentity()];
  const a = client(t, idA, () => {});
  const c = client(t, idC, () => {});
  const sessA = await a.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  const sessC = await c.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  t.after(() => { sessA.close(); sessC.close(); });
  const { key } = await sessA.recipientKey(idC.nodeId, 2000);
  assert.equal(key.nodeId, idC.nodeId);
  // Attacker signs an advertisement with its own identity but a sender
  // asking for C's key must reject it (nodeId binding).
  const { generateKeyPairSync } = await import('node:crypto');
  const x = generateKeyPairSync('x25519');
  const advPayload = { type: 'RELAY_E2E_KEY', expiresAt: Date.now() + 60_000,
    x25519PublicKeyPem: x.publicKey.export({ type: 'spki', format: 'pem' }).toString() };
  const substituted = signPeerMessage(idAtk, advPayload);
  assert.equal(verifyRelayE2EKey(substituted, { nodeId: idC.nodeId }).ok, false);
  const expired = signPeerMessage(idC,
    { ...advPayload, expiresAt: Date.now() - 1 });
  assert.equal(verifyRelayE2EKey(expired, { nodeId: idC.nodeId }).ok, false);
  const legit = signPeerMessage(idC, advPayload);
  assert.equal(verifyRelayE2EKey(legit, { nodeId: idC.nodeId }).ok, true);
});

test('relay selection: subnet/introducer caps, rejections, cooldown, diversity honesty', () => {
  const mk = (host, extra = {}) => ({ announcement:
    ann(createNodeIdentity(), 9000, host), ...extra });
  const intro = createNodeIdentity().nodeId;
  const sameSubnet = [mk('45.33.10.1', { introducedBy: intro }),
    mk('45.33.10.2', { introducedBy: intro }),
    mk('45.33.10.3', { introducedBy: intro })];
  const diverse = [mk('91.198.5.7'), mk('185.60.216.9')];
  const self = createNodeIdentity();
  const expired = { announcement: createPeerAnnouncement({
    identity: createNodeIdentity(), host: '91.198.5.99', port: 9000,
    issuedAt: Date.now() - 10_000, ttlMs: 1000 }) };
  const priv = mk('10.0.0.5');
  const sel = selectRelays([...sameSubnet, ...diverse, expired, priv,
    { announcement: ann(self, 9000, '91.198.5.50') }],
    { selfNodeId: self.nodeId, limit: 4, seed: 'test-seed-1234' });
  // One per /24 by default: eclipse set of 3 collapses to 1 slot.
  assert.equal(sel.selected.length, 3);
  assert.equal(sel.distinctSubnets, 3);
  assert.equal(sel.diversityOk, true);
  const reasons = sel.rejected.map(r => r.reason);
  for (const r of ['subnet-cap', 'expired', 'private-address', 'self']) {
    assert.ok(reasons.includes(r), r);
  }
  // Single-subnet pool: diversity unmet and reported, not faked.
  const narrow = selectRelays(sameSubnet,
    { limit: 4, maxPerSubnet: 4, seed: 'test-seed-1234' });
  assert.equal(narrow.distinctSubnets, 1);
  assert.equal(narrow.diversityOk, false);
  // Introducer cap binds even across subnets.
  const byIntro = selectRelays(
    [mk('45.33.10.1', { introducedBy: intro }),
     mk('91.198.5.1', { introducedBy: intro }),
     mk('185.60.216.1', { introducedBy: intro })],
    { limit: 4, maxPerIntroducer: 1, seed: 'test-seed-1234' });
  assert.equal(byIntro.selected.length, 1);
  // Cooldown demotes a failing relay below healthy ones; backoff grows.
  const health = createRelayHealth({ baseCooldownMs: 1000 });
  const bad = mk('45.33.10.10'); const good = mk('91.198.5.10');
  health.record(bad.announcement.nodeId, { ok: false });
  const first = health.snapshot(bad.announcement.nodeId).cooldownUntil;
  health.record(bad.announcement.nodeId, { ok: false });
  assert.ok(health.snapshot(bad.announcement.nodeId).cooldownUntil > first);
  const ranked = selectRelays([bad, good], { health, limit: 2, seed: 's12345678' });
  assert.equal(ranked.selected[0].announcement.nodeId, good.announcement.nodeId);
  assert.equal(ranked.selected[1].coolingDown, true);
  health.record(bad.announcement.nodeId, { ok: true, latencyMs: 5 });
  assert.equal(health.snapshot(bad.announcement.nodeId).failureStreak, 0);
});

test('relay failover E2E: dead relay skipped, encrypted delivery via chosen relay', async t => {
  const good = await relaySetup(t);
  const idDead = createNodeIdentity();
  const deadAnn = ann(idDead, 9); // nothing listens: dial refused
  const [idA, idC] = [createNodeIdentity(), createNodeIdentity()];
  const inboxC = [];
  const a = client(t, idA, () => {});
  const c = client(t, idC, m => inboxC.push(m));
  const sessC = await c.registerWithRelay(good.relayAnn, { timeoutMs: 2000 });
  t.after(() => sessC.close());
  // Loopback shares one /24, so caps are relaxed explicitly here; the
  // default-cap behaviour is covered in the selection unit test.
  const pooled = await a.registerWithRelayPool(
    [{ announcement: deadAnn }, { announcement: good.relayAnn }],
    { timeoutMs: 1500, maxPerSubnet: 4, minDistinctSubnets: 1,
      seed: 'failover-seed' });
  assert.equal(pooled.ok, true);
  assert.equal(pooled.relayNodeId, good.idR.nodeId);
  assert.ok(pooled.attempts.length >= 1 && pooled.attempts.length <= 2);
  assert.equal(new Set(pooled.attempts.map(x => x.nodeId)).size,
    pooled.attempts.length); // never the same relay twice
  const sessA = pooled.result;
  t.after(() => sessA.close());
  assert.deepEqual(await sessA.send(idC.nodeId, { type: 'PING', n: 1 }),
    { ok: true });
  await waitFor(() => inboxC.length === 1);
  assert.equal(inboxC[0].encrypted, true);

  // All relays dead: bounded attempts, honest failure.
  const failed = await relayFailover(
    selectRelays([{ announcement: deadAnn }],
      { allowPrivateAddresses: true, seed: 'failover-seed' }),
    { attempt: async () => ({ ok: false, reason: 'unreachable' }) });
  assert.deepEqual({ ok: failed.ok, reason: failed.reason },
    { ok: false, reason: 'all-relays-failed' });
  assert.equal(failed.attempts.length, 1);
});

test('relay health churn: expired idle entries prune, live cooldowns never evict', () => {
  let at = 1_000_000;
  const health = createRelayHealth({ maxEntries: 3, baseCooldownMs: 100,
    maxCooldownMs: 1000, now: () => at });
  const id = n => n.toString(16).padStart(64, '0');
  // Fill the tracker: one failing relay (live cooldown), two healthy.
  assert.equal(health.record(id(1), { ok: false }), true);
  assert.equal(health.record(id(2), { ok: true, latencyMs: 5 }), true);
  assert.equal(health.record(id(3), { ok: true, latencyMs: 5 }), true);
  // Full of live/recent state: a fresh identity is refused, nothing evicted.
  assert.equal(health.record(id(4), { ok: true }), false);
  assert.equal(health.size, 3);
  assert.ok(health.snapshot(id(1)).cooldownUntil > at);
  // Cooldown of id(1) expires but entries are not yet long-idle: still full.
  at += 500;
  assert.equal(health.record(id(4), { ok: true }), false);
  assert.equal(health.size, 3);
  // Past maxCooldownMs idle: expired entries prune and the new relay is
  // tracked; size stays bounded.
  at += 600;
  assert.equal(health.record(id(4), { ok: false }), true);
  assert.equal(health.size, 3);
  assert.equal(health.snapshot(id(1)), null);
  assert.ok(health.snapshot(id(4)).cooldownUntil > at);
  // A live cooldown at the LRU front does not block pruning dead entries
  // behind it, and is itself never evicted by churn.
  at += 2000; // id(4) cooldown expired + idle; id(2)/id(3) long idle
  assert.equal(health.record(id(5), { ok: false }), true); // prunes one dead
  assert.equal(health.record(id(5), { ok: false }), true); // streak 2, longer cooldown
  const liveUntil = health.snapshot(id(5)).cooldownUntil;
  at += 150; // id(5) still cooling down; others expired + idle
  assert.equal(health.record(id(6), { ok: true }), true);
  assert.equal(health.snapshot(id(5)).cooldownUntil, liveUntil);
  assert.equal(health.snapshot(id(5)).failureStreak, 2);
  assert.ok(health.size <= 3);
});
