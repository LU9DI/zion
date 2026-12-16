import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createNodeIdentity, signPeerMessage } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';
import { createPeerAnnouncement } from '../src/peer-discovery.js';
import { createBootstrapNode } from '../src/bootstrap-join.js';

// Gate: docs/PEER_DISCOVERY.md ("Relay for outbound-only nodes").
// Loopback only; proves nothing about real NATs or a public relay.
const ann = (identity, port) =>
  createPeerAnnouncement({ identity, host: '127.0.0.1', port });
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
const client = (t, identity, onRelayMessage) => {
  const n = node(identity, { relayOptions: {}, onRelayMessage });
  t.after(() => n.close());
  return n;
};

test('relay E2E: two outbound-only nodes (never listen) exchange both ways', async t => {
  const { relay, relayAnn } = await relaySetup(t);
  const [idA, idC] = [createNodeIdentity(), createNodeIdentity()];
  const inboxA = []; const inboxC = [];
  const a = client(t, idA, m => inboxA.push(m));
  const c = client(t, idC, m => inboxC.push(m));
  const sessA = await a.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  const sessC = await c.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  assert.equal(sessA.ok, true); assert.equal(sessC.ok, true);
  t.after(() => { sessA.close(); sessC.close(); });
  assert.equal(relay.relayStats().registrations, 2);

  const chunk = randomBytes(40_000);
  const sent = await sessA.send(idC.nodeId,
    { type: 'CHUNK_DATA', data: chunk.toString('base64') });
  assert.deepEqual(sent, { ok: true });
  await waitFor(() => inboxC.length === 1);
  assert.equal(inboxC[0].fromNodeId, idA.nodeId);
  assert.equal(createHash('sha256')
    .update(Buffer.from(inboxC[0].payload.data, 'base64')).digest('hex'),
    createHash('sha256').update(chunk).digest('hex'));

  assert.deepEqual(await sessC.send(idA.nodeId, { type: 'PONG', nonce: 'x' }),
    { ok: true });
  await waitFor(() => inboxA.length === 1);
  assert.equal(inboxA[0].fromNodeId, idC.nodeId);

  // Direct dial to C's (nonexistent) endpoint fails; channel falls back
  // to relay and says so -- never reported as direct.
  const channel = await a.openPeerChannel(ann(idC, 9),
    { relaySession: sessA, timeoutMs: 1000 });
  assert.equal(channel.ok, true);
  assert.equal(channel.via, 'relay');
  assert.equal(channel.reachability, 'relay');
  assert.deepEqual(await channel.send({ type: 'PING', nonce: 'y' }), { ok: true });
  await waitFor(() => inboxC.length === 2);

  // No store-and-forward: after C leaves, sends are refused, not queued.
  sessC.close();
  await waitFor(() => relay.relayStats().registrations === 1);
  assert.deepEqual(await sessA.send(idC.nodeId, { type: 'PING' }),
    { ok: false, reason: 'not-registered' });
  assert.deepEqual(await sessA.send(createNodeIdentity().nodeId, { type: 'PING' }),
    { ok: false, reason: 'not-registered' });
});

test('relay limits: registration cap, per-sender rate, lease expiry + renew', async t => {
  const { relayAnn } = await relaySetup(t,
    { serve: true, maxRegistrations: 1, leaseMs: 200, maxMessagesPerMinute: 2 });
  const [idA, idC] = [createNodeIdentity(), createNodeIdentity()];
  const inbox = [];
  const a = client(t, idA, () => {});
  const c = client(t, idC, m => inbox.push(m));
  const sessA = await a.registerWithRelay(relayAnn,
    { timeoutMs: 2000, keepalive: false });
  assert.equal(sessA.ok, true);
  t.after(() => sessA.close());
  // Cap is 1: C cannot register while A holds the slot.
  const refused = await c.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  assert.deepEqual({ ok: refused.ok, reason: refused.reason },
    { ok: false, reason: 'relay-full' });
  // Lease expiry frees the slot; renew re-registers A afterwards.
  await new Promise(r => setTimeout(r, 300));
  const sessC = await c.registerWithRelay(relayAnn,
    { timeoutMs: 2000, keepalive: false });
  assert.equal(sessC.ok, true);
  t.after(() => sessC.close());
  assert.equal((await sessA.renew()).ok, false); // relay full again (C holds it)
  await new Promise(r => setTimeout(r, 300)); // C's lease expires too
  assert.equal((await sessA.renew()).ok, true);
  const sessC2 = await c.registerWithRelay(relayAnn,
    { timeoutMs: 2000, keepalive: false });
  assert.equal(sessC2.ok, false); // A renewed first, cap still 1
});

test('relay rate limit: sender budget enforced per minute window', async t => {
  const { relayAnn } = await relaySetup(t,
    { serve: true, maxMessagesPerMinute: 2 });
  const [idA, idC] = [createNodeIdentity(), createNodeIdentity()];
  const a = client(t, idA, () => {});
  const c = client(t, idC, () => {});
  const sessA = await a.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  const sessC = await c.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  t.after(() => { sessA.close(); sessC.close(); });
  assert.equal((await sessA.send(idC.nodeId, { type: 'PING' })).ok, true);
  assert.equal((await sessA.send(idC.nodeId, { type: 'PING' })).ok, true);
  assert.deepEqual(await sessA.send(idC.nodeId, { type: 'PING' }),
    { ok: false, reason: 'rate-limited' });
  // Oversized payloads never reach the relay as valid frames.
  const big = await sessC.send(idA.nodeId,
    { type: 'CHUNK_DATA', data: 'A'.repeat(300_000) });
  assert.equal(big.ok, false);
});

test('relay adversarial: unregistered/forged/retargeted/replayed sends refused', async t => {
  const { port, relayAnn } = await relaySetup(t);
  const [idC, idAttacker, idVictim] =
    [createNodeIdentity(), createNodeIdentity(), createNodeIdentity()];
  const inboxC = [];
  const c = client(t, idC, m => inboxC.push(m));
  const sessC = await c.registerWithRelay(relayAnn, { timeoutMs: 2000 });
  t.after(() => sessC.close());

  const results = [];
  const attacker = new PeerTransport({ identity: idAttacker, allowRelay: true,
    onMessage: m => { if (m.payload.type === 'RELAY_RESULT' ||
      m.payload.type === 'RELAY_REGISTERED') results.push(m.payload); } });
  t.after(() => attacker.close());
  const sock = await attacker.connect('127.0.0.1', port);
  t.after(() => sock.destroy());
  const rid = () => randomBytes(16).toString('hex');
  const envelopeFor = (signer, to) => signPeerMessage(signer,
    { type: 'RELAYED', toNodeId: to, payload: { type: 'PING' } });

  // Not registered yet: relay is not an open forwarder.
  attacker.send(sock, { type: 'RELAY_SEND', requestId: rid(),
    toNodeId: idC.nodeId, envelope: envelopeFor(idAttacker, idC.nodeId) });
  await waitFor(() => results.length === 1);
  assert.equal(results[0].reason, 'sender-not-registered');

  attacker.send(sock, { type: 'RELAY_REGISTER', requestId: rid() });
  await waitFor(() => results.length === 2);
  assert.equal(results[1].ok, true);

  // Envelope signed by someone else: sender binding refuses it.
  attacker.send(sock, { type: 'RELAY_SEND', requestId: rid(),
    toNodeId: idC.nodeId, envelope: envelopeFor(idVictim, idC.nodeId) });
  // Envelope bound to a different destination than claimed.
  attacker.send(sock, { type: 'RELAY_SEND', requestId: rid(),
    toNodeId: idC.nodeId, envelope: envelopeFor(idAttacker, idVictim.nodeId) });
  // Nested control-plane payload.
  attacker.send(sock, { type: 'RELAY_SEND', requestId: rid(),
    toNodeId: idC.nodeId, envelope: signPeerMessage(idAttacker,
      { type: 'RELAYED', toNodeId: idC.nodeId,
        payload: { type: 'PEER_ANNOUNCE' } }) });
  await waitFor(() => results.length === 5);
  assert.deepEqual(results.slice(2).map(r => r.reason),
    ['sender-mismatch', 'invalid-relayed-payload', 'invalid-relayed-payload']);
  assert.equal(inboxC.length, 0);

  // Replay: same envelope twice, second is refused at the relay.
  const env = envelopeFor(idAttacker, idC.nodeId);
  attacker.send(sock, { type: 'RELAY_SEND', requestId: rid(),
    toNodeId: idC.nodeId, envelope: env });
  attacker.send(sock, { type: 'RELAY_SEND', requestId: rid(),
    toNodeId: idC.nodeId, envelope: env });
  await waitFor(() => results.length === 7);
  assert.equal(results[5].ok, true);
  assert.equal(results[6].reason, 'replay');
  await waitFor(() => inboxC.length === 1);
});

test('relay default off + unsolicited delivery dropped', async t => {
  const idD = createNodeIdentity();
  const inbox = [];
  const d = client(t, idD, m => inbox.push(m));
  const addrD = await d.listen(); t.after(() => d.close());
  // Attacker dials D directly and fakes a relay delivery: D has no
  // registered session on that socket/from that identity, so dropped
  // even though the inner envelope is validly signed for D.
  const idAttacker = createNodeIdentity();
  const attacker = new PeerTransport({ identity: idAttacker, allowRelay: true });
  t.after(() => attacker.close());
  const sock = await attacker.connect('127.0.0.1', addrD.port);
  t.after(() => sock.destroy());
  attacker.send(sock, { type: 'RELAY_DELIVER',
    envelope: signPeerMessage(idAttacker, { type: 'RELAYED',
      toNodeId: idD.nodeId, payload: { type: 'PING' } }) });
  await new Promise(r => setTimeout(r, 150));
  assert.equal(inbox.length, 0);

  // Without relayOptions a bootstrap node refuses relay use, and its
  // transport destroys sockets speaking relay frames.
  const plain = node(createNodeIdentity());
  const addrP = await plain.listen(); t.after(() => plain.close());
  await assert.rejects(plain.registerWithRelay(ann(idD, addrD.port)),
    /relayOptions/);
  const sock2 = await attacker.connect('127.0.0.1', addrP.port);
  const closed = new Promise(r => sock2.once('close', r));
  attacker.send(sock2, { type: 'RELAY_REGISTER',
    requestId: randomBytes(16).toString('hex') });
  await Promise.race([closed,
    new Promise((_, reject) => setTimeout(() => reject(new Error('not closed')), 2000))]);
  assert.throws(() => new PeerTransport({ identity: idD, allowRelay: 'yes' }),
    /allowRelay/);
});
