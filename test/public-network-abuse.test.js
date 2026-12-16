// Falsifiable public-network abuse slice: handshake with revoked/invalid
// identity, per-subnet rate limit under identity rotation, and revocation
// dropping an active authenticated session. Each live test has a control
// or a fresh-identity peer so it fails if the safeguard is removed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { once } from 'node:events';
import { createNodeIdentity, signPeerFrame, PeerRateLimiter }
  from '../src/peer-security.js';
import { PeerTransport, subnetRateLimitKey } from '../src/peer-transport.js';

const waitFor = async (pred, ms = 2000) => {
  const start = Date.now();
  while (!pred()) {
    if (Date.now() - start > ms) throw new Error('timeout');
    await new Promise(r => setTimeout(r, 5));
  }
};
const genesis = () => ({
  schemaVersion: 1, networkName: 'Zion abuse test', protocolMajor: 1,
  genesisTime: 1800000000, serialization: 'canonical-json-v1',
  crypto: { identity: 'Ed25519', signature: 'Ed25519', hash: 'SHA-256', aead: 'AES-256-GCM' },
  contentAddress: { algorithm: 'SHA-256', encoding: 'lowercase-hex' },
  erasureCoding: { algorithm: 'Reed-Solomon', dataShards: 10, parityShards: 20 },
  limits: { maxFrameBytes: 262144, maxMessageBytes: 262144, maxTtlMs: 600000, maxHops: 16 },
  replay: { maxClockSkewMs: 120000, nonceBytes: 32, retentionMs: 120000 },
  rules: { gossipIsDiscoveryOnly: true, localResourceLimitsAreAuthoritative: true, breakingChangesRequireNewNetwork: true },
});

test('subnet key: /24 v4, /64 v6, mapped v4 collapses, non-IP is null', () => {
  assert.equal(subnetRateLimitKey('203.0.113.7'), subnetRateLimitKey('203.0.113.250'));
  assert.notEqual(subnetRateLimitKey('203.0.113.7'), subnetRateLimitKey('203.0.114.7'));
  assert.equal(subnetRateLimitKey('2001:db8:1:2:3:4:5:6'),
    subnetRateLimitKey('2001:db8:1:2:ffff::1'));
  assert.notEqual(subnetRateLimitKey('2001:db8:1:2::1'),
    subnetRateLimitKey('2001:db8:1:3::1'));
  assert.equal(subnetRateLimitKey('::ffff:203.0.113.7'),
    subnetRateLimitKey('203.0.113.9'));
  for (const bad of ['node.example.com', '', undefined, null, '999.1.1.1']) {
    assert.equal(subnetRateLimitKey(bad), null);
  }
  assert.throws(() => new PeerTransport({
    identity: createNodeIdentity(), subnetRateLimiter: true }), TypeError);
});

test('subnet tier: fresh identity from same subnet shares the budget', async t => {
  const received = [];
  const server = new PeerTransport({
    identity: createNodeIdentity(),
    subnetRateLimiter: new PeerRateLimiter({ capacity: 2, refillPerSecond: 0 }),
    onMessage: async m => received.push(m),
  });
  const address = await server.listen();
  t.after(() => server.close());
  // Peer A spends the whole subnet budget (its per-peer bucket is separate).
  const a = new PeerTransport({ identity: createNodeIdentity() });
  t.after(() => a.close());
  const socketA = connect(address.port, '127.0.0.1');
  t.after(() => socketA.destroy());
  await once(socketA, 'connect');
  a.send(socketA, { type: 'PING', nonce: 'a1' });
  a.send(socketA, { type: 'PING', nonce: 'a2' });
  await waitFor(() => received.length === 2);
  // Peer B: brand-new identity and socket (fresh per-peer/per-socket
  // buckets), same /24. Without the subnet tier this frame is delivered.
  const b = new PeerTransport({ identity: createNodeIdentity() });
  t.after(() => b.close());
  const socketB = connect(address.port, '127.0.0.1');
  t.after(() => socketB.destroy());
  await once(socketB, 'connect');
  b.send(socketB, { type: 'PING', nonce: 'b1' });
  await waitFor(() => socketB.destroyed);
  assert.equal(received.length, 2);
});

async function genesisPair(t, serverOptions = {}, clientIdentity = createNodeIdentity()) {
  const received = [];
  const g = genesis();
  const server = new PeerTransport({
    identity: createNodeIdentity(), protocolGenesis: g,
    onMessage: async m => received.push(m), ...serverOptions,
  });
  const address = await server.listen();
  t.after(() => server.close());
  const client = new PeerTransport({ identity: clientIdentity, protocolGenesis: g });
  t.after(() => client.close());
  const socket = await client.connect('127.0.0.1', address.port);
  t.after(() => socket.destroy());
  return { server, client, socket, received, address, g };
}

test('genesis handshake: revoked trusted identity refused, control admitted', async t => {
  const revokedIdentity = createNodeIdentity();
  const bad = await genesisPair(t, {
    trustedPeerIds: [revokedIdentity.nodeId],
    revokedNodeIds: [revokedIdentity.nodeId],
  }, revokedIdentity);
  await waitFor(() => bad.socket.destroyed);
  assert.equal([...bad.server.connections]
    .some(s => s.__zionSession?.authenticated), false);
  assert.equal(bad.received.length, 0);
  // Control: same setup without the tombstone authenticates and delivers.
  const okIdentity = createNodeIdentity();
  const ok = await genesisPair(t,
    { trustedPeerIds: [okIdentity.nodeId] }, okIdentity);
  await waitFor(() => ok.socket.__zionSession?.authenticated &&
    [...ok.server.connections][0]?.__zionSession?.authenticated);
  ok.client.send(ok.socket, { type: 'PING', nonce: 'control' });
  await waitFor(() => ok.received.length === 1);
});

test('genesis handshake: untrusted identity and forged frame refused', async t => {
  const stranger = createNodeIdentity();
  const untrusted = await genesisPair(t,
    { trustedPeerIds: [createNodeIdentity().nodeId] }, stranger);
  await waitFor(() => untrusted.socket.destroyed);
  assert.equal(untrusted.received.length, 0);
  // Forged signature: valid frame shape, payload mutated after signing.
  const received = [];
  const server = new PeerTransport({
    identity: createNodeIdentity(), protocolGenesis: genesis(),
    onMessage: async m => received.push(m),
  });
  const address = await server.listen();
  t.after(() => server.close());
  const socket = connect(address.port, '127.0.0.1');
  t.after(() => socket.destroy());
  await once(socket, 'connect');
  socket.resume(); // drain server handshake so FIN is observed as close
  const closed = once(socket, 'close');
  const { frame } = signPeerFrame(createNodeIdentity(),
    { type: 'PING', nonce: 'real' });
  const forged = JSON.parse(frame.toString('utf8'));
  forged.payload.nonce = 'forged';
  socket.write(`${JSON.stringify(forged)}\n`);
  await Promise.race([closed, new Promise((_, reject) =>
    setTimeout(() => reject(new Error('timeout')), 2000))]);
  assert.equal(received.length, 0);
});

test('revocation drops active authenticated session and blocks re-handshake', async t => {
  const identity = createNodeIdentity();
  const { server, client, socket, received, address, g } =
    await genesisPair(t, { trustedPeerIds: [identity.nodeId] }, identity);
  await waitFor(() => socket.__zionSession?.authenticated &&
    [...server.connections][0]?.__zionSession?.authenticated);
  client.send(socket, { type: 'PING', nonce: 'before' });
  await waitFor(() => received.length === 1);
  const serverSocket = [...server.connections][0];
  assert.equal(server.revokePeer(identity.nodeId).destroyed, 1);
  await waitFor(() => serverSocket.destroyed && socket.destroyed);
  // Tombstone persists: a fresh handshake from the same identity (still
  // in trustedPeerIds) is refused, not re-admitted.
  const again = new PeerTransport({ identity, protocolGenesis: g });
  t.after(() => again.close());
  const socket2 = await again.connect('127.0.0.1', address.port);
  t.after(() => socket2.destroy());
  await waitFor(() => socket2.destroyed);
  assert.equal(received.length, 1);
});
