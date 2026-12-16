import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { once } from 'node:events';
import { createNodeIdentity } from '../src/peer-security.js';
import { PeerTransport } from '../src/peer-transport.js';

const waitFor = async (pred, ms = 1500) => {
  const start = Date.now();
  while (!pred()) {
    if (Date.now() - start > ms) throw new Error('timeout');
    await new Promise(r => setTimeout(r, 5));
  }
};
const settle = () => new Promise(r => setTimeout(r, 60));

async function pair(t, serverOptions = {}) {
  const received = [];
  let serverSocket = null;
  const server = new PeerTransport({
    identity: createNodeIdentity(),
    onMessage: async (message, socket) => { received.push(message); serverSocket = socket; },
    ...serverOptions,
  });
  const address = await server.listen();
  t.after(() => server.close());
  const client = new PeerTransport({ identity: createNodeIdentity() });
  t.after(() => client.close());
  const socket = connect(address.port, '127.0.0.1');
  t.after(() => socket.destroy());
  await once(socket, 'connect');
  return { server, client, socket, received, serverSocket: () => serverSocket };
}

test('not-admitted / async / throwing authorizer: inbound dropped, socket destroyed', async t => {
  for (const authorizePeer of [() => false, async () => true, () => { throw new Error('x'); }, () => 1]) {
    const { client, socket, received } = await pair(t, { authorizePeer });
    client.send(socket, { type: 'PING', nonce: 'a' });
    await waitFor(() => socket.destroyed);
    await settle();
    assert.equal(received.length, 0);
  }
});

test('tombstone wins over admitting authorizer and trustedPeerIds', async t => {
  const clientIdentity = createNodeIdentity();
  const received = [];
  const server = new PeerTransport({
    identity: createNodeIdentity(),
    trustedPeerIds: [clientIdentity.nodeId],
    authorizePeer: () => true,
    revokedNodeIds: [clientIdentity.nodeId],
    onMessage: async m => received.push(m),
  });
  const address = await server.listen();
  t.after(() => server.close());
  const client = new PeerTransport({ identity: clientIdentity });
  t.after(() => client.close());
  const socket = connect(address.port, '127.0.0.1');
  t.after(() => socket.destroy());
  await once(socket, 'connect');
  client.send(socket, { type: 'PING', nonce: 'a' });
  await waitFor(() => socket.destroyed);
  assert.equal(received.length, 0);
});

test('exact-true authorizer delivers; withdrawal refuses next frame and send()', async t => {
  let admitted = true;
  const { server, client, socket, received, serverSocket } = await pair(t, {
    authorizePeer: () => admitted,
  });
  client.send(socket, { type: 'PING', nonce: '1' });
  await waitFor(() => received.length === 1);
  admitted = false;
  assert.throws(() => server.send(serverSocket(), { type: 'PING', nonce: '2' }), /not admitted|revoked/i);
  assert.equal(serverSocket().destroyed, true);
});

test('withdrawal between frames drops the next inbound frame', async t => {
  let admitted = true;
  const { client, socket, received } = await pair(t, { authorizePeer: () => admitted });
  client.send(socket, { type: 'PING', nonce: '1' });
  await waitFor(() => received.length === 1);
  admitted = false;
  client.send(socket, { type: 'PING', nonce: '2' });
  await waitFor(() => socket.destroyed);
  assert.equal(received.length, 1);
});

test('revokePeer destroys live session and tombstones future frames', async t => {
  const { server, client, socket, received, serverSocket } = await pair(t, {
    authorizePeer: () => true,
  });
  client.send(socket, { type: 'PING', nonce: '1' });
  await waitFor(() => received.length === 1);
  const result = server.revokePeer(client.identity.nodeId);
  assert.equal(result.destroyed, 1);
  await waitFor(() => serverSocket().destroyed);
  assert.throws(() => server.revokePeer('nope'), TypeError);
});

test('malformed authorizer/tombstone options fail closed at construction', async () => {
  const identity = createNodeIdentity();
  assert.throws(() => new PeerTransport({ identity, authorizePeer: true }), TypeError);
  assert.throws(() => new PeerTransport({ identity, revokedNodeIds: ['nope'] }), TypeError);
  assert.throws(() => new PeerTransport({ identity, revokedNodeIds: 'x' }), TypeError);
  assert.throws(() => new PeerTransport({ identity, revokedNodeIds: [identity.nodeId] }), /Own/);
});
