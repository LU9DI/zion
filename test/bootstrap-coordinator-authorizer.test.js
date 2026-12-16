import test from 'node:test';
import assert from 'node:assert/strict';
import { P2PBootstrapCoordinator } from '../src/p2p-bootstrap-coordinator.js';

const peers = [
  { peerId: 'peer-a', failureDomain: 'region-a', multiaddrs: ['/ip4/192.0.2.1/tcp/4001'] },
  { peerId: 'peer-b', failureDomain: 'region-b', multiaddrs: ['/ip4/198.51.100.2/tcp/4001'] },
  { peerId: 'peer-c', failureDomain: 'region-c', multiaddrs: ['/ip4/203.0.113.3/tcp/4001'] },
];
const okDial = dialed => async peer => { dialed.push(peer.peerId); return { peerId: peer.peerId, authenticated: true }; };

test('not-admitted bootstrap peer is never dialed; admitted domains still connect', async () => {
  const dialed = [];
  const c = new P2PBootstrapCoordinator({
    bootstrapPeers: peers, minConnected: 2,
    authorizePeer: id => id !== 'peer-a',
    dialPeer: okDial(dialed),
  });
  const status = await c.start();
  assert.equal(status.state, 'running');
  assert.deepEqual(new Set(dialed), new Set(['peer-b', 'peer-c']));
  assert.equal(status.connectedCount, 2);
  await c.stop();
});

test('revocation during in-flight dial wins: disconnected, not counted', async () => {
  const disconnected = [];
  let release;
  const gate = new Promise(r => { release = r; });
  const c = new P2PBootstrapCoordinator({
    bootstrapPeers: peers.slice(0, 2), minConnected: 2, maxConcurrent: 2,
    dialPeer: async peer => {
      if (peer.peerId === 'peer-a') await gate;
      return { peerId: peer.peerId, authenticated: true };
    },
    disconnectPeer: async id => disconnected.push(id),
  });
  const starting = c.start();
  await new Promise(r => setTimeout(r, 20));
  await c.revokePeer('peer-a');
  release();
  await assert.rejects(starting, /enough independent bootstrap peers/);
  assert.ok(disconnected.includes('peer-a'));
  assert.equal(c.getStatus().connectedCount, 0);
  assert.equal(c.isRevoked('peer-a'), true);
});

test('revokePeer while running disconnects live peer and blocks redial', async () => {
  const dialed = [];
  const disconnected = [];
  const c = new P2PBootstrapCoordinator({
    bootstrapPeers: peers, minConnected: 2,
    dialPeer: okDial(dialed),
    disconnectPeer: async id => disconnected.push(id),
  });
  await c.start();
  const report = await c.revokePeer('peer-a');
  assert.equal(report.revoked, true);
  assert.equal(report.disconnected, true);
  assert.ok(disconnected.includes('peer-a'));
  assert.equal(c.getStatus().connectedCount, 2);
  assert.deepEqual(await c.revokePeer('peer-a'), { revoked: false, disconnected: false });
  assert.deepEqual(await c.revokePeer('nobody'), { revoked: false, disconnected: false });
  await c.stop();
  dialed.length = 0;
  const status = await c.start();
  assert.ok(!dialed.includes('peer-a'));
  assert.equal(status.connectedCount, 2);
  await c.stop();
});

test('throwing / async / non-true authorizer fails closed per peer', async () => {
  for (const authorizePeer of [
    id => { if (id === 'peer-a') throw new Error('boom'); return true; },
    id => (id === 'peer-a' ? Promise.resolve(true) : true),
    id => (id === 'peer-a' ? 1 : true),
  ]) {
    const dialed = [];
    const c = new P2PBootstrapCoordinator({
      bootstrapPeers: peers, minConnected: 2, authorizePeer, dialPeer: okDial(dialed),
    });
    const status = await c.start();
    assert.ok(!dialed.includes('peer-a'));
    assert.equal(status.connectedCount, 2);
    await c.stop();
  }
  assert.throws(() => new P2PBootstrapCoordinator({
    bootstrapPeers: peers, authorizePeer: 'yes', dialPeer: okDial([]),
  }), TypeError);
});
