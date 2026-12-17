import test from 'node:test';
import assert from 'node:assert/strict';
import { PeerTransport } from '../src/peer-transport.js';
import { createNodeIdentity, ReplayGuard } from '../src/peer-security.js';

const msg = (peer, n) => ({
  nodeId: peer.repeat(64), nonce: n.toString(16).padStart(32, '0') });

test('replayMaxEntriesPerPeer wires the per-peer cap into PeerTransport (opt-in)', () => {
  const identity = createNodeIdentity();
  // Default off: legacy global cap only, exact previous behavior.
  const legacy = new PeerTransport({ identity });
  assert.equal(legacy.replayMaxEntriesPerPeer, null);
  assert.equal(legacy.replayGuard.maxEntriesPerPeer, null);
  for (let n = 0; n < 5; n++) {
    assert.equal(legacy.replayGuard.accept(msg('a', n), 0), true);
  }

  // Flag on: flooding identity exhausts only its own quota; other peers
  // keep admission and accepted-frame replay stays rejected.
  const capped = new PeerTransport({ identity, replayMaxEntriesPerPeer: 3 });
  assert.equal(capped.replayMaxEntriesPerPeer, 3);
  assert.equal(capped.replayGuard.maxEntriesPerPeer, 3);
  for (let n = 0; n < 3; n++) {
    assert.equal(capped.replayGuard.accept(msg('a', n), 0), true);
  }
  assert.equal(capped.replayGuard.accept(msg('a', 3), 0), false);
  assert.equal(capped.replayGuard.accept(msg('b', 0), 0), true);
  assert.equal(capped.replayGuard.accept(msg('b', 0), 0), false);

  // Injected guard still works alone; combining it with the flag is
  // ambiguous and fails closed instead of silently ignoring one policy.
  const injected = new ReplayGuard({ maxEntriesPerPeer: 7 });
  const withGuard = new PeerTransport({ identity, replayGuard: injected });
  assert.equal(withGuard.replayGuard, injected);
  assert.throws(() => new PeerTransport({ identity,
    replayGuard: injected, replayMaxEntriesPerPeer: 3 }),
    /mutually exclusive/);
  assert.throws(() => new PeerTransport({ identity, replayGuard: {} }),
    /replayGuard must be null or a guard/);

  // Invalid caps fail closed at construction.
  for (const bad of [0, -1, 1.5, 100_001, '3', false]) {
    assert.throws(() => new PeerTransport({ identity,
      replayMaxEntriesPerPeer: bad }),
      /replayMaxEntriesPerPeer must be null or an integer/, String(bad));
  }
});
