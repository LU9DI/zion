import test from 'node:test';
import assert from 'node:assert/strict';
import { raceValidatedRequests } from '../src/sdk-transport.js';

// Criteria: docs/race-validated-authorizer.md (registered before implementation).

function spyTransport(handlers) {
  const sent = [];
  return { sent, transport: { send: async (peerId, message) => { sent.push(peerId); return handlers[peerId](message); } } };
}

test('not-admitted peer is never sent the message and cannot win', async () => {
  const { sent, transport } = spyTransport({
    revoked: async () => ({ ok: true, value: 'revoked' }),
    admitted: async () => ({ ok: true, value: 'admitted' }),
  });
  const winner = await raceValidatedRequests({
    transport, peerIds: ['revoked', 'admitted'], message: { want: 'chunk-1' },
    validate: r => r.ok, authorizePeer: id => id === 'admitted',
  });
  assert.equal(winner.peerId, 'admitted');
  assert.deepEqual(sent, ['admitted']);
});

test('all peers not-admitted rejects with zero dispatches', async () => {
  const { sent, transport } = spyTransport({ a: async () => ({ ok: true }), b: async () => ({ ok: true }) });
  await assert.rejects(
    raceValidatedRequests({ transport, peerIds: ['a', 'b'], message: {}, validate: () => true, authorizePeer: () => false }),
    e => e.code === 'ZION_NO_VALID_RACE_RESPONSE' &&
      e.errors.length === 2 && e.errors.every(x => x.reason === 'not-admitted'),
  );
  assert.deepEqual(sent, []);
});

test('admission withdrawn during validation discards the win', async () => {
  const admitted = new Set(['fast', 'slow']);
  const { transport } = spyTransport({
    fast: async () => ({ ok: true, value: 'fast' }),
    slow: async () => ({ ok: true, value: 'slow' }),
  });
  const winner = await raceValidatedRequests({
    transport, peerIds: ['fast', 'slow'], message: {},
    validate: async (r, peerId) => { if (peerId === 'fast') admitted.delete('fast'); return r.ok; },
    authorizePeer: id => admitted.has(id),
  });
  assert.equal(winner.peerId, 'slow');
});

test('sole peer withdrawn during validation fails closed', async () => {
  const admitted = new Set(['only']);
  const { transport } = spyTransport({ only: async () => ({ ok: true }) });
  await assert.rejects(
    raceValidatedRequests({
      transport, peerIds: ['only'], message: {},
      validate: async () => { admitted.delete('only'); return true; },
      authorizePeer: id => admitted.has(id),
    }),
    e => e.code === 'ZION_NO_VALID_RACE_RESPONSE' &&
      e.errors.some(x => x.peerId === 'only' && x.reason === 'not-admitted'),
  );
});

test('fail-closed authorizer admits nobody; non-function throws before dispatch', async () => {
  for (const authorizePeer of [() => { throw new Error('boom'); }, async () => true, () => 1, () => 'yes']) {
    const { sent, transport } = spyTransport({ a: async () => ({ ok: true }) });
    await assert.rejects(
      raceValidatedRequests({ transport, peerIds: ['a'], message: {}, validate: () => true, authorizePeer }),
      { code: 'ZION_NO_VALID_RACE_RESPONSE' },
    );
    assert.deepEqual(sent, []);
  }
  const { sent, transport } = spyTransport({ a: async () => ({ ok: true }) });
  await assert.rejects(
    raceValidatedRequests({ transport, peerIds: ['a'], message: {}, validate: () => true, authorizePeer: 'yes' }),
    TypeError,
  );
  assert.deepEqual(sent, []);
});
