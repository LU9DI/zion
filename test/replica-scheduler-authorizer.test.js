import test from 'node:test';
import assert from 'node:assert/strict';
import { planReplicas } from '../src/replica-scheduler.js';

const chunkId = 'a'.repeat(64);
const node = (id, failureDomain) => ({
  id, online: true, acceptingStorage: true, availableBytes: 1000,
  failureDomain, resourceBudget: { enabled: true },
});

test('not-admitted node consumes no placement or domain slot', () => {
  const nodes = [node('bad', 'home-a'), node('good', 'home-a')];
  const p = planReplicas({ chunkId, nodes, replicaCount: 2,
    authorizePeer: id => id === 'good' });
  assert.deepEqual(p.placements, [{ nodeId: 'good', failureDomain: 'home-a' }]);
  assert.equal(p.underReplicated, true);
});

test('revoked tombstone wins over authorizer and works without one', () => {
  const nodes = [node('revoked', 'home-a'), node('good', 'home-b')];
  for (const extra of [{ authorizePeer: () => true }, {}]) {
    const p = planReplicas({ chunkId, nodes, replicaCount: 2,
      revokedNodeIds: ['revoked'], ...extra });
    assert.deepEqual(p.placements.map(x => x.nodeId), ['good']);
    assert.equal(p.underReplicated, true);
  }
});

test('fail-closed authorizer places nothing; bad config throws', () => {
  const nodes = [node('n1', 'home-a')];
  for (const authorizePeer of [() => { throw new Error('x'); },
      () => 1, () => Promise.resolve(true), () => false]) {
    const p = planReplicas({ chunkId, nodes, replicaCount: 1, authorizePeer });
    assert.equal(p.placements.length, 0);
    assert.equal(p.underReplicated, true);
  }
  assert.throws(() => planReplicas({ chunkId, nodes, authorizePeer: 'yes' }),
    /authorizePeer must be a function/);
  assert.throws(() => planReplicas({ chunkId, nodes, revokedNodeIds: 'n1' }),
    /revokedNodeIds must be an array/);
  assert.throws(() => planReplicas({ chunkId, nodes,
    revokedNodeIds: ['x'.repeat(257)] }), /revokedNodeIds must be an array/);
});

test('admitted and no-authorizer plans behave as before', () => {
  const nodes = [node('n1', 'home-a'), node('n2', 'home-b')];
  for (const extra of [{ authorizePeer: () => true }, { authorizePeer: null }, {}]) {
    const p = planReplicas({ chunkId, nodes, replicaCount: 2, ...extra });
    assert.equal(p.placements.length, 2);
    assert.equal(p.underReplicated, false);
  }
});
