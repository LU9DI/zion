import test from 'node:test';
import assert from 'node:assert/strict';
import { planReplicas } from '../src/replica-scheduler.js';
const id = 'a'.repeat(64);
const nodes = [
  { id: 'n1', online: true, acceptingStorage: true, availableBytes: 1000, failureDomain: 'home-a', resourceBudget: { enabled: true } },
  { id: 'n2', online: true, acceptingStorage: true, availableBytes: 1000, failureDomain: 'home-b', resourceBudget: { enabled: true } },
  { id: 'n3', online: true, acceptingStorage: true, availableBytes: 1000, failureDomain: 'home-c', resourceBudget: { enabled: true } },
  { id: 'n4', online: false, acceptingStorage: true, availableBytes: 1000, resourceBudget: { enabled: true } },
];
test('selects only eligible nodes and distinct failure domains', () => {
  const p = planReplicas({ chunkId: id, nodes, replicaCount: 3 });
  assert.equal(p.placements.length, 3); assert.equal(p.underReplicated, false);
  assert.equal(new Set(p.placements.map(x => x.failureDomain)).size, 3);
});
test('reports under-replication rather than pretending availability', () => {
  const p = planReplicas({ chunkId: id, nodes: nodes.slice(0, 1), replicaCount: 3 });
  assert.equal(p.placements.length, 1); assert.equal(p.underReplicated, true);
});
test('excluded nodes are never selected', () => {
  const p = planReplicas({ chunkId: id, nodes, replicaCount: 2, excludedNodeIds: ['n1', 'n2', 'n3'] });
  assert.equal(p.placements.length, 0); assert.equal(p.underReplicated, true);
});


test('excludes quarantined or explicitly unverified peers even when otherwise eligible', () => {
  const guarded = [
    { id: 'quarantined', online: true, acceptingStorage: true, quarantined: true, availableBytes: 1000, resourceBudget: { enabled: true } },
    { id: 'unverified', online: true, acceptingStorage: true, integrityStatus: 'unknown', availableBytes: 1000, resourceBudget: { enabled: true } },
    { id: 'verified', online: true, acceptingStorage: true, integrityStatus: 'verified', availableBytes: 1000, resourceBudget: { enabled: true } },
  ];
  const p = planReplicas({ chunkId: id, nodes: guarded, replicaCount: 3 });
  assert.deepEqual(p.placements.map(x => x.nodeId), ['verified']);
  assert.equal(p.underReplicated, true);
});

test('a duplicated identity cannot fill two placements under different domains', () => {
  const dup = [
    { id: 'same', online: true, acceptingStorage: true, availableBytes: 1000, failureDomain: 'home-a', resourceBudget: { enabled: true } },
    { id: 'same', online: true, acceptingStorage: true, availableBytes: 1000, failureDomain: 'home-b', resourceBudget: { enabled: true } },
  ];
  const p = planReplicas({ chunkId: id, nodes: dup, replicaCount: 2 });
  assert.equal(p.placements.length, 1);
  assert.equal(p.underReplicated, true);
});

test('oversized inputs fail closed instead of ranking unbounded pools', () => {
  assert.throws(() => planReplicas({ chunkId: id, nodes, replicaCount: 10_001 }), RangeError);
  assert.throws(() => planReplicas({ chunkId: id, nodes, replicaCount: Number.MAX_SAFE_INTEGER }), RangeError);
  assert.throws(() => planReplicas({ chunkId: id, nodes: new Array(10_001).fill(nodes[0]), replicaCount: 1 }), TypeError);
  assert.throws(() => planReplicas({ chunkId: id, nodes: 'n1', replicaCount: 1 }), TypeError);
  assert.throws(() => planReplicas({ chunkId: id, nodes, replicaCount: 1, excludedNodeIds: 'n1' }), TypeError);
  assert.throws(() => planReplicas({ chunkId: id, nodes, replicaCount: 1, excludedNodeIds: ['x'.repeat(257)] }), TypeError);
});

test('oversized ids are ineligible and oversized domains fall back to the node id', () => {
  const pool = [
    { id: 'x'.repeat(257), online: true, acceptingStorage: true, availableBytes: 1000, resourceBudget: { enabled: true } },
    { id: 'ok', online: true, acceptingStorage: true, availableBytes: 1000, failureDomain: 'd'.repeat(257), resourceBudget: { enabled: true } },
  ];
  const p = planReplicas({ chunkId: id, nodes: pool, replicaCount: 2 });
  assert.deepEqual(p.placements, [{ nodeId: 'ok', failureDomain: 'ok' }]);
  assert.equal(p.underReplicated, true);
});
