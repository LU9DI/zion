import test from 'node:test';
import assert from 'node:assert/strict';
import { createNodeIdentity } from '../src/peer-security.js';
import { EpochCellWire } from '../src/epoch-cell-wire.js';
import { EpochEndWire } from '../src/epoch-end-wire.js';
import { EpochMetricsRedactor } from '../src/epoch-metrics-redactor.js';

// Local only (in-process snapshots): proves the export boundary
// above epoch snapshot() shapes -- no peer IDs, k-anonymity
// suppression below minPeers, fail-closed malformed input. Not
// WAN/NAT and not the external canary (Lucas gate:
// hosts/cost/CA/genesis/TTL).
const peerId = () => createNodeIdentity().nodeId;
const registrySnapshot = (peers, extra = {}) => {
  const perPeer = {};
  for (let i = 0; i < peers; i++) {
    perPeer[peerId()] = { enabled: true, accepted: i };
  }
  return { enabled: true, peers, maxPeers: 32, budgetCells: 1234,
    routed: 5678, unknownPeer: 3, registryRateLimited: 0,
    perPeer, ...extra };
};

test('redactor is opt-in and fail-closed at construction', () => {
  const off = new EpochMetricsRedactor();
  assert.throws(() => off.redact('end', { enabled: true }),
    /disabled/);
  assert.throws(() => off.redactAll({}), /disabled|object/);
  assert.throws(() => new EpochMetricsRedactor({ enabled: 'yes' }),
    TypeError);
  assert.throws(() => new EpochMetricsRedactor({ minPeers: 1 }),
    TypeError);
  assert.throws(() => new EpochMetricsRedactor({ minPeers: 0 }),
    TypeError);
  assert.throws(() => new EpochMetricsRedactor({ bogus: true }),
    TypeError);
});

test('registry export never carries peer IDs or config', () => {
  const redactor = new EpochMetricsRedactor({ enabled: true });
  const snap = registrySnapshot(8);
  const ids = Object.keys(snap.perPeer);
  const out = redactor.redact('session-registry', snap);
  const json = JSON.stringify(out);
  for (const id of ids) assert.ok(!json.includes(id), 'peer id leaked');
  assert.ok(!('perPeer' in out) && !('maxPeers' in out.counters));
  assert.equal(out.peers, 8);
  assert.equal(out.suppressed, false);
  // At/above minPeers, aggregate counters are exact.
  assert.deepEqual(out.counters, { routed: 5678, unknownPeer: 3,
    registryRateLimited: 0, budgetCells: 1234 });
  assert.ok(Object.isFrozen(out) && Object.isFrozen(out.counters));
});

test('small cohorts are suppressed to decade buckets', () => {
  const redactor = new EpochMetricsRedactor({ enabled: true });
  const out = redactor.redact('session-registry',
    registrySnapshot(4));
  assert.equal(out.peers, '<5');
  assert.equal(out.suppressed, true);
  assert.deepEqual(out.counters, { routed: '1000-9999',
    unknownPeer: '1-9', registryRateLimited: '0',
    budgetCells: '1000-9999' });
  // Boundary: exactly minPeers is not suppressed.
  const at = redactor.redact('session-registry',
    registrySnapshot(5));
  assert.equal(at.suppressed, false);
  assert.equal(at.peers, 5);
  // Custom threshold, and bucket edges.
  const strict = new EpochMetricsRedactor({ enabled: true,
    minPeers: 2 });
  const wire = strict.redact('nack', { enabled: true, nacksSent: 10,
    accepted: 99, rejected: 100, rateLimited: 9999,
    retransmittedCells: 10000, budgetFrames: 1, budgetCells: 0 });
  assert.equal(wire.peers, '<2');
  assert.deepEqual(wire.counters, { nacksSent: '10-99',
    accepted: '10-99', rejected: '100-999',
    rateLimited: '1000-9999', retransmittedCells: '10000+',
    budgetFrames: '1-9', budgetCells: '0' });
});

test('single-peer wire snapshots are always bucketed', () => {
  const transport = { send: () => true };
  const cell = new EpochCellWire({ transport,
    expectedPeerNodeId: peerId() });
  const end = new EpochEndWire({ transport,
    receiver: { nackThrough: () => [] },
    expectedPeerNodeId: peerId() });
  const redactor = new EpochMetricsRedactor({ enabled: true,
    minPeers: 2 });
  const out = redactor.redactAll({ cell: cell.snapshot(),
    end: end.snapshot() });
  assert.equal(out.cell.suppressed, true);
  assert.equal(out.cell.counters.sentCells, '0');
  assert.equal(out.cell.counters.budgetCells, '0');
  assert.equal(out.end.counters.announced, '0');
  assert.equal(out.end.enabled, false);
});

test('malformed snapshots fail closed with no partial output', () => {
  const redactor = new EpochMetricsRedactor({ enabled: true });
  assert.throws(() => redactor.redact('bogus', {}), TypeError);
  assert.throws(() => redactor.redact('end', null), TypeError);
  assert.throws(() => redactor.redact('end', []), TypeError);
  assert.throws(() => redactor.redact('end',
    { enabled: 'yes' }), TypeError);
  for (const bad of [-1, 1.5, NaN, Infinity, '3', null]) {
    assert.throws(() => redactor.redact('end',
      { enabled: true, accepted: bad }), TypeError);
  }
  // Registry snapshot with neither peers nor perPeer, a peers
  // count disagreeing with the map, or a malformed map.
  assert.throws(() => redactor.redact('nack-registry',
    { enabled: true, routed: 1 }), TypeError);
  const mismatch = registrySnapshot(6);
  mismatch.peers = 7;
  assert.throws(() => redactor.redact('session-registry', mismatch),
    TypeError);
  assert.throws(() => redactor.redact('session-registry',
    { enabled: true, perPeer: [] }), TypeError);
  // redactAll: one bad entry fails the whole export.
  assert.throws(() => redactor.redactAll({
    end: { enabled: true, accepted: 1 },
    nack: { enabled: true, accepted: -1 } }), TypeError);
});

test('unknown fields are dropped, perPeer alone sizes the cohort', () => {
  const redactor = new EpochMetricsRedactor({ enabled: true });
  const snap = registrySnapshot(6,
    { peerNodeId: peerId(), timestamp: 1700000000000,
      futureField: 'x' });
  delete snap.peers;
  const out = redactor.redact('session-registry', snap);
  assert.equal(out.peers, 6);
  const json = JSON.stringify(out);
  assert.ok(!json.includes(snap.peerNodeId));
  assert.ok(!json.includes('1700000000000'));
  assert.ok(!('futureField' in out.counters));
});
