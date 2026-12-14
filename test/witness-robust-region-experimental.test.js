import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateWitnessGossipConfig, scanWitnessGossipRobustRegion,
  validateWitnessGossipParameters } from '../src/witness-gossip-quorum-experimental.js';

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running):
// exact scan n=17..64, k>n/2, optIn=1, malicious=0.25; robust iff base +
// neighborhood (optIn-0.05, malicious+1/n, abstain 2%) all keep
// quorum>0.90 and conflict<0.01 under perfect gossip AND contacts=12.
test('experiment: minimal robust point 21/12, region contiguous to n=64', () => {
  const r = scanWitnessGossipRobustRegion();
  console.log('witness-robust-region minimal', r.minimalN, r.minimalKInterval,
    JSON.stringify(r.minimalPoints));
  assert.equal(r.found, true);
  assert.equal(r.minimalN, 21);
  assert.deepEqual(r.minimalKInterval, [12, 12]);
  assert.ok(r.minimalPoints[0].worstQuorum > 0.90);
  assert.ok(r.minimalPoints[0].worstConflict < 0.01);
  assert.ok(Math.abs(r.minimalPoints[0].worstQuorum - 0.9356) < 0.001);
  assert.ok(Math.abs(r.minimalPoints[0].worstConflict - 0.00843) < 0.001);
  // Every n=21..64 has a nonempty robust interval (conditional region).
  assert.equal(r.byN.length, 44);
  assert.deepEqual(r.byN.at(-1).kInterval, [33, 41]);
  assert.equal(r.requiresAcknowledgement, true);
  // Fragile presets stay fragile; robust point never "qualifies" finite.
  for (const [n, k] of [[13, 8], [16, 9]])
    assert.equal(evaluateWitnessGossipConfig({ n, k, contacts: 12 }).status, 'fragile');
  const v = validateWitnessGossipParameters(
    { n: 21, k: 12, optIn: 1, malicious: 0.25, fanout: 2, rounds: 6 });
  assert.equal(v.ok, true);
  assert.equal(v.guard.status, 'robust-conditional');
  assert.equal(v.guard.qualified, false);
  assert.ok(v.warnings.includes('finite-contacts-never-qualify'));
  assert.throws(() => scanWitnessGossipRobustRegion({ maxN: 65 }), /invalid/);
  assert.throws(() => scanWitnessGossipRobustRegion({ malicious: 1 / 3 }), /invalid/);
});
