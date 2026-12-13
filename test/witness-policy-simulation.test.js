import test from 'node:test';
import assert from 'node:assert/strict';
import { simulateWitnessPolicy, witnessPolicyTable } from '../src/witness-policy-simulation.js';

test('full opt-in, no malicious: quorum certain, conflict only via split honest (opt-in)', () => {
  const r = simulateWitnessPolicy({ n: 16, k: 2, optIn: 1, malicious: 0 });
  assert.equal(r.pHonestQuorum, 1);
  assert.ok(r.pConflictingQuorums > 0.99); // 2k<=N split-view: both halves reach k=2
  assert.equal(r.recommendable, false);
});
test('higher k trades quorum for conflict resistance, seeded reproducible (opt-in)', () => {
  const a = simulateWitnessPolicy({ n: 16, k: 5, optIn: 0.5, malicious: 0.25 });
  const b = simulateWitnessPolicy({ n: 16, k: 5, optIn: 0.5, malicious: 0.25 });
  assert.deepEqual(a, b);
  const low = simulateWitnessPolicy({ n: 16, k: 2, optIn: 0.5, malicious: 0.25 });
  assert.ok(a.pConflictingQuorums < low.pConflictingQuorums);
  assert.ok(a.pHonestQuorum < low.pHonestQuorum);
});
test('policy table covers regimes with numbers (opt-in)', () => {
  const t = witnessPolicyTable();
  assert.equal(t.length, 12);
  for (const r of t) assert.ok(r.meanOptedIn > 0 && r.pHonestQuorum >= 0);
});
