import test from 'node:test';
import assert from 'node:assert/strict';
import { simulateWitnessPolicy, witnessPolicyTable, exactWitnessPolicy, witnessPolicyFrontier } from '../src/witness-policy-simulation.js';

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

test('exact closed form matches brute force and Monte Carlo (opt-in)', () => {
  const e = exactWitnessPolicy({ n: 4, k: 2, optIn: 0.5, malicious: 0.25 });
  assert.ok(Math.abs(e.pConflictingQuorums - 0.158782958984375) < 1e-12); // bad>=k term included
  const mc = simulateWitnessPolicy({ n: 16, k: 5, optIn: 0.5, malicious: 0.25, trials: 200000, seed: 7 });
  const ex = exactWitnessPolicy({ n: 16, k: 5, optIn: 0.5, malicious: 0.25 });
  assert.ok(Math.abs(mc.pConflictingQuorums - ex.pConflictingQuorums) < 0.01);
  assert.ok(Math.abs(mc.pHonestQuorum - ex.pHonestQuorum) < 0.01);
});
test('exact frontier: malicious=0.25 qualifies only at large n (opt-in)', () => {
  const full = witnessPolicyFrontier({ optIn: 1, malicious: 0.25, maxN: 256 });
  assert.equal(full.impossible, false);
  assert.deepEqual(full.qualifying.map((r) => [r.n, r.k]), [[57, 39]]);
  assert.ok(full.qualifying[0].pHonestQuorum > 0.90 && full.qualifying[0].pConflictingQuorums < 0.01);
  const half = witnessPolicyFrontier({ optIn: 0.5, malicious: 0.25, maxN: 512 });
  assert.deepEqual(half.qualifying.map((r) => [r.n, r.k]), [[422, 146]]);
  assert.equal(witnessPolicyFrontier({ optIn: 0.5, malicious: 0.25, maxN: 256 }).qualifying, null);
});
test('malicious >= 1/3 impossible: quorum > 0.90 forces conflict > 0.80 (opt-in)', () => {
  for (const malicious of [1 / 3, 0.5, 0.9])
    assert.equal(witnessPolicyFrontier({ optIn: 1, malicious }).impossible, true);
  for (let k = 1; k <= 16; k++) {
    const r = exactWitnessPolicy({ n: 16, k, optIn: 1, malicious: 0.4 });
    if (r.pHonestQuorum > 0.90) assert.ok(r.pConflictingQuorums > 0.80);
    assert.equal(r.recommendable, false);
  }
  assert.throws(() => exactWitnessPolicy({ n: 16, k: 17 }), /invalid/);
  assert.throws(() => witnessPolicyFrontier({ malicious: 1 }), /invalid/);
});
import { witnessSweep } from '../src/witness-policy-simulation.js';
test('brief sweep N<=16: consistency step verdict (opt-in)', () => {
  const plain = witnessSweep().filter((r) => r.recommendable);
  const cons = witnessSweep({ consistency: true }).filter((r) => r.recommendable);
  console.log('sweep qualifying plain/consistency', plain.length, cons.length,
    cons.filter((r) => r.malicious === 0.25).map((r) => [r.optIn, r.n, r.k]));
  // Pre-registered: at malicious=0.25 no N<=16 qualifies without consistency.
  assert.equal(plain.filter((r) => r.malicious === 0.25).length, 0);
  assert.ok(cons.length > plain.length);
});
