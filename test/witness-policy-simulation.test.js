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
import { exactWitnessGossip, witnessGossipFrontier } from '../src/witness-policy-simulation.js';
test('gossip exact: 0 contacts = no gossip, Infinity = perfect consistency (opt-in)', () => {
  const cfg = { n: 16, k: 7, optIn: 0.65, malicious: 0.1 };
  assert.ok(Math.abs(exactWitnessGossip({ ...cfg, contacts: 0 }).pConflictingQuorums
    - exactWitnessPolicy(cfg).pConflictingQuorums) < 1e-12);
  const perfect = witnessSweep({ consistency: true })
    .find((r) => r.optIn === 1 && r.malicious === 0.25 && r.n === 16 && r.k === 10);
  assert.ok(Math.abs(exactWitnessGossip({ n: 16, k: 10, optIn: 1, malicious: 0.25, contacts: Infinity })
    .pConflictingQuorums - perfect.pConflictingQuorums) < 1e-12);
  const cs = [0, 1, 2, 3, Infinity].map((contacts) => exactWitnessGossip({ ...cfg, contacts }).pConflictingQuorums);
  for (let i = 1; i < cs.length; i++) assert.ok(cs[i] < cs[i - 1]); // more gossip, less conflict
  assert.throws(() => exactWitnessGossip({ contacts: -1 }), /invalid/);
  assert.throws(() => exactWitnessGossip({ contacts: 1.5 }), /invalid/);
});
test('gossip exact matches Monte Carlo of the contact process (opt-in)', () => {
  const cfg = { n: 12, k: 5, optIn: 0.7, malicious: 0.15, contacts: 2 };
  let s = 42; const rand = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  let conflict = 0; const trials = 200000;
  for (let t = 0; t < trials; t++) {
    const kind = []; // 0 absent, 1 honestA, 2 honestB, 3 malicious
    for (let i = 0; i < cfg.n; i++)
      kind.push(rand() >= cfg.optIn ? 0 : rand() < cfg.malicious ? 3 : rand() < 0.5 ? 1 : 2);
    let certA = 0, certB = 0;
    for (let i = 0; i < cfg.n; i++) {
      if (kind[i] === 3) { certA++; certB++; continue; }
      if (kind[i] === 0) continue;
      let seesBoth = false;
      for (let c = 0; c < cfg.contacts; c++) {
        let j = Math.floor(rand() * (cfg.n - 1)); if (j >= i) j++;
        if (kind[j] === 3 - kind[i]) seesBoth = true;
      }
      if (!seesBoth) { if (kind[i] === 1) certA++; else certB++; }
    }
    if (certA >= cfg.k && certB >= cfg.k) conflict++;
  }
  assert.ok(Math.abs(conflict / trials - exactWitnessGossip(cfg).pConflictingQuorums) < 0.01);
});
test('gossip frontier verdict: qualified regime exists, low opt-in only near-zero malicious (opt-in)', () => {
  const f = witnessGossipFrontier();
  assert.deepEqual(f.map((r) => [r.contacts, r.qualifyingCells, r.maxMalicious.malicious, r.maxMalicious.optIn]),
    [[0, 330, 0.175, 1], [1, 541, 0.2, 1], [2, 678, 0.225, 1], [3, 770, 0.25, 1], [Infinity, 1014, 0.275, 1]]);
  const one = f[1];
  assert.deepEqual([one.maxMalicious.n, one.maxMalicious.k], [13, 9]);
  assert.ok(one.maxMalicious.pHonestQuorum > 0.90 && one.maxMalicious.pConflictingQuorums < 0.01);
  // Smallest optIn that qualifies rises with malicious (1 contact).
  assert.deepEqual(one.minOptInByMalicious.map((c) => [c.malicious, c.optIn]),
    [[0, 0.4], [0.025, 0.5], [0.05, 0.55], [0.075, 0.55], [0.1, 0.65],
     [0.125, 0.75], [0.15, 0.85], [0.175, 0.9], [0.2, 1]]);
  console.log('gossip frontier maxMalicious/minOptIn@mal=0.1 by contacts',
    f.map((r) => [r.contacts, r.maxMalicious.malicious,
      r.minOptInByMalicious.find((c) => c.malicious === 0.1)?.optIn]));
});
import { witnessSensitivity13x8, exactWitnessAbstention } from '../src/witness-policy-simulation.js';
test('N=13,k=8 sensitivity: FRAGILE, 3/6 neighborhood cells fail (opt-in)', () => {
  const s = witnessSensitivity13x8();
  console.log('sensitivity cells', s.cells.map((c) => [c.optIn, c.maliciousDeltaWitnesses,
    +c.pHonestQuorum.toFixed(4), +c.pConflictingQuorums.toFixed(4), c.fails]));
  assert.equal(s.total, 6); assert.equal(s.failing, 3); assert.equal(s.fragile, true);
  const base = s.cells.find((c) => c.optIn === 1 && c.maliciousDeltaWitnesses === 0);
  assert.ok(Math.abs(base.pHonestQuorum - 0.9198) < 1e-4 && Math.abs(base.pConflictingQuorums - 0.0056) < 1e-4);
});
test('abstention attack: ~2% induced abstention kills quorum, conflict unchanged (opt-in)', () => {
  const rows = [0, 0.02, 0.05, 0.1, 1].map((abstain) => exactWitnessAbstention({ abstain }));
  console.log('abstention quorum', rows.map((r) => [r.abstain, +r.pHonestQuorum.toFixed(4)]));
  assert.deepEqual(rows.map((r) => +r.pHonestQuorum.toFixed(4)), [0.9198, 0.898, 0.8593, 0.779, 0]);
  for (const r of rows) assert.ok(Math.abs(r.pConflictingQuorums - 0.0056) < 1e-4);
  assert.equal(rows[0].recommendable, true); assert.equal(rows[1].recommendable, false);
  assert.throws(() => exactWitnessAbstention({ abstain: 1.5 }), /invalid/);
});
import { generateKeyPairSync } from 'node:crypto';
import { WitnessCosigner, leafHash, merkleRoot, verifyCosigningQuorum, countCosigningQuorum }
  from '../src/witness-cosigning.js';
test('real code, disjoint forks N=13,k=8: at most one fork verifies (opt-in)', () => {
  // Pre-registered: both disjoint forks verifying = total failure.
  const leavesA = Array.from({ length: 10 }, (_, i) => leafHash(`a-${i}`));
  const leavesB = Array.from({ length: 10 }, (_, i) => leafHash(`b-${i}`));
  const forkA = { size: 10, root: merkleRoot(leavesA) };
  const forkB = { size: 10, root: merkleRoot(leavesB) };
  const ws = Array.from({ length: 13 }, () => new WitnessCosigner(generateKeyPairSync('ed25519')));
  const pubs = ws.map((w) => w.publicKey);
  // Disjoint split-view: 8 witnesses see only A, the other 5 only B.
  const sigsA = ws.slice(0, 8).map((w) => w.cosign(forkA, []));
  const sigsB = ws.slice(8).map((w) => w.cosign(forkB, []));
  assert.equal(verifyCosigningQuorum(forkA, sigsA, pubs, 8), true);
  assert.equal(verifyCosigningQuorum(forkB, sigsB, pubs, 8), false);
  assert.equal(countCosigningQuorum(forkB, [...sigsB, ...sigsA], pubs), 5); // replay across forks counts 0
  // Equivocation: A-signers refuse B and vice versa, so no witness fills both.
  assert.throws(() => ws[0].cosign(forkB, []), /fork/);
  assert.throws(() => ws[12].cosign(forkA, []), /fork/);
  // Even maximal disjoint split 7/6 (fresh witnesses) verifies neither.
  const ws2 = Array.from({ length: 13 }, () => new WitnessCosigner(generateKeyPairSync('ed25519')));
  const pubs2 = ws2.map((w) => w.publicKey);
  const sA = ws2.slice(0, 7).map((w) => w.cosign(forkA, []));
  const sB = ws2.slice(7).map((w) => w.cosign(forkB, []));
  assert.equal(verifyCosigningQuorum(forkA, sA, pubs2, 8), false);
  assert.equal(verifyCosigningQuorum(forkB, sB, pubs2, 8), false);
});
