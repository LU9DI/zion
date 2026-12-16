// Opt-in witness quorum policy simulation (numbers, not a default change).
// Model: N witnesses, each opts in independently with prob optIn; of the
// opted-in, `malicious` fraction collude. A split-view log shows fork A to
// half the honest opted-in witnesses and fork B to the other half; malicious
// witnesses cosign both. Pre-registered failure: a policy (k) is NOT
// recommendable if P(conflicting quorums) >= 0.01 or P(honest quorum for a
// single fork) <= 0.90 in the simulated regime. Deterministic seeded PRNG.
function rng(seed) { let s = seed >>> 0 || 1; return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; }
export function simulateWitnessPolicy({ n = 16, k = 2, optIn = 0.5, malicious = 0.25, trials = 20000, seed = 1 } = {}) {
  if (!Number.isSafeInteger(n) || n < 1 || n > 256 || !Number.isSafeInteger(k) || k < 1 || k > n ||
      !(optIn > 0 && optIn <= 1) || !(malicious >= 0 && malicious < 1) ||
      !Number.isSafeInteger(trials) || trials < 100 || trials > 1000000)
    throw new Error('invalid simulation inputs');
  const rand = rng(seed);
  let quorum = 0, conflict = 0, optedSum = 0;
  for (let t = 0; t < trials; t++) {
    let honestA = 0, honestB = 0, bad = 0, opted = 0;
    for (let i = 0; i < n; i++) {
      if (rand() >= optIn) continue;
      opted++;
      if (rand() < malicious) bad++;
      else if (rand() < 0.5) honestA++; else honestB++;
    }
    optedSum += opted;
    if (honestA + honestB >= k) quorum++;           // honest-only single-fork quorum
    if (honestA + bad >= k && honestB + bad >= k) conflict++; // both forks certify
  }
  const pQuorum = quorum / trials, pConflict = conflict / trials;
  return { n, k, optIn, malicious, trials, seed, meanOptedIn: optedSum / trials,
           pHonestQuorum: pQuorum, pConflictingQuorums: pConflict,
           recommendable: pConflict < 0.01 && pQuorum > 0.90 };
}
export function witnessPolicyTable(regimes = [
  { n: 16, optIn: 0.25 }, { n: 16, optIn: 0.5 }, { n: 16, optIn: 1 },
]) {
  return regimes.flatMap((r) => [2, 3, 5, 9].filter((k) => k <= r.n)
    .map((k) => simulateWitnessPolicy({ ...r, k })));
}

// Exact frontier (pre-registered: same thresholds as above, conflict < 0.01
// and honest quorum > 0.90; witness stays opt-in, quorum policy is Lucas's
// decision, no default change). Closed form replaces Monte Carlo noise near
// the thresholds: H ~ Bin(n, optIn*(1-malicious)); conflict needs
// bad + min(honestA, honestB) >= k, summed exactly over (bad, honest).
// Impossibility for malicious >= 1/3, all n/k/optIn: each fork's certifier
// count is Bin(n, optIn*(1+malicious)/2), which stochastically dominates H
// exactly when (1+malicious)/2 >= 1-malicious, i.e. malicious >= 1/3. So
// P(quorum) > 0.90 forces each fork > 0.90, hence P(conflict) > 0.80 by
// union bound -- never < 0.01. For malicious < 1/3 the interval
// optIn*(1+malicious)/2 < k/n < optIn*(1-malicious) is nonempty and LLN
// gives qualification for large n; the scan finds the exact minimal n
// (only the largest k with quorum > 0.90 can minimize conflict at fixed n).
// Numbers (malicious=0.25): optIn=1 -> n=57,k=39 (0.9008/0.0080);
// optIn=0.5 -> n=422,k=146 (0.9006/0.0090); optIn=0.25 -> n=1160,k=201.
function binomPmf(n, p) {
  const w = new Float64Array(n + 1);
  if (p === 0) { w[0] = 1; return w; }
  if (p === 1) { w[n] = 1; return w; }
  const mode = Math.min(n, Math.floor((n + 1) * p));
  w[mode] = 1;
  for (let i = mode; i < n; i++) w[i + 1] = w[i] * (n - i) / (i + 1) * p / (1 - p);
  for (let i = mode; i > 0; i--) w[i - 1] = w[i] * i / (n - i + 1) * (1 - p) / p;
  let sum = 0; for (const x of w) sum += x;
  for (let i = 0; i <= n; i++) w[i] /= sum;
  return w;
}
// minTail[h][t] = P(min(A, h-A) >= t) for A ~ Bin(h, 0.5), t = 0..maxT.
function minTailTable(maxH, maxT) {
  const table = [];
  for (let h = 0; h <= maxH; h++) {
    const row = new Float64Array(maxT + 1); row[0] = 1;
    const pmf = binomPmf(h, 0.5); let cdf = 0; const cdfs = new Float64Array(h + 1);
    for (let i = 0; i <= h; i++) { cdf += pmf[i]; cdfs[i] = cdf; }
    for (let t = 1; t <= Math.min(maxT, Math.floor(h / 2)); t++) row[t] = cdfs[h - t] - cdfs[t - 1];
    table.push(row);
  }
  return table;
}
function conflictProb(n, k, optIn, malicious, minTail) {
  const q = optIn * (1 - malicious), pm = optIn * malicious, pb = binomPmf(n, pm);
  let total = 0;
  for (let b = 0; b <= n; b++) {
    if (pb[b] === 0) continue;
    const ph = binomPmf(n - b, pm < 1 ? q / (1 - pm) : 0);
    let s = 0;
    for (let h = 0; h <= n - b; h++) s += ph[h] * minTail[h][Math.max(0, k - b)];
    total += pb[b] * s;
  }
  return total;
}
function checkRegime(optIn, malicious) {
  if (!(optIn > 0 && optIn <= 1) || !(malicious >= 0 && malicious < 1))
    throw new Error('invalid simulation inputs');
}
export function exactWitnessPolicy({ n = 16, k = 2, optIn = 0.5, malicious = 0.25 } = {}) {
  if (!Number.isSafeInteger(n) || n < 1 || n > 2048 || !Number.isSafeInteger(k) || k < 1 || k > n)
    throw new Error('invalid simulation inputs');
  checkRegime(optIn, malicious);
  const ph = binomPmf(n, optIn * (1 - malicious));
  let pQuorum = 0; for (let h = k; h <= n; h++) pQuorum += ph[h];
  const pConflict = conflictProb(n, k, optIn, malicious, minTailTable(n, k));
  return { n, k, optIn, malicious, meanOptedIn: n * optIn,
           pHonestQuorum: pQuorum, pConflictingQuorums: pConflict,
           recommendable: pConflict < 0.01 && pQuorum > 0.90 };
}
export function witnessPolicyFrontier({ optIn = 0.5, malicious = 0.25, maxN = 512 } = {}) {
  checkRegime(optIn, malicious);
  if (!Number.isSafeInteger(maxN) || maxN < 1 || maxN > 1280)
    throw new Error('invalid simulation inputs');
  if (malicious >= 1 / 3) return { optIn, malicious, maxN, impossible: true, qualifying: null };
  const minTail = minTailTable(maxN, maxN);
  for (let n = 1; n <= maxN; n++) {
    const ph = binomPmf(n, optIn * (1 - malicious));
    let tail = 0, kMax = 0;
    for (let h = n; h >= 1; h--) { tail += ph[h]; if (tail > 0.90) { kMax = h; break; } }
    if (!kMax || conflictProb(n, kMax, optIn, malicious, minTail) >= 0.01) continue;
    const ks = [];
    for (let k = kMax; k >= 1; k--) {
      const r = exactWitnessPolicy({ n, k, optIn, malicious });
      if (!r.recommendable) break;
      ks.unshift(r);
    }
    return { optIn, malicious, maxN, impossible: false, qualifying: ks };
  }
  return { optIn, malicious, maxN, impossible: false, qualifying: null };
}

// Brief closure sweep (thresholds fixed before running: conflict<0.01,
// quorum>0.90). Explicit N=3..16 (bridge max) x k x optIn x malicious,
// exact. Consistency step: witnesses gossip fork hashes before cosigning;
// on seeing both forks honest witnesses abstain, so a conflicting pair of
// certificates needs malicious alone >= k on both. Quorum unchanged.
// Verdict numbers in test: no N<=16 qualifies without consistency at
// malicious=0.25; with consistency the smallest qualifying N is reported.
export function witnessSweep({ consistency = false } = {}) {
  const rows = [];
  for (const optIn of [0.25, 0.5, 1])
    for (const malicious of [0, 0.1, 0.25, 1 / 3])
      for (let n = 3; n <= 16; n++)
        for (let k = 1; k <= n; k++) {
          const r = exactWitnessPolicy({ n, k, optIn, malicious });
          let pConflict = r.pConflictingQuorums;
          if (consistency) {
            const pb = binomPmf(n, optIn * malicious);
            pConflict = 0; for (let b = k; b <= n; b++) pConflict += pb[b];
          }
          rows.push({ ...r, consistency, pConflictingQuorums: pConflict,
            recommendable: pConflict < 0.01 && r.pHonestQuorum > 0.90 });
        }
  return rows;
}

// Gossip/consistency frontier, lower opt-in/malicious regime (thresholds
// fixed before running: conflict < 0.01, honest quorum > 0.90; witness
// stays opt-in, no default change). Exact, no Monte Carlo noise: each
// opted-in honest witness makes `contacts` gossip contacts to uniformly
// random other potential witnesses before cosigning; a contact reveals
// the split only if it reaches an opted-in honest witness holding the
// opposite fork (absent/malicious/same-fork contacts reveal nothing, so
// low opt-in and malicious witnesses both dilute gossip). A witness that
// sees both forks abstains; malicious witnesses cosign both. In a
// single-fork world nobody abstains, so honest quorum is unchanged:
// P(H >= k), H ~ Bin(n, optIn*(1-malicious)). contacts=0 is no gossip
// (matches exactWitnessPolicy); contacts=Infinity is the perfect
// consistency step of witnessSweep. Conflict is summed exactly over
// (malicious, honestA, honestB) counts; conditional on counts, undetected
// cosigners on each side are independent binomials.
const tailCache = new Map();
// Exact evaluations are pure in their numeric parameters and the
// gossip guard re-evaluates the same config on every seeded trial;
// memoize the (flat, numeric) result and hand out a copy so caller
// mutation cannot poison later hits. Bounded, cleared wholesale.
const exactCache = new Map();
function exactMemo(key, compute) {
  let r = exactCache.get(key);
  if (!r) {
    if (exactCache.size >= 4096) exactCache.clear();
    r = compute(); exactCache.set(key, r);
  }
  return { ...r };
}
function binomTail(n, p, t) {
  if (t <= 0) return 1;
  if (t > n) return 0;
  const key = `${n}|${p}|${t}`;
  let v = tailCache.get(key);
  if (v === undefined) {
    const w = binomPmf(n, p); v = 0;
    for (let i = t; i <= n; i++) v += w[i];
    tailCache.set(key, v);
  }
  return v;
}
export function exactWitnessGossip({ n = 16, k = 2, optIn = 0.5, malicious = 0.25, contacts = 1 } = {}) {
  if (!Number.isSafeInteger(n) || n < 2 || n > 64 || !Number.isSafeInteger(k) || k < 1 || k > n ||
      !(contacts === Infinity || (Number.isSafeInteger(contacts) && contacts >= 0 && contacts <= 64)))
    throw new Error('invalid simulation inputs');
  checkRegime(optIn, malicious);
  return exactMemo(`gossip|${n}|${k}|${optIn}|${malicious}|${contacts}`, () => {
  const pm = optIn * malicious, ph = optIn * (1 - malicious);
  const pQuorum = binomTail(n, ph, k);
  let pConflict = 0;
  const wm = binomPmf(n, pm);
  for (let m = 0; m <= n; m++) {
    if (!wm[m]) continue;
    const wh = binomPmf(n - m, pm < 1 ? ph / (1 - pm) : 0);
    for (let h = 0; h <= n - m; h++) {
      if (!wh[h]) continue;
      const wa = binomPmf(h, 0.5);
      for (let a = 0; a <= h; a++) {
        const b = h - a, p = wm[m] * wh[h] * wa[a];
        if (!p) continue;
        if (m >= k) { pConflict += p; continue; }
        const ua = contacts === Infinity ? (b === 0 ? 1 : 0) : (1 - b / (n - 1)) ** contacts;
        const ub = contacts === Infinity ? (a === 0 ? 1 : 0) : (1 - a / (n - 1)) ** contacts;
        pConflict += p * binomTail(a, ua, k - m) * binomTail(b, ub, k - m);
      }
    }
  }
  return { n, k, optIn, malicious, contacts, meanOptedIn: n * optIn,
           pHonestQuorum: pQuorum, pConflictingQuorums: pConflict,
           recommendable: pConflict < 0.01 && pQuorum > 0.90 };
  });
}
// Sweep malicious x optIn x n<=16 x k on a fixed grid (optIn 0.10..1
// step 0.05, malicious 0..0.50 step 0.025, n 3..16). At fixed
// (optIn, malicious, n) conflict falls as k grows, so a cell qualifies
// for some k iff it qualifies at the largest k with quorum > 0.90;
// each cell is checked exactly there. Verdict (grid frontier): a
// qualified regime exists at every contact count, but low opt-in only
// tolerates near-zero malicious -- 1 contact: max malicious 0.20
// (only optIn=1, n=13, k=9, quorum 0.9009, conflict 0.0070), min optIn
// 0.40 at malicious=0 rising to 0.65 at malicious=0.10 and 1.0 at 0.20;
// 3 contacts reach malicious=0.25 only at optIn=1; even perfect gossip
// caps at malicious=0.275 (optIn=1) and needs optIn>=0.45 at
// malicious=0.10. No gossip (0 contacts) caps at malicious=0.175.
export function witnessGossipFrontier() {
  return [0, 1, 2, 3, Infinity].map((contacts) => {
    const cells = [];
    for (let oi = 2; oi <= 20; oi++) {
      const optIn = oi / 20;
      for (let mi = 0; mi <= 20; mi++) {
        const malicious = mi / 40;
        for (let n = 3; n <= 16; n++) {
          let k = 0, pQuorum = 0;
          for (let kk = 1; kk <= n; kk++) {
            const q = binomTail(n, optIn * (1 - malicious), kk);
            if (q > 0.90) { k = kk; pQuorum = q; }
          }
          if (!k) continue;
          // Perfect gossip lower-bounds conflict at any finite contacts.
          if (binomTail(n, optIn * malicious, k) >= 0.01) continue;
          const r = exactWitnessGossip({ n, k, optIn, malicious, contacts });
          if (r.recommendable) cells.push({ optIn, malicious, n, k,
            pHonestQuorum: pQuorum, pConflictingQuorums: r.pConflictingQuorums });
        }
      }
    }
    const byMalicious = [...new Set(cells.map((c) => c.malicious))].sort((x, y) => x - y)
      .map((malicious) => cells.filter((c) => c.malicious === malicious)
        .sort((x, y) => x.optIn - y.optIn || x.n - y.n)[0]);
    return { contacts, qualifyingCells: cells.length,
             maxMalicious: byMalicious[byMalicious.length - 1], minOptInByMalicious: byMalicious };
  });
}

// Sensitivity of the qualifying N=13,k=8 point (optIn=1, malicious=0.25,
// perfect gossip: quorum 0.9198, conflict 0.0056; witness stays opt-in).
// Thresholds fixed BEFORE running: FRAGILE if >25% of the neighborhood
// has conflict >= 0.01 or quorum <= 0.90. Neighborhood: availability
// (optIn) +-0.05 -- +0.05 is impossible at the optIn=1 ceiling, so only
// {0.95, 1} -- x malicious +-1 witness (+-1/13): 6 cells. Verdict:
// FRAGILE, 3/6 cells fail (50%): optIn=0.95 alone drops quorum to
// 0.8593; +1 malicious witness (0.3269) gives quorum 0.7744/conflict
// 0.0308 at optIn=1 and 0.6874/0.0226 at optIn=0.95. Only -1 malicious
// witness and the baseline itself pass.
export function witnessSensitivity13x8() {
  const cells = [];
  for (const optIn of [0.95, 1])
    for (const d of [-1, 0, 1]) {
      const r = exactWitnessGossip({ n: 13, k: 8, optIn, malicious: 0.25 + d / 13, contacts: Infinity });
      cells.push({ ...r, maliciousDeltaWitnesses: d,
        fails: r.pConflictingQuorums >= 0.01 || r.pHonestQuorum <= 0.90 });
    }
  const failing = cells.filter((c) => c.fails).length;
  return { cells, failing, total: cells.length, fragile: failing / cells.length > 0.25 };
}

// Abstention as attack (same point, perfect gossip): an attacker who
// shows honest witnesses a conflicting fork weaponizes the abstain-on-
// split rule -- each honest opted-in witness abstains with prob
// `abstain`. Safety is untouched (conflict still needs malicious >= k:
// 0.0056 at every abstain), liveness collapses: quorum 0.9198 at
// abstain=0, 0.8980 at 0.02 (already <= 0.90), 0.8593 at 0.05, 0.7790
// at 0.10, 0 at abstain=1. ~2% induced abstention kills the quorum.
export function exactWitnessAbstention({ n = 13, k = 8, optIn = 1, malicious = 0.25, abstain = 0 } = {}) {
  if (!Number.isSafeInteger(n) || n < 2 || n > 64 || !Number.isSafeInteger(k) || k < 1 || k > n ||
      !(abstain >= 0 && abstain <= 1))
    throw new Error('invalid simulation inputs');
  checkRegime(optIn, malicious);
  return exactMemo(`abstain|${n}|${k}|${optIn}|${malicious}|${abstain}`, () => {
  const pQuorum = binomTail(n, optIn * (1 - malicious) * (1 - abstain), k);
  const pConflict = binomTail(n, optIn * malicious, k);
  return { n, k, optIn, malicious, abstain, pHonestQuorum: pQuorum,
           pConflictingQuorums: pConflict,
           recommendable: pConflict < 0.01 && pQuorum > 0.90 };
  });
}

// Operator-signed gossip (thresholds fixed BEFORE running, same as above:
// conflict < 0.01, quorum > 0.90 at N=13,k=8,optIn=1,malicious=0.25).
// Only a log-operator-signed checkpoint announcement can trigger
// abstention (CT signed-tree-head model): a witness/outsider-signed fake
// fork is uncorroborated and ignored, so the abstention attack of
// exactWitnessAbstention no longer applies to witness attackers --
// quorum under witness attack = honest quorum, conflict under operator
// equivocation (both forks operator-signed, perfect gossip) still needs
// malicious >= k. An operator-signed fake fork still abstains everyone
// (quorum 0), but the pair of operator signatures is attributable
// equivocation evidence; the operator could equally withhold the log.
// Measured: quorum 0.9198 / conflict 0.0056 (pass); no-gossip conflict
// at same point 0.3272, so operator-signed gossip is doing the work.
export function exactWitnessOperatorGossip({ n = 13, k = 8, optIn = 1, malicious = 0.25,
    attacker = 'witness' } = {}) {
  if (!Number.isSafeInteger(n) || n < 2 || n > 64 || !Number.isSafeInteger(k) || k < 1 || k > n ||
      !['witness', 'operator'].includes(attacker))
    throw new Error('invalid simulation inputs');
  checkRegime(optIn, malicious);
  const pHonestQuorum = attacker === 'operator' ? 0
    : binomTail(n, optIn * (1 - malicious), k);
  const pConflictingQuorums = binomTail(n, optIn * malicious, k);
  return { n, k, optIn, malicious, attacker, pHonestQuorum, pConflictingQuorums,
           recommendable: pConflictingQuorums < 0.01 && pHonestQuorum > 0.90 };
}
