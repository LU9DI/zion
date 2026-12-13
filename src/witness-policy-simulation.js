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
