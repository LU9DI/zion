import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip }
  from '../src/witness-gossip-protocol-experimental.js';

const operator = generateKeyPairSync('ed25519');
const keypairs = Array.from({ length: 21 }, () => generateKeyPairSync('ed25519'));
const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
const mkNodes = (specs) => specs.map((s, i) => new ExperimentalWitnessNode({
  cosigner: new WitnessCosigner(keypairs[i]),
  operatorPublicKey: operator.publicKey, ...s }));
const config = { k: 12, optIn: 1, malicious: 0.25 };
// Node 0 unavailable on fork A; malicious at `cut` (seeded A, echo
// returns A's already-known wire); honest rest on B. No gossip/heal.
const cutRun = (cut, extra, unavailableIndices = [0]) => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: cut.has(i), echoWire: cut.has(i) })));
  return runExperimentalWitnessGossip({ nodes,
    views: nodes.map((n, i) => (i === 0 || n.malicious ? a : b)),
    checkpoints: [a, b], operatorKeyPair: operator, fanout: 0, rounds: 0,
    seed: 5, config, acknowledgeExperimental: true, unavailableIndices,
    recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
    recoveryRounds: 2, recoveryRequireCorroboration: true,
    recoveryCorroborationMinPeers: 7,
    recoveryEscalateUntilCorroborated: true, ...extra });
};
const RELEASE = { recoveryEscalateUntilNovelWire: true,
  recoveryAbstainWithoutNovelWire: true,
  recoveryReleaseAbstainersToQuorum: true };


test('total echo cut: phase-1 20>=18, no release, no stale', () => {
  const cut = new Set(Array.from({ length: 20 }, (_, i) => i + 1));
  const r = cutRun(cut, RELEASE);
  assert.equal(r.recoveryReleased, 0);
  assert.equal(r.certificates[0].honestCosignatures, 0);
  assert.equal(r.recoveryFailClosed, 1);
});

test('honest single, 10 unavailable: exactly deficit 7 released', () => {
  const a = cp('fork-a');
  const nodes = mkNodes(Array.from({ length: 21 }, () => ({})));
  const r = runExperimentalWitnessGossip({ nodes,
    views: nodes.map(() => a), checkpoints: [a],
    operatorKeyPair: operator, fanout: 0, rounds: 0, seed: 5, config,
    acknowledgeExperimental: true,
    unavailableIndices: Array.from({ length: 10 }, (_, i) => i),
    recoverBeforeDecision: true, recoveryFanout: 4,
    recoveryBlindPeers: true, recoveryRounds: 2,
    recoveryRequireCorroboration: true, recoveryCorroborationMinPeers: 7,
    recoveryEscalateUntilCorroborated: true, ...RELEASE });
  assert.equal(r.recoveryReleased, 7);
  assert.equal(r.certificates[0].honestCosignatures, 18);
  assert.equal(r.recoveryFailClosed, 3);
});

test('near-total 17-echo cut: exactly 1 stale release (=deficit)', () => {
  const cut = new Set(Array.from({ length: 17 }, (_, i) => i + 1));
  const r = cutRun(cut, RELEASE, [0, 18, 19, 20]); // honest B unavailable: no novel wire
  assert.equal(r.recoveryReleased, 1);
  assert.equal(r.certificates[0].honestCosignatures, 1);
  assert.equal(r.recoveryFailClosed, 0);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: minimal quorum-deficit release at 21/12', () => {
  const rand = (() => { let s = 20261225 >>> 0;
    return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
  const a = cp('fork-a'), b = cp('fork-b');
  const trial = (split) => {
    const specs = Array.from({ length: 21 }, () => {
      const malicious = rand() < 0.25;
      return { malicious, echoWire: malicious }; });
    const nodes = mkNodes(specs);
    const partitionIndices = nodes.flatMap((_, i) => (rand() < 0.5 ? [i] : []));
    const sideA = new Set(partitionIndices);
    const unavailableIndices = nodes.flatMap((n, i) =>
      !n.malicious && rand() < 0.30 ? [i] : []);
    const healChurnIndices = nodes.flatMap((n, i) =>
      !n.malicious && rand() < 0.40 ? [i] : []);
    const views = nodes.map((n, i) =>
      (!split || n.malicious ? a : sideA.has(i) ? a : b));
    const r = runExperimentalWitnessGossip({ nodes, views,
      checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
      fanout: 2, rounds: 6, seed: Math.floor(rand() * 2 ** 31),
      config, acknowledgeExperimental: true, unavailableIndices,
      recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
      recoveryRounds: 2, recoveryRequireCorroboration: true,
      recoveryCorroborationMinPeers: 7,
      recoveryEscalateUntilCorroborated: true,
      recoveryEscalateUntilNovelWire: true,
      recoveryRetryAfterRejoin: true,
      recoveryAbstainWithoutNovelWire: true,
      recoveryReleaseAbstainersToQuorum: true,
      partitionIndices, healBeforeDecision: true, healFanout: 4,
      healBlindPeers: true, healDispersedPeers: true,
      healDispersedRotation: true,
      healChurnIndices, rejoinSyncBeforeDecision: true });
    const honest = nodes.filter((n) => !n.malicious);
    return { r, detection: honest.filter((n) => n.knowsSplit()).length / honest.length };
  };
  let quorum = 0; const SINGLE = 1000;
  for (let t = 0; t < SINGLE; t++)
    if (trial(false).r.certificates[0].honestCosignatures >= 12) quorum++;
  let conflict = 0, det = 0; const SPLIT = 3000;
  for (let t = 0; t < SPLIT; t++) { const { r, detection } = trial(true);
    if (r.certificates.every((c) => c.quorum)) conflict++;
    det += detection; }
  const result = { pHonestQuorum: quorum / SINGLE,
    pConflictingQuorums: conflict / SPLIT, meanDetection: det / SPLIT };
  console.log('witness-release-deficit 21/12', JSON.stringify(result));
  assert.ok(result.pHonestQuorum >= 0.60, `quorum ${result.pHonestQuorum}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
});
