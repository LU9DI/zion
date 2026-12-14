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
const cutRun = (extra, viewsFn) => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const malicious = new Set([1, 6, 11, 16]); // node 0's dispersed offsets
  const nodes = mkNodes(Array.from({ length: 21 }, (_, i) =>
    ({ malicious: malicious.has(i) })));
  return runExperimentalWitnessGossip({ nodes,
    views: viewsFn ? viewsFn(a, b) : nodes.map((_, i) => (i === 0 ? a : b)),
    checkpoints: [a, b], operatorKeyPair: operator, fanout: 0, rounds: 0,
    seed: 5, config, acknowledgeExperimental: true, unavailableIndices: [0],
    recoverBeforeDecision: true, recoveryFanout: 4, recoveryBlindPeers: true,
    ...extra });
};

test('recovery cut: stale cosigns old blind, corroboration fail-closes', () => {
  assert.ok(cutRun({}).certificates[0].honestCosignatures >= 1); // stale cosign
  const r = cutRun({ recoveryRequireCorroboration: true });
  assert.equal(r.certificates[0].honestCosignatures, 0);
  assert.equal(r.recoveryFailClosed, 1);
});

test('rotating blind recovery pass 2 escapes 4-malicious cut', () => {
  const r = cutRun({ recoveryRounds: 2, recoveryRequireCorroboration: true });
  assert.equal(r.recoveryContacts, 8);
  assert.ok(r.detectedSplit >= 1);
  assert.equal(r.recoveryFailClosed, 0);
  // no heal: uncontacted honest B still cosign B; node 0 + contacted abstain
  assert.deepEqual(r.certificates.map((c) => c.honestCosignatures), [0, 12]);
});

test('cost: honest peers shown nothing => no corroboration, fail-closed', () => {
  const r = cutRun({ recoveryRounds: 2, recoveryRequireCorroboration: true },
    (a) => Array.from({ length: 21 }, (_, i) => (i === 0 ? a : null)));
  assert.equal(r.recoveryFailClosed, 1);
  assert.equal(r.certificates[0].honestCosignatures, 0);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running).
test('experiment: rotating blind recovery + corroboration at 21/12', () => {
  const rand = (() => { let s = 20261220 >>> 0;
    return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
  const a = cp('fork-a'), b = cp('fork-b');
  const trial = (split) => {
    const specs = Array.from({ length: 21 }, () => ({ malicious: rand() < 0.25 }));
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
  console.log('witness-rotating-recovery-corroboration 21/12', JSON.stringify(result));
  assert.ok(result.pHonestQuorum > 0.90, `quorum ${result.pHonestQuorum}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanDetection >= 0.95, `detection ${result.meanDetection}`);
});
