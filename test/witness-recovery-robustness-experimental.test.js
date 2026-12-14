import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { createForkAnnouncement } from '../src/witness-gossip-quorum-experimental.js';
import { ExperimentalWitnessNode, encodeForkAnnouncement,
  runExperimentalWitnessGossip, syncExperimentalWitnessNodes }
  from '../src/witness-gossip-protocol-experimental.js';

const operator = generateKeyPairSync('ed25519');
const keypairs = Array.from({ length: 16 }, () => generateKeyPairSync('ed25519'));
const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
const mkNodes = (specs) => specs.map((s, i) => new ExperimentalWitnessNode({
  cosigner: new WitnessCosigner(keypairs[i]),
  operatorPublicKey: operator.publicKey, ...s }));
const config = { k: 9, optIn: 1, malicious: 0.25 };

test('recovery: unavailable node misses gossip, sync after reconnect -> abstains on split', () => {
  const [a, b] = [cp('fork-a'), cp('fork-b')];
  const nodes = mkNodes([{}, {}, { malicious: true }, { optedIn: false }]);
  nodes[0].receive(encodeForkAnnouncement(createForkAnnouncement(operator, a)));
  nodes[1].receive(encodeForkAnnouncement(createForkAnnouncement(operator, b)));
  nodes[0].setAvailable(false);
  assert.equal(nodes[0].receive(encodeForkAnnouncement(
    createForkAnnouncement(operator, b))), 'unavailable');
  assert.equal(nodes[0].decide(a).decision, 'unavailable');
  assert.equal(syncExperimentalWitnessNodes(nodes[0], nodes[1]).status, 'refused');
  nodes[0].setAvailable(true);
  assert.equal(syncExperimentalWitnessNodes(nodes[0], nodes[2]).status, 'refused');
  assert.equal(syncExperimentalWitnessNodes(nodes[0], nodes[3]).status, 'refused');
  const r = syncExperimentalWitnessNodes(nodes[0], nodes[1]);
  assert.deepEqual(r, { status: 'synced', acceptedByA: 1, acceptedByB: 1 });
  assert.ok(nodes[0].knowsSplit() && nodes[1].knowsSplit());
  assert.equal(nodes[0].decide(a).decision, 'abstained-split');
});

test('recovery: exported state re-validates on import; tampered/foreign wires rejected', () => {
  const nodes = mkNodes([{}, {}]);
  nodes[0].receive(encodeForkAnnouncement(createForkAnnouncement(operator, cp('fork-a'))));
  const state = JSON.parse(JSON.stringify(nodes[0].exportState()));
  const foreign = encodeForkAnnouncement(createForkAnnouncement(nodes[0].cosigner, cp('x')));
  const tampered = { ...state.announcements[0],
    signature: Buffer.alloc(64, 7).toString('base64') };
  const counts = nodes[1].importState(
    { v: 1, announcements: [...state.announcements, foreign, tampered] });
  assert.deepEqual(counts, { accepted: 1, duplicate: 0, rejected: 2 });
  assert.equal(nodes[1].importState(state).duplicate, 1);
  assert.equal(nodes[1].importState(null).rejected, 1);
  assert.equal(nodes[1].importState({ v: 1, announcements: Array(4097).fill(null) }).rejected, 1);
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running):
// N=16,k=9, malicious=0.25, fanout=2, rounds=4, honest unavailable w.p.
// 0.30 during gossip, recovery sync fanout=2 before deciding.
// PASS iff P(honest quorum)>0.90, P(conflicting quorums)<0.01, mean
// recovered-honest split detection>=0.95, no-recovery control<=0.05.
test('experiment: disconnect + recovery sync robustness at N=16,k=9', () => {
  const rand = (() => { let s = 20261214 >>> 0;
    return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
  const a = cp('fork-a'), b = cp('fork-b');
  const trial = (split, recover) => {
    const specs = Array.from({ length: 16 }, () => ({ malicious: rand() < 0.25 }));
    const nodes = mkNodes(specs);
    const unavailableIndices = nodes.flatMap((n, i) =>
      !n.malicious && rand() < 0.30 ? [i] : []);
    const views = nodes.map((n) => (!split || n.malicious || rand() < 0.5 ? a : b));
    const r = runExperimentalWitnessGossip({ nodes, views,
      checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
      fanout: 2, rounds: 4, seed: Math.floor(rand() * 2 ** 31),
      config, acknowledgeExperimental: true, unavailableIndices,
      recoverBeforeDecision: recover, recoveryFanout: 2 });
    const affected = unavailableIndices.map((i) => nodes[i]);
    return { r, detection: affected.length
      ? affected.filter((n) => n.knowsSplit()).length / affected.length : null };
  };
  let quorum = 0; const SINGLE = 1000;
  for (let t = 0; t < SINGLE; t++)
    if (trial(false, true).r.certificates[0].honestCosignatures >= 9) quorum++;
  let conflict = 0, det = 0, detN = 0; const SPLIT = 2000;
  for (let t = 0; t < SPLIT; t++) { const { r, detection } = trial(true, true);
    if (r.certificates.every((c) => c.quorum)) conflict++;
    if (detection !== null) { det += detection; detN++; } }
  let cDet = 0, cN = 0; const CONTROL = 500;
  for (let t = 0; t < CONTROL; t++) { const { detection } = trial(true, false);
    if (detection !== null) { cDet += detection; cN++; } }
  const result = { pHonestQuorum: quorum / SINGLE,
    pConflictingQuorums: conflict / SPLIT,
    meanRecoveredDetection: det / detN,
    controlNoRecoveryDetection: cDet / cN };
  console.log('witness-recovery 16/9 unavailable0.30', JSON.stringify(result));
  assert.ok(result.pHonestQuorum > 0.90, `quorum ${result.pHonestQuorum}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanRecoveredDetection >= 0.95, `detection ${result.meanRecoveredDetection}`);
  assert.ok(result.controlNoRecoveryDetection <= 0.05, `control ${result.controlNoRecoveryDetection}`);
});
