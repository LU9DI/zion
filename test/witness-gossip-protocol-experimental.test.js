import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { createForkAnnouncement } from '../src/witness-gossip-quorum-experimental.js';
import { ExperimentalWitnessNode, encodeForkAnnouncement,
  runExperimentalWitnessGossip, verifyQuorumCertificate }
  from '../src/witness-gossip-protocol-experimental.js';

const operator = generateKeyPairSync('ed25519');
const keypairs = Array.from({ length: 16 }, () => generateKeyPairSync('ed25519'));
const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
const cosigners = keypairs.map((kp) => new WitnessCosigner(kp));
const mkNodes = (specs) => specs.map((s, i) => {
  cosigners[i].last = null; // fresh anti-rollback state per scenario/trial
  return new ExperimentalWitnessNode({
    cosigner: cosigners[i], operatorPublicKey: operator.publicKey, ...s });
});
const reset = (nodes) => nodes.forEach((n) => { n.cosigner.last = null; });

test('integration: 13 nodes, single fork, finite gossip -> verified quorum certificate', () => {
  const nodes = mkNodes(Array.from({ length: 13 }, () => ({})));
  nodes[12].optedIn = false;
  const checkpoint = cp('honest');
  const r = runExperimentalWitnessGossip({ nodes, views: nodes.map(() => checkpoint),
    checkpoints: [checkpoint], operatorKeyPair: operator, fanout: 2, rounds: 4, seed: 7,
    config: { k: 8, optIn: 1, malicious: 0.25 }, acknowledgeExperimental: true });
  assert.equal(r.status, 'completed');
  assert.equal(r.guard.status, 'fragile'); // 13/8 never silently "qualified"
  assert.equal(r.guard.qualified, false); // finite contacts never qualify
  assert.equal(r.certificates[0].count, 12);
  assert.equal(r.certificates[0].quorum, true);
  assert.equal(r.certificates[0].optedOut, 1);
  assert.equal(r.equivocationEvidence, null);
  assert.ok(r.contacts > 0 && r.contacts <= 13 * 2 * 4);
  // Certificate verifies standalone; tampering/duplication cannot inflate it.
  const cert = r.certificates[0].certificate;
  const roster = nodes.map((n) => n.cosigner.publicKey);
  assert.deepEqual(verifyQuorumCertificate(cert, roster, 8), { count: 12, quorum: true });
  const dup = { ...cert, entries: [...cert.entries, cert.entries[0], cert.entries[0]] };
  assert.equal(verifyQuorumCertificate(dup, roster, 8).count, 12);
  const forged = { ...cert, entries: cert.entries.map((e, i) =>
    i ? e : { ...e, signature: Buffer.alloc(64, 3).toString('base64') }) };
  assert.equal(verifyQuorumCertificate(forged, roster, 8).count, 11);
});

test('integration: split view -> gossip spreads both forks, honest abstain, evidence attributable', () => {
  const nodes = mkNodes(Array.from({ length: 13 }, (_, i) => ({ malicious: i < 3 })));
  const a = cp('fork-a'), b = cp('fork-b');
  const views = nodes.map((_, i) => (i % 2 ? b : a));
  const r = runExperimentalWitnessGossip({ nodes, views, checkpoints: [a, b],
    operatorKeyPair: operator, fanout: 2, rounds: 4, seed: 11,
    config: { k: 8, optIn: 1, malicious: 0.25 }, acknowledgeExperimental: true });
  assert.equal(r.detectedSplit, r.honestNodes); // every honest node saw both forks
  for (const c of r.certificates) {
    assert.equal(c.quorum, false);
    assert.equal(c.count, 3); // malicious alone, far below k=8
    assert.equal(c.honestCosignatures, 0);
  }
  assert.ok(r.equivocationEvidence);
  assert.equal(r.equivocationEvidence.length, 2);
});

test('guard: unacknowledged run refuses; witness-signed fork never forces abstention', () => {
  const nodes = mkNodes(Array.from({ length: 13 }, () => ({})));
  const checkpoint = cp('honest');
  const refused = runExperimentalWitnessGossip({ nodes, views: nodes.map(() => checkpoint),
    checkpoints: [checkpoint], operatorKeyPair: operator,
    config: { k: 8, optIn: 1, malicious: 0.25 } });
  assert.equal(refused.status, 'refused-unacknowledged');
  assert.equal(refused.certificates.length, 0);
  const fake = encodeForkAnnouncement(
    createForkAnnouncement(nodes[0].cosigner, cp('fork')));
  assert.equal(nodes[1].receive(fake), 'uncorroborated');
  assert.equal(nodes[1].receive({ ...fake, signature: Buffer.alloc(64, 9).toString('base64') }),
    'invalid');
  assert.equal(nodes[1].knowsConflict(checkpoint), false);
  const real = encodeForkAnnouncement(createForkAnnouncement(operator, cp('fork')));
  assert.equal(nodes[1].receive(real), 'accepted');
  assert.equal(nodes[1].receive(real), 'duplicate');
  assert.equal(nodes[1].decide(checkpoint).decision, 'abstained-split');
});

// EXPERIMENT -- thresholds fixed BEFORE running (committed with this
// test, verdict recorded in docs/WITNESS_GOSSIP_PROTOCOL_EXPERIMENTAL.md
// only after measurement): executable finite-contact protocol at the
// fragile N=13,k=8 point (optIn=1, malicious=0.25, fanout=2, rounds=4,
// seeded), real Ed25519 cosignatures/certificates every trial.
// PASS iff all of: P(honest quorum, single fork) > 0.90;
// P(conflicting quorums, split view) < 0.01; mean honest split
// detection >= 0.95; positive control with fanout=0 (no gossip) has
// P(conflicting quorums) > 0.10, proving gossip does the work.
// Perfect-gossip reference: quorum 0.9198 / conflict 0.0056.
test('experiment: finite-contact multi-node protocol at N=13,k=8 vs pre-fixed thresholds', () => {
  const rand = (() => { let s = 20261213 >>> 0;
    return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
  const a = cp('fork-a'), b = cp('fork-b');
  const trial = (split, fanout) => {
    const specs = Array.from({ length: 13 }, () => ({ malicious: rand() < 0.25 }));
    const nodes = mkNodes(specs);
    reset(nodes);
    const views = nodes.map((n) => (!split || n.malicious || rand() < 0.5 ? a : b));
    return runExperimentalWitnessGossip({ nodes, views,
      checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
      fanout, rounds: 4, seed: Math.floor(rand() * 2 ** 31),
      config: { k: 8, optIn: 1, malicious: 0.25 }, acknowledgeExperimental: true });
  };
  const SINGLE = 2000, TRIALS = 3000, CONTROL = 500;
  let quorum = 0, conflict = 0, detection = 0, detectionTrials = 0, contacts = 0;
  for (let t = 0; t < SINGLE; t++) {
    const r = trial(false, 2);
    if (r.certificates[0].honestCosignatures >= 8) quorum++;
  }
  for (let t = 0; t < TRIALS; t++) {
    const r = trial(true, 2);
    if (r.certificates.every((c) => c.quorum)) conflict++;
    contacts += r.contacts;
    if (r.honestNodes > 0) { detection += r.detectedSplit / r.honestNodes; detectionTrials++; }
  }
  let controlConflict = 0;
  for (let t = 0; t < CONTROL; t++) {
    const r = trial(true, 0);
    if (r.certificates.every((c) => c.quorum)) controlConflict++;
  }
  const result = { singleTrials: SINGLE, splitTrials: TRIALS, pHonestQuorum: quorum / SINGLE,
    pConflictingQuorums: conflict / TRIALS,
    meanSplitDetection: detection / detectionTrials,
    meanContacts: contacts / TRIALS,
    controlNoGossipConflict: controlConflict / CONTROL };
  console.log('witness-gossip-protocol 13/8 fanout2 rounds4', JSON.stringify(result));
  assert.ok(result.pHonestQuorum > 0.90, `quorum ${result.pHonestQuorum}`);
  assert.ok(result.pConflictingQuorums < 0.01, `conflict ${result.pConflictingQuorums}`);
  assert.ok(result.meanSplitDetection >= 0.95, `detection ${result.meanSplitDetection}`);
  assert.ok(result.controlNoGossipConflict > 0.10, `control ${result.controlNoGossipConflict}`);
});
