// Opt-in demo: experimental multi-node witness gossip protocol.
// Research Preview only -- in-memory transport, no maturity claim.
// Fully reproducible: seeded Ed25519 keys + seeded gossip schedule,
// byte-identical output across runs. Run: npm run demo:witness-gossip
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { WITNESS_GOSSIP_PRESETS } from '../src/witness-gossip-quorum-experimental.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip }
  from '../src/witness-gossip-protocol-experimental.js';

// Deterministic demo-only keys (never use seeded keys outside a demo).
const seededKeyPair = (label) => {
  const seed = createHash('sha256').update(`zion-demo-only:${label}`).digest();
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  return { privateKey, publicKey: createPublicKey(privateKey) };
};
const operator = seededKeyPair('operator');
const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
const mkNodes = (n, malicious) => Array.from({ length: n }, (_, i) =>
  new ExperimentalWitnessNode({
    cosigner: new WitnessCosigner(seededKeyPair(`witness-${i}`)),
    malicious: i < malicious, operatorPublicKey: operator.publicKey }));

for (const [name, preset] of Object.entries(WITNESS_GOSSIP_PRESETS)) {
  const { n, k, fanout, rounds, ...config } = preset;
  const honest = cp('honest');
  const single = runExperimentalWitnessGossip({ nodes: mkNodes(n, 0),
    views: Array(n).fill(honest), checkpoints: [honest], operatorKeyPair: operator,
    fanout, rounds, seed: 7, config: { k, ...config }, acknowledgeExperimental: true });
  console.log(JSON.stringify({ preset: name, scenario: 'single-fork',
    guard: single.guard.status, warnings: single.parameters.warnings,
    contacts: single.contacts, quorum: single.certificates[0].quorum,
    cosignatures: single.certificates[0].count }));
  const a = cp('fork-a'), b = cp('fork-b');
  const split = runExperimentalWitnessGossip({ nodes: mkNodes(n, 3),
    views: Array.from({ length: n }, (_, i) => (i % 2 ? b : a)),
    checkpoints: [a, b], operatorKeyPair: operator,
    fanout, rounds, seed: 11, config: { k, ...config }, acknowledgeExperimental: true });
  console.log(JSON.stringify({ preset: name, scenario: 'split-view, 3 malicious',
    guard: split.guard.status, contacts: split.contacts,
    detectedSplit: `${split.detectedSplit}/${split.honestNodes} honest`,
    quorums: split.certificates.map((c) => c.quorum),
    cosignatures: split.certificates.map((c) => c.count),
    equivocationEvidence: !!split.equivocationEvidence }));
  // Disconnect/recovery: 4 honest nodes offline during gossip, then sync.
  const recovered = runExperimentalWitnessGossip({ nodes: mkNodes(n, 3),
    views: Array.from({ length: n }, (_, i) => (i % 2 ? b : a)),
    checkpoints: [a, b], operatorKeyPair: operator,
    fanout, rounds, seed: 13, config: { k, ...config }, acknowledgeExperimental: true,
    unavailableIndices: [n - 4, n - 3, n - 2, n - 1], recoverBeforeDecision: true });
  console.log(JSON.stringify({ preset: name, scenario: 'split-view + 4 recovered',
    recovered: recovered.recovered, recoveryContacts: recovered.recoveryContacts,
    detectedSplit: `${recovered.detectedSplit}/${recovered.honestNodes} honest`,
    quorums: recovered.certificates.map((c) => c.quorum) }));
  // Partition-aligned split + disconnect, then heal before deciding.
  const half = Math.ceil(n / 2);
  const healedRun = runExperimentalWitnessGossip({ nodes: mkNodes(n, 3),
    views: Array.from({ length: n }, (_, i) => (i < half ? a : b)),
    checkpoints: [a, b], operatorKeyPair: operator,
    fanout, rounds, seed: 17, config: { k, ...config }, acknowledgeExperimental: true,
    unavailableIndices: [n - 4, n - 3, n - 2, n - 1], recoverBeforeDecision: true,
    partitionIndices: Array.from({ length: half }, (_, i) => i),
    healBeforeDecision: true, healFanout: 2 });
  console.log(JSON.stringify({ preset: name, scenario: 'partition split + heal',
    blockedContacts: healedRun.blockedContacts, healContacts: healedRun.healContacts,
    detectedSplit: `${healedRun.detectedSplit}/${healedRun.honestNodes} honest`,
    quorums: healedRun.certificates.map((c) => c.quorum),
    equivocationEvidence: !!healedRun.equivocationEvidence }));
}
