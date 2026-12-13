// Opt-in demo: experimental multi-node witness gossip protocol.
// Research Preview only -- in-memory transport, no maturity claim.
// Run: npm run demo:witness-gossip
import { generateKeyPairSync } from 'node:crypto';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip }
  from '../src/witness-gossip-protocol-experimental.js';

const operator = generateKeyPairSync('ed25519');
const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
const mkNodes = (malicious) => Array.from({ length: 13 }, (_, i) =>
  new ExperimentalWitnessNode({
    cosigner: new WitnessCosigner(generateKeyPairSync('ed25519')),
    malicious: i < malicious, operatorPublicKey: operator.publicKey }));
const config = { k: 8, optIn: 1, malicious: 0.25 };

const honest = cp('honest');
const single = runExperimentalWitnessGossip({ nodes: mkNodes(0),
  views: Array(13).fill(honest), checkpoints: [honest], operatorKeyPair: operator,
  fanout: 2, rounds: 4, seed: 7, config, acknowledgeExperimental: true });
console.log(JSON.stringify({ scenario: 'single-fork N=13 k=8', guard: single.guard.status,
  contacts: single.contacts, deliveries: single.deliveries,
  quorum: single.certificates[0].quorum, cosignatures: single.certificates[0].count }));

const a = cp('fork-a'), b = cp('fork-b');
const split = runExperimentalWitnessGossip({ nodes: mkNodes(3),
  views: Array.from({ length: 13 }, (_, i) => (i % 2 ? b : a)),
  checkpoints: [a, b], operatorKeyPair: operator,
  fanout: 2, rounds: 4, seed: 11, config, acknowledgeExperimental: true });
console.log(JSON.stringify({ scenario: 'split-view, 3 malicious', guard: split.guard.status,
  contacts: split.contacts, detectedSplit: `${split.detectedSplit}/${split.honestNodes} honest`,
  quorums: split.certificates.map((c) => c.quorum),
  cosignatures: split.certificates.map((c) => c.count),
  equivocationEvidence: !!split.equivocationEvidence }));
