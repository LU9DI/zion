import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { WitnessCosigner, leafHash, merkleRoot } from '../src/witness-cosigning.js';
import { WITNESS_GOSSIP_PRESETS, validateWitnessGossipParameters }
  from '../src/witness-gossip-quorum-experimental.js';
import { ExperimentalWitnessNode, runExperimentalWitnessGossip }
  from '../src/witness-gossip-protocol-experimental.js';

test('guards: 13/8+16/9 fragile, 21/12 robust-conditional, none qualified', () => {
  for (const [name, preset] of Object.entries(WITNESS_GOSSIP_PRESETS)) {
    const r = validateWitnessGossipParameters(preset);
    assert.equal(r.ok, true);
    assert.equal(r.guard.status,
      name === 'experimental21of12' ? 'robust-conditional' : 'fragile');
    assert.equal(r.guard.qualified, false);
    assert.equal(r.requiresAcknowledgement, true);
    assert.ok(r.warnings.includes('finite-contacts-never-qualify'));
  }
  const bad = [
    [{ n: 16, k: 8 }, 'k-not-above-half'],
    [{ n: 16, k: 17 }, 'k-exceeds-n'],
    [{ n: 16, k: 9, malicious: 1 / 3 }, 'malicious-at-or-above-one-third'],
    [{ n: 16, k: 9, optIn: 0.5 }, 'expected-honest-opted-in-below-k'],
    [{ n: 16, k: 9, fanout: 99 }, 'fanout-out-of-range'],
    [{ n: 1, k: 1 }, 'n-out-of-range'],
  ];
  for (const [cfg, error] of bad) {
    const r = validateWitnessGossipParameters(cfg);
    assert.equal(r.ok, false); assert.ok(r.errors.includes(error), error);
  }
  assert.ok(validateWitnessGossipParameters({ n: 16, k: 9, fanout: 0 })
    .warnings.includes('no-gossip-split-undetectable'));
});

test('guards: protocol refuses unsafe parameters even when acknowledged', () => {
  const operator = generateKeyPairSync('ed25519');
  const nodes = Array.from({ length: 16 }, () => new ExperimentalWitnessNode({
    cosigner: new WitnessCosigner(generateKeyPairSync('ed25519')),
    operatorPublicKey: operator.publicKey }));
  const checkpoint = { size: 1, root: merkleRoot([leafHash('honest')]) };
  assert.throws(() => runExperimentalWitnessGossip({ nodes,
    views: nodes.map(() => checkpoint), checkpoints: [checkpoint],
    operatorKeyPair: operator, config: { k: 8, optIn: 1, malicious: 0.25 },
    acknowledgeExperimental: true }), /k-not-above-half/);
});

test('demo: byte-identical across two runs, both presets shown fragile', () => {
  const run = () => execFileSync(process.execPath,
    ['scripts/demo-witness-gossip-experimental.js'], { encoding: 'utf8' });
  const [first, second] = [run(), run()];
  assert.equal(first, second);
  assert.equal(first.trim().split('\n').length, 12);
  assert.ok(first.includes('"scenario":"partition split + heal"'));
  assert.ok(first.includes('"preset":"experimental16of9"'));
  assert.ok(first.includes('"guard":"robust-conditional"'));
  assert.ok(!first.includes('"guard":"qualified"'));
});

// EXPERIMENT -- thresholds pre-fixed in docs (committed before running):
// fanout=2, rounds=6, malicious=0.25; PASS iff 16/9 quorum>0.90 and
// >=13/8+0.03, 16/9 conflict<0.01, 16/9 detection>=0.95.
test('experiment: finite-contact 13/8 vs 16/9 presets', () => {
  const operator = generateKeyPairSync('ed25519');
  const keypairs = Array.from({ length: 16 }, () => generateKeyPairSync('ed25519'));
  const cp = (label) => ({ size: 1, root: merkleRoot([leafHash(label)]) });
  const a = cp('fork-a'), b = cp('fork-b');
  const measure = ({ n, k, fanout, rounds, ...config }) => {
    const rand = (() => { let s = 20261215 >>> 0;
      return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
    const trial = (split) => {
      const nodes = Array.from({ length: n }, (_, i) => new ExperimentalWitnessNode({
        cosigner: new WitnessCosigner(keypairs[i]),
        malicious: rand() < 0.25, operatorPublicKey: operator.publicKey }));
      const views = nodes.map((node) => (!split || node.malicious || rand() < 0.5 ? a : b));
      return runExperimentalWitnessGossip({ nodes, views,
        checkpoints: split ? [a, b] : [a], operatorKeyPair: operator,
        fanout, rounds, seed: Math.floor(rand() * 2 ** 31),
        config: { k, ...config }, acknowledgeExperimental: true });
    };
    let quorum = 0, conflict = 0, det = 0, detN = 0;
    for (let t = 0; t < 1000; t++)
      if (trial(false).certificates[0].honestCosignatures >= k) quorum++;
    for (let t = 0; t < 2000; t++) { const r = trial(true);
      if (r.certificates.every((c) => c.quorum)) conflict++;
      if (r.honestNodes) { det += r.detectedSplit / r.honestNodes; detN++; } }
    return { pHonestQuorum: quorum / 1000, pConflictingQuorums: conflict / 2000,
             meanSplitDetection: det / detN };
  };
  const r13 = measure(WITNESS_GOSSIP_PRESETS.experimental13of8);
  const r16 = measure(WITNESS_GOSSIP_PRESETS.experimental16of9);
  console.log('witness-presets 13/8', JSON.stringify(r13), '16/9', JSON.stringify(r16));
  assert.ok(r16.pHonestQuorum > 0.90, `16/9 quorum ${r16.pHonestQuorum}`);
  assert.ok(r16.pHonestQuorum >= r13.pHonestQuorum + 0.03,
    `margin ${r16.pHonestQuorum - r13.pHonestQuorum}`);
  assert.ok(r16.pConflictingQuorums < 0.01, `16/9 conflict ${r16.pConflictingQuorums}`);
  assert.ok(r16.meanSplitDetection >= 0.95, `16/9 detection ${r16.meanSplitDetection}`);
});
