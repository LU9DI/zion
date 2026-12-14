import test from 'node:test';
import { skipWithoutMlDsa } from './helpers/pq-support.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  WitnessCosigner, WitnessGate, consistencyProof, countDualCosigningQuorum,
  leafHash, loadWitnessCheckpoint, merkleRoot, verifyCosigningQuorum,
  verifyDualCosigningQuorum,
} from '../src/witness-cosigning.js';

const leaves = Array.from({ length: 8 }, (_, i) => leafHash(`leaf-${i}`));
const cp = n => ({ size: n, root: merkleRoot(leaves.slice(0, n)) });
const dualWitness = () => {
  const ed = generateKeyPairSync('ed25519');
  const ml = generateKeyPairSync('ml-dsa-65');
  const cosigner = new WitnessCosigner({ ...ed,
    mlDsaPrivateKey: ml.privateKey, mlDsaPublicKey: ml.publicKey });
  return { cosigner, pinned: { publicKey: ed.publicKey, mlDsaPublicKey: ml.publicKey },
    ed, ml };
};
const flip = buf => { const b = Buffer.from(buf); b[0] ^= 1; return b; };
const median = xs => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

test('cycle3: dual quorum 3-of-5 exact, overhead measured', skipWithoutMlDsa, (t) => {
  const ws = Array.from({ length: 5 }, dualWitness);
  const sigs = ws.map(w => w.cosigner.cosignDual(cp(8), []));
  const pinned = ws.map(w => w.pinned);
  assert.equal(sigs[0].mlDsaSignature.length, 3309);
  assert.equal(countDualCosigningQuorum(cp(8), sigs, pinned), 5);
  assert.equal(verifyDualCosigningQuorum(cp(8), sigs.slice(0, 3), pinned, 3), true);
  assert.equal(verifyDualCosigningQuorum(cp(8), sigs.slice(0, 2), pinned, 3), false);
  const times = [];
  const timed = Array.from({ length: 11 }, dualWitness);
  for (const w of timed) {
    const s = performance.now();
    const sig = w.cosigner.cosignDual(cp(8), []);
    countDualCosigningQuorum(cp(8), [sig], [w.pinned]);
    times.push(performance.now() - s);
  }
  t.diagnostic(`dual cosig bytes ed=64 mlDsa=3309; median cosign+count1 ${median(times).toFixed(3)}ms`);
});

test('cycle3: tamper/downgrade never counts; rollback/fork refused', skipWithoutMlDsa, () => {
  const ws = Array.from({ length: 3 }, dualWitness);
  const sigs = ws.map(w => w.cosigner.cosignDual(cp(8), []));
  const pinned = ws.map(w => w.pinned);
  const bad = [
    { ...sigs[0], ed25519Signature: flip(sigs[0].ed25519Signature) },
    { ...sigs[0], mlDsaSignature: flip(sigs[0].mlDsaSignature) },
    { ...sigs[0], mlDsaKeyId: ws[1].cosigner.mlDsaKeyId },
    sigs[0].ed25519Signature, // Ed-only v1-style presentation
    { version: 2, mlDsaKeyId: sigs[0].mlDsaKeyId,
      ed25519Signature: sigs[0].ed25519Signature }, // stripped ML-DSA half
  ];
  for (const cosig of bad) {
    assert.equal(countDualCosigningQuorum(cp(8), [cosig], pinned), 0);
  }
  // Swapped ML-DSA pinned key, duplicate witness, retargeted checkpoint.
  const swapped = [{ publicKey: pinned[0].publicKey,
    mlDsaPublicKey: pinned[1].mlDsaPublicKey }, ...pinned.slice(1)];
  assert.equal(countDualCosigningQuorum(cp(8), [sigs[0]], swapped), 0);
  assert.equal(countDualCosigningQuorum(cp(8), [sigs[0], sigs[0]], pinned), 1);
  assert.equal(verifyDualCosigningQuorum(cp(8), [sigs[0], sigs[0]], pinned, 2), false);
  assert.equal(countDualCosigningQuorum(cp(7), sigs, pinned), 0);
  assert.equal(countDualCosigningQuorum(
    { size: 8, root: leafHash('evil') }, sigs, pinned), 0);
  // Anti-rollback/fork in dual mode; default Ed-only control intact.
  const w = dualWitness();
  w.cosigner.cosignDual(cp(3), []);
  assert.throws(() => w.cosigner.cosignDual(cp(2), []), /rollback/);
  const fork = [...leaves.slice(0, 7), leafHash('evil')];
  assert.throws(() => w.cosigner.cosignDual(
    { size: 8, root: merkleRoot(fork) }, []), /fork/);
  w.cosigner.cosignDual(cp(8), consistencyProof(3, leaves.slice(0, 8)));
  const plain = new WitnessCosigner(generateKeyPairSync('ed25519'));
  const plainSig = plain.cosign(cp(8), []);
  assert.equal(verifyCosigningQuorum(cp(8), [plainSig], [plain.publicKey], 1), true);
  assert.throws(() => plain.cosignDual(cp(8), []), /not configured/);
  // Half/mismatched ML-DSA pair fails closed at construction.
  const ed = generateKeyPairSync('ed25519');
  const mlA = generateKeyPairSync('ml-dsa-65');
  const mlB = generateKeyPairSync('ml-dsa-65');
  assert.throws(() => new WitnessCosigner({ ...ed,
    mlDsaPrivateKey: mlA.privateKey }), /both/);
  assert.throws(() => new WitnessCosigner({ ...ed,
    mlDsaPrivateKey: mlA.privateKey, mlDsaPublicKey: mlB.publicKey }), /mismatch/);
});

test('cycle3: gate dual cosign persists before replying, restart refuses rollback', skipWithoutMlDsa, () => {
  const path = join(mkdtempSync(join(tmpdir(), 'zion-witness-dual-')), 'cp.json');
  const ed = generateKeyPairSync('ed25519');
  const ml = generateKeyPairSync('ml-dsa-65');
  const keys = { ...ed, mlDsaPrivateKey: ml.privateKey, mlDsaPublicKey: ml.publicKey };
  const gate = new WitnessGate({ ...keys, checkpointPath: path });
  const sig = gate.cosignDual(cp(3), []);
  assert.deepEqual(loadWitnessCheckpoint(path), cp(3));
  assert.equal(countDualCosigningQuorum(cp(3), [sig],
    [{ publicKey: ed.publicKey, mlDsaPublicKey: ml.publicKey }]), 1);
  const restarted = new WitnessGate({ ...keys, checkpointPath: path });
  assert.throws(() => restarted.cosignDual(cp(2), []), /rollback/);
  restarted.cosignDual(cp(8), consistencyProof(3, leaves.slice(0, 8)));
  assert.deepEqual(loadWitnessCheckpoint(path), cp(8));
});

test('regression: real dual gate passes anchor-bridge exact-shape preflight', skipWithoutMlDsa, async () => {
  // bc98956 added mlDsa* own fields to WitnessCosigner; the bridge
  // exact-shape allowlist did not know them and rejected every real
  // gate (56/118 bridge tests) as 'witness gate malformed'.
  const { createHash } = await import('node:crypto');
  const { mkdirSync, writeFileSync } = await import('node:fs');
  const { NotificationRecoveryTrustRegistry } =
    await import('../src/notification-recovery-trust-registry.js');
  const { createWitnessedCheckpoint, verifyWitnessedCheckpoint } =
    await import('../src/witness-anchor-bridge.js');
  const now = Date.parse('2026-12-12T12:00:00.000Z');
  const root = mkdtempSync(join(tmpdir(), 'zion-dual-bridge-'));
  mkdirSync(join(root, 'trust'), { recursive: true });
  const registryPath = join(root, 'trust', 'registry.json');
  const empty = { schemaVersion: 1, revision: 0, keys: {}, events: [] };
  empty.stateSha256 = createHash('sha256').update(JSON.stringify(empty)).digest('hex');
  writeFileSync(registryPath, JSON.stringify(empty));
  const registry = new NotificationRecoveryTrustRegistry({ statePath: registryPath });
  registry.trustKey({ keyId: 'operator-a',
    publicKey: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }),
    actor: 'test-admin', reason: 'Advance registry for dual bridge regression.', now });
  const anchor = generateKeyPairSync('ed25519');
  const ed = generateKeyPairSync('ed25519');
  const ml = generateKeyPairSync('ml-dsa-65');
  const gate = new WitnessGate({ privateKey: ed.privateKey, publicKey: ed.publicKey,
    mlDsaPrivateKey: ml.privateKey, mlDsaPublicKey: ml.publicKey,
    checkpointPath: join(root, 'witness-checkpoint.json') });
  const first = createWitnessedCheckpoint({ witnessGate: gate, registryPath,
    signerKeyId: 'anchor-key', privateKey: anchor.privateKey, issuedAt: now });
  assert.equal(first.witness.size, 1);
  assert.equal(verifyWitnessedCheckpoint(first, { registryPath,
    publicKey: anchor.publicKey, witnessPublicKeys: [ed.publicKey], now }).valid, true);
});
