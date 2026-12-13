import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NotificationRecoveryTrustRegistry } from '../src/notification-recovery-trust-registry.js';
import { WitnessGate } from '../src/witness-cosigning.js';
import {
  createWitnessedCheckpoint, verifyWitnessedCheckpoint,
} from '../src/witness-anchor-bridge.js';

const now = Date.parse('2026-12-12T12:00:00.000Z');
function setup() {
  const root = mkdtempSync(join(tmpdir(), 'zion-witness-bridge-'));
  const registryPath = join(root, 'trust', 'registry.json');
  mkdirSync(join(root, 'trust'), { recursive: true });
  const empty = { schemaVersion: 1, revision: 0, keys: {}, events: [] };
  empty.stateSha256 = createHash('sha256').update(JSON.stringify(empty)).digest('hex');
  writeFileSync(registryPath, JSON.stringify(empty));
  const registry = new NotificationRecoveryTrustRegistry({ statePath: registryPath });
  const anchor = generateKeyPairSync('ed25519');
  const witness = generateKeyPairSync('ed25519');
  const gate = new WitnessGate({
    privateKey: witness.privateKey, publicKey: witness.publicKey,
    checkpointPath: join(root, 'witness-checkpoint.json'),
  });
  const trust = (keyId, at) => registry.trustKey({
    keyId,
    publicKey: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }),
    actor: 'test-admin', reason: 'Advance registry for witness bridge test.', now: at,
  });
  const create = (previousCheckpoint) => createWitnessedCheckpoint({
    witnessGate: gate, registryPath, signerKeyId: 'anchor-key',
    privateKey: anchor.privateKey, issuedAt: now, previousCheckpoint,
  });
  return { root, registryPath, registry, anchor, witness, gate, trust, create };
}

test('witnessed checkpoint verifies and advances with the event log', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  assert.equal(first.witness.size, 1);
  assert.equal(verifyWitnessedCheckpoint(first, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  }).valid, true);
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  assert.equal(second.witness.size, 2);
  assert.equal(ctx.gate.last.size, 2);
});

test('forked event log is refused by the witness, fail-closed', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  ctx.create();
  // Rewrite history: a different first event with a self-consistent
  // registry digest. The anchor alone would sign it; the witness
  // remembers the original root and refuses the fork.
  const forked = {
    schemaVersion: 1, revision: 1, keys: {},
    events: [{ eventHash: 'a'.repeat(64) }],
  };
  forked.stateSha256 = createHash('sha256').update(JSON.stringify(forked)).digest('hex');
  writeFileSync(ctx.registryPath, JSON.stringify(forked));
  assert.throws(() => ctx.create(), /fork|inconsistent|equivocation/);
});

test('rollback to an empty log is refused', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  ctx.create();
  const empty = { schemaVersion: 1, revision: 0, keys: {}, events: [] };
  empty.stateSha256 = createHash('sha256').update(JSON.stringify(empty)).digest('hex');
  writeFileSync(ctx.registryPath, JSON.stringify(empty));
  assert.throws(() => ctx.create(), /rollback/);
});

test('tampered cosignature does not verify', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const envelope = ctx.create();
  const bad = {
    checkpoint: envelope.checkpoint,
    witness: { ...envelope.witness, cosignature: Buffer.alloc(64, 7).toString('base64') },
  };
  assert.equal(verifyWitnessedCheckpoint(bad, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  }).valid, false);
});

test('verify binds witness root to the actual registry, fail-closed', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const envelope = ctx.create();
  const opts = {
    publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  // No registry: cannot bind, refuse.
  assert.equal(verifyWitnessedCheckpoint(envelope, opts).code,
    'witness-registry-required');
  // Log advanced after cosigning: size/root no longer match.
  ctx.trust('operator-b', now + 1);
  assert.equal(verifyWitnessedCheckpoint(envelope, {
    ...opts, registryPath: ctx.registryPath,
  }).code, 'witness-registry-mismatch');
});
