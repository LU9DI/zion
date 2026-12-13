import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { chmodSync, linkSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NotificationRecoveryTrustRegistry } from '../src/notification-recovery-trust-registry.js';
import {
  WitnessGate, saveWitnessCheckpoint,
} from '../src/witness-cosigning.js';
import {
  createWitnessedCheckpoint, verifyCheckpointPolicy, verifyWitnessedCheckpoint,
  createCheckpointWithEnvPolicy,
  verifyCheckpointWithEnvPolicy, witnessPolicyFromEnv,
  verifyCheckpointChainWithEnvPolicy,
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
  // Log advanced after cosigning: the witnessed prefix still binds.
  ctx.trust('operator-b', now + 1);
  assert.equal(verifyWitnessedCheckpoint(envelope, {
    ...opts, registryPath: ctx.registryPath,
  }).valid, true);
  // A registry shorter than the witnessed size (rollback) mismatches.
  const other = setup();
  assert.equal(verifyWitnessedCheckpoint(envelope, {
    ...opts, registryPath: other.registryPath,
  }).code, 'witness-registry-mismatch');
});

test('multi-witness quorum envelope verifies at quorum 2, not 3', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const witness2 = generateKeyPairSync('ed25519');
  const gate2 = new WitnessGate({
    privateKey: witness2.privateKey, publicKey: witness2.publicKey,
    checkpointPath: join(ctx.root, 'witness2-checkpoint.json'),
  });
  const envelope = createWitnessedCheckpoint({
    witnessGates: [ctx.gate, gate2], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  });
  assert.equal(envelope.witness.cosignatures.length, 2);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey, witness2.publicKey], now,
  };
  assert.equal(verifyWitnessedCheckpoint(envelope,
    { ...opts, quorum: 2 }).valid, true);
  assert.equal(verifyWitnessedCheckpoint(envelope,
    { ...opts, quorum: 3 }).valid, false);
  // One witness alone does not meet quorum 2.
  const single = { checkpoint: envelope.checkpoint,
    witness: { ...envelope.witness,
      cosignatures: [envelope.witness.cosignatures[0]] } };
  assert.equal(verifyWitnessedCheckpoint(single,
    { ...opts, quorum: 2 }).valid, false);
});

test('quorum preflight: a forked later gate leaves earlier gates unadvanced', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const witness2 = generateKeyPairSync('ed25519');
  const forkedPath = join(ctx.root, 'witness2-checkpoint.json');
  // Gate 2 remembers a different root at the same size: a fork.
  saveWitnessCheckpoint(forkedPath,
    { size: 1, root: Buffer.alloc(32, 7) });
  const gate2 = new WitnessGate({
    privateKey: witness2.privateKey, publicKey: witness2.publicKey,
    checkpointPath: forkedPath,
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [ctx.gate, gate2], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /fork refused/);
  assert.equal(ctx.gate.last, null);
  // The same gate twice can never fill a quorum.
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [ctx.gate, ctx.gate], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(ctx.gate.last, null);
});

test('witnessed checkpoint still verifies after the log grows (prefix)', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  ctx.trust('operator-c', now + 2);
  assert.equal(verifyWitnessedCheckpoint(first, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  }).valid, true);
});

test('witnessed transition verifies extension, refuses rollback', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const reissued = ctx.create(first.checkpoint);
  ctx.trust('operator-b', now + 1);
  ctx.trust('operator-c', now + 2);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const advance = verifyWitnessedCheckpointTransition(first, second, opts);
  assert.equal(advance.valid, true);
  assert.equal(advance.from, 1);
  assert.equal(advance.to, 3);
  // The reverse direction is a rollback, never a valid transition.
  assert.equal(verifyWitnessedCheckpointTransition(second, first, opts).code,
    'witness-transition-rollback');
  // Same envelope is a trivially consistent transition.
  assert.equal(verifyWitnessedCheckpointTransition(first, first, opts).valid,
    true);
  // Same-size reissue under new metadata is refused.
  assert.equal(reissued.witness.size, first.witness.size);
  assert.equal(
    verifyWitnessedCheckpointTransition(first, reissued, opts).code,
    'witness-transition-same-size-reissue');
});

test('witnessed transition rejects a tampered successor root', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const forged = { checkpoint: second.checkpoint,
    witness: { ...second.witness, root: 'b'.repeat(64) } };
  assert.equal(verifyWitnessedCheckpointTransition(first, forged, opts).valid,
    false);
  // A successor claiming a larger size than the log holds mismatches.
  const inflated = { checkpoint: second.checkpoint,
    witness: { ...second.witness, size: second.witness.size + 5 } };
  assert.equal(
    verifyWitnessedCheckpointTransition(first, inflated, opts).valid, false);
});

test('requireWitness policy refuses bare checkpoints, legacy path intact', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const envelope = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  assert.equal(verifyCheckpointPolicy(envelope, { requireWitness: true, ...opts }).valid, true);
  assert.deepEqual(
    verifyCheckpointPolicy(envelope.checkpoint, { requireWitness: true, ...opts }),
    { valid: false, code: 'witness-required' });
  assert.equal(verifyCheckpointPolicy(envelope.checkpoint, opts).valid, true);
  assert.equal(
    verifyCheckpointPolicy(envelope, { requireWitness: 'yes', ...opts }).code,
    'witness-policy-malformed');
  // minWitnesses is a quorum floor: one witness cannot meet a
  // two-witness policy, and it implies requireWitness for bare input.
  assert.equal(verifyCheckpointPolicy(envelope, { minWitnesses: 1, ...opts }).valid, true);
  assert.equal(
    verifyCheckpointPolicy(envelope, { minWitnesses: 2, ...opts }).code,
    'witness-quorum-not-met');
  assert.deepEqual(
    verifyCheckpointPolicy(envelope.checkpoint, { minWitnesses: 1, ...opts }),
    { valid: false, code: 'witness-required' });
  assert.equal(
    verifyCheckpointPolicy(envelope, { minWitnesses: 1.5, ...opts }).code,
    'witness-policy-malformed');
  // Non-enumerable policy fields bind exactly as enumerable ones:
  // a hidden malformed quorum must not be dropped into defaults,
  // and hidden verify opts must still verify the envelope.
  const hiddenBad = { ...opts };
  Object.defineProperty(hiddenBad, 'quorum', { value: 'x' });
  assert.equal(verifyCheckpointPolicy(envelope, hiddenBad).code,
    'witness-quorum-malformed');
  const hiddenOpts = {};
  for (const [k, v] of Object.entries(opts))
    Object.defineProperty(hiddenOpts, k, { value: v });
  assert.equal(verifyCheckpointPolicy(envelope, hiddenOpts).valid, true);
});

test('witnessPolicyFromEnv is strict and fail-closed', () => {
  assert.deepEqual(witnessPolicyFromEnv({}),
    { requireWitness: false, minWitnesses: 0 });
  assert.deepEqual(
    witnessPolicyFromEnv({ ZION_REQUIRE_WITNESS: 'true', ZION_MIN_WITNESSES: '2' }),
    { requireWitness: true, minWitnesses: 2 });
  assert.deepEqual(witnessPolicyFromEnv({ ZION_REQUIRE_WITNESS: '0' }),
    { requireWitness: false, minWitnesses: 0 });
  // Malformed values never silently downgrade to unwitnessed.
  for (const env of [
    { ZION_REQUIRE_WITNESS: 'yes' }, { ZION_REQUIRE_WITNESS: '' },
    { ZION_MIN_WITNESSES: '-1' }, { ZION_MIN_WITNESSES: '1.5' },
    { ZION_MIN_WITNESSES: '17' }, { ZION_MIN_WITNESSES: ' 2' },
  ]) assert.throws(() => witnessPolicyFromEnv(env), TypeError);
  assert.throws(() => witnessPolicyFromEnv(null), TypeError);
});

test('env policy is a floor caller opts cannot lower', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const envelope = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  // Deployment flipped to witnessed-by-default: bare checkpoint is
  // refused even when caller opts try to turn the requirement off.
  assert.deepEqual(
    verifyCheckpointWithEnvPolicy(envelope.checkpoint,
      { ZION_REQUIRE_WITNESS: '1' }, { requireWitness: false, ...opts }),
    { valid: false, code: 'witness-required' });
  assert.equal(verifyCheckpointWithEnvPolicy(envelope,
    { ZION_REQUIRE_WITNESS: '1' }, opts).valid, true);
  // Non-enumerable verify opts bind on the env path too, never
  // dropped by the caller-opts snapshot into missing defaults.
  const hiddenOpts = {};
  for (const [k, v] of Object.entries(opts))
    Object.defineProperty(hiddenOpts, k, { value: v });
  assert.equal(verifyCheckpointWithEnvPolicy(envelope,
    { ZION_REQUIRE_WITNESS: '1' }, hiddenOpts).valid, true);
  // Env quorum floor binds too; empty env keeps the legacy path.
  assert.equal(verifyCheckpointWithEnvPolicy(envelope,
    { ZION_MIN_WITNESSES: '2' }, opts).code, 'witness-quorum-not-met');
  assert.equal(verifyCheckpointWithEnvPolicy(
    envelope.checkpoint, {}, opts).valid, true);
  assert.throws(() => verifyCheckpointWithEnvPolicy(
    envelope, { ZION_REQUIRE_WITNESS: 'yes' }, opts), TypeError);
});

test('env policy binds checkpoint creation, floor before persist', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const args = {
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  };
  // No policy, no gates: legacy bare checkpoint unchanged.
  assert.equal(createCheckpointWithEnvPolicy(args, {}).auditHeadSha256,
    ctx.create().checkpoint.auditHeadSha256);
  // Deployment requires witness: bare creation refused, and a
  // quorum floor above the supplied gates refuses before the gate
  // persists anything.
  assert.throws(() => createCheckpointWithEnvPolicy(
    args, { ZION_REQUIRE_WITNESS: '1' }), TypeError);
  const before = ctx.gate.last;
  assert.throws(() => createCheckpointWithEnvPolicy(
    { ...args, witnessGate: ctx.gate }, { ZION_MIN_WITNESSES: '2' }),
    TypeError);
  assert.equal(ctx.gate.last, before);
  assert.throws(() => createCheckpointWithEnvPolicy(
    args, { ZION_REQUIRE_WITNESS: 'yes' }), TypeError);
  // Caller-declared policy binds creation without env policy, and a
  // malformed caller policy throws instead of minting bare.
  assert.throws(() => createCheckpointWithEnvPolicy(
    { ...args, requireWitness: true }, {}), TypeError);
  assert.throws(() => createCheckpointWithEnvPolicy(
    { ...args, witnessGate: ctx.gate, minWitnesses: 2 }, {}), TypeError);
  assert.equal(ctx.gate.last, before);
  assert.throws(() => createCheckpointWithEnvPolicy(
    { ...args, minWitnesses: '2' }, {}), TypeError);
  assert.throws(() => createCheckpointWithEnvPolicy(
    { ...args, requireWitness: 'yes' }, {}), TypeError);
  // Satisfied floor creates a witnessed envelope that verifies.
  const envelope = createCheckpointWithEnvPolicy(
    { ...args, witnessGate: ctx.gate }, { ZION_REQUIRE_WITNESS: '1' });
  assert.equal(verifyCheckpointWithEnvPolicy(envelope,
    { ZION_REQUIRE_WITNESS: '1' }, {
      registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
      witnessPublicKeys: [ctx.witness.publicKey], now,
    }).valid, true);
});

test('env policy binds checkpoint transitions on both endpoints', async () => {
  const { verifyCheckpointTransitionWithEnvPolicy } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  // Satisfied policy verifies the extension; no policy is unchanged.
  assert.equal(verifyCheckpointTransitionWithEnvPolicy(
    first, second, { ZION_REQUIRE_WITNESS: '1' }, opts).valid, true);
  assert.equal(verifyCheckpointTransitionWithEnvPolicy(
    first, second, {}, opts).valid, true);
  // A bare endpoint cannot slip through the transition path.
  assert.equal(verifyCheckpointTransitionWithEnvPolicy(
    first.checkpoint, second, { ZION_REQUIRE_WITNESS: '1' }, opts).code,
    'witness-required');
  assert.equal(verifyCheckpointTransitionWithEnvPolicy(
    first, second.checkpoint, { ZION_REQUIRE_WITNESS: '1' }, opts).code,
    'witness-required');
  // Quorum floor applies to the transition; malformed env throws.
  assert.equal(verifyCheckpointTransitionWithEnvPolicy(
    first, second, { ZION_MIN_WITNESSES: '2' }, opts).valid, false);
  assert.throws(() => verifyCheckpointTransitionWithEnvPolicy(
    first, second, { ZION_REQUIRE_WITNESS: 'yes' }, opts), TypeError);
  // Caller-side requireWitness binds too, even with no env policy:
  // a bare endpoint must not slip through on opts alone.
  assert.equal(verifyCheckpointTransitionWithEnvPolicy(
    first.checkpoint, second, {}, { ...opts, requireWitness: true }).code,
    'witness-required');
  assert.equal(verifyCheckpointTransitionWithEnvPolicy(
    first, second, {}, { ...opts, requireWitness: true }).valid, true);
  // Malformed caller policy opts fail closed, never read as no floor.
  for (const bad of [{ minWitnesses: '2' }, { minWitnesses: -1 },
    { minWitnesses: 17 }, { minWitnesses: 1.5 },
    { requireWitness: 'yes' }]) {
    assert.equal(verifyCheckpointTransitionWithEnvPolicy(
      first, second, {}, { ...opts, ...bad }).code,
      'witness-policy-malformed');
  }
});

test('malformed quorum and negative witness size fail closed', async () => {
  const { verifyWitnessedCheckpoint, verifyCheckpointPolicy } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const envelope = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  for (const quorum of [0, -1, 1.5, '1', Number.NaN, 17]) {
    assert.equal(verifyWitnessedCheckpoint(
      envelope, { ...opts, quorum }).code, 'witness-quorum-malformed');
    assert.equal(verifyCheckpointPolicy(
      envelope, { ...opts, quorum }).code, 'witness-quorum-malformed');
  }
  const negative = { ...envelope,
    witness: { ...envelope.witness, size: -1 } };
  assert.equal(verifyWitnessedCheckpoint(negative, opts).code,
    'witness-envelope-malformed');
  assert.equal(verifyWitnessedCheckpoint(envelope, opts).valid, true);
});

test('witnessed transition refuses silent signer change', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = createWitnessedCheckpoint({
    witnessGate: ctx.gate, registryPath: ctx.registryPath,
    signerKeyId: 'other-anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now, previousCheckpoint: first.checkpoint,
  });
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  assert.equal(verifyWitnessedCheckpoint(second, opts).valid, true);
  assert.equal(
    verifyWitnessedCheckpointTransition(first, second, opts).code,
    'witness-transition-signer-change');
});

test('witnessed transition refuses backdated successor', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const backdated = createWitnessedCheckpoint({
    witnessGate: ctx.gate, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now - 60_000, previousCheckpoint: first.checkpoint,
  });
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  assert.equal(verifyWitnessedCheckpoint(backdated, opts).valid, true);
  assert.equal(
    verifyWitnessedCheckpointTransition(first, backdated, opts).code,
    'witness-transition-time-rollback');
});

test('witnessed chain verifies in order, refuses reversed chain', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  assert.equal(
    verifyWitnessedCheckpointChain([first, second], opts).valid, true);
  assert.equal(
    verifyWitnessedCheckpointChain([first], opts).valid, true);
  assert.equal(
    verifyWitnessedCheckpointChain([], opts).code,
    'witness-chain-malformed');
  const reversed = verifyWitnessedCheckpointChain([second, first], opts);
  assert.equal(reversed.valid, false);
  assert.equal(reversed.index, 1);
});

test('chain env policy binds every link, bare link refused with index', async () => {
  const { verifyCheckpointChainWithEnvPolicy } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  assert.equal(verifyCheckpointChainWithEnvPolicy(
    [first, second], { ZION_REQUIRE_WITNESS: '1' }, opts).valid, true);
  const bare = { checkpoint: second.checkpoint };
  const refused = verifyCheckpointChainWithEnvPolicy(
    [first, bare], { ZION_REQUIRE_WITNESS: '1' }, opts);
  assert.equal(refused.code, 'witness-required');
  assert.equal(refused.index, 1);
  assert.equal(verifyCheckpointChainWithEnvPolicy(
    [first, second], { ZION_MIN_WITNESSES: '2' }, opts).valid, false);
  assert.throws(() => verifyCheckpointChainWithEnvPolicy(
    [first], { ZION_REQUIRE_WITNESS: 'maybe' }, opts));
});

test('malformed opts fail closed, never crash the verifier', async () => {
  const { verifyWitnessedCheckpointChain,
    verifyWitnessedCheckpointTransition,
    verifyCheckpointChainWithEnvPolicy,
    verifyCheckpointTransitionWithEnvPolicy,
    verifyCheckpointWithEnvPolicy } =
    await import('../src/witness-anchor-bridge.js');
  for (const bad of [null, 'opts', 42, []]) {
    assert.equal(verifyWitnessedCheckpointChain([], bad).code,
      'witness-policy-malformed');
    assert.equal(verifyWitnessedCheckpointTransition(null, null, bad).code,
      'witness-policy-malformed');
    assert.equal(verifyCheckpointChainWithEnvPolicy([], {}, bad).code,
      'witness-policy-malformed');
    assert.equal(
      verifyCheckpointTransitionWithEnvPolicy(null, null, {}, bad).code,
      'witness-policy-malformed');
    assert.equal(verifyCheckpointWithEnvPolicy(null, {}, bad).code,
      'witness-policy-malformed');
    assert.equal(verifyWitnessedCheckpoint(null, bad).code,
      'witness-policy-malformed');
    assert.equal(verifyCheckpointPolicy(null, bad).code,
      'witness-policy-malformed');
  }
});

test('advancing successor without chain linkage is refused', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const unlinked = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const refused = verifyWitnessedCheckpointTransition(first, unlinked, opts);
  assert.equal(refused.valid, false);
  assert.equal(refused.code, 'witness-transition-chain-break');
});

test('verified chain reports a pinnable tip', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const chain = verifyWitnessedCheckpointChain([first, second], opts);
  assert.equal(chain.valid, true);
  assert.equal(chain.tip.size, second.witness.size);
  assert.equal(chain.tip.root, second.witness.root);
  assert.match(chain.tip.checkpointSha256, /^[0-9a-f]{64}$/);
  const single = verifyWitnessedCheckpointChain([first], opts);
  assert.equal(single.tip.size, first.witness.size);
  assert.notEqual(single.tip.checkpointSha256,
    chain.tip.checkpointSha256);
});

test('pinned tip refuses forked or truncated chain', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const chain = verifyWitnessedCheckpointChain([first, second], opts);
  assert.equal(chain.valid, true);
  const pinned = { ...opts, pinnedTip: chain.tip };
  assert.equal(
    verifyWitnessedCheckpointChain([first, second], pinned).valid,
    true);
  // Truncated history no longer contains the pinned checkpoint.
  const truncated = verifyWitnessedCheckpointChain([first], pinned);
  assert.equal(truncated.valid, false);
  assert.equal(truncated.code, 'witness-chain-tip-mismatch');
  // Malformed pin fails closed, never ignored.
  const malformed = verifyWitnessedCheckpointChain([first, second],
    { ...opts, pinnedTip: { size: '2' } });
  assert.equal(malformed.code, 'witness-policy-malformed');
});

test('chain refuses duplicate envelope padding', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const dup = verifyWitnessedCheckpointChain([first, first], opts);
  assert.equal(dup.valid, false);
  assert.equal(dup.code, 'witness-chain-duplicate');
  assert.equal(dup.index, 1);
});

test('chain refuses non-envelope entry at its index', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  for (const bad of [null, 'x', [], { checkpoint: 'x' }]) {
    const r = verifyWitnessedCheckpointChain([first, bad], opts);
    assert.equal(r.valid, false);
    assert.equal(r.code, 'witness-chain-malformed');
    assert.equal(r.index, 1);
  }
});

test('chain refuses throwing checkpoint getter at its index', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  const evil = {};
  Object.defineProperty(evil, 'checkpoint', {
    get() { throw new Error('boom'); },
  });
  const r = verifyWitnessedCheckpointChain([first, evil], {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-chain-malformed');
  assert.equal(r.index, 1);
});

test('pinned tip refuses throwing witness getter', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  const evil = { checkpoint: first.checkpoint };
  Object.defineProperty(evil, 'witness', {
    get() { throw new Error('boom'); },
  });
  const pin = { size: first.witness.size, root: first.witness.root,
    checkpointSha256: 'a'.repeat(64) };
  const r = verifyWitnessedCheckpointChain([evil], {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now, pinnedTip: pin,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-chain-malformed');
});

test('pinned tip refuses throwing pin getter', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  const pin = { root: first.witness.root,
    checkpointSha256: 'a'.repeat(64) };
  Object.defineProperty(pin, 'size', {
    get() { throw new Error('boom'); },
  });
  const r = verifyWitnessedCheckpointChain([first], {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now, pinnedTip: pin,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-policy-malformed');
});

test('env policy refuses throwing witness getter without crashing', async () => {
  const { verifyCheckpointChainWithEnvPolicy,
    verifyCheckpointTransitionWithEnvPolicy, verifyCheckpointWithEnvPolicy } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  const evil = { checkpoint: first.checkpoint };
  Object.defineProperty(evil, 'witness', {
    get() { throw new Error('boom'); },
  });
  const env = { ZION_REQUIRE_WITNESS: '1' };
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  assert.equal(verifyCheckpointWithEnvPolicy(evil, env, opts).code,
    'witness-required');
  assert.equal(
    verifyCheckpointTransitionWithEnvPolicy(first, evil, env, opts).code,
    'witness-required');
  const chain = verifyCheckpointChainWithEnvPolicy([first, evil], env, opts);
  assert.equal(chain.code, 'witness-required');
  assert.equal(chain.index, 1);
});

test('verify refuses throwing witness getter without crashing', async () => {
  const { verifyWitnessedCheckpoint } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  const evil = { checkpoint: first.checkpoint };
  Object.defineProperty(evil, 'witness', {
    get() { throw new Error('boom'); },
  });
  const r = verifyWitnessedCheckpoint(evil, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-envelope-malformed');
});

test('verify refuses throwing checkpoint getter without crashing', async () => {
  const { verifyWitnessedCheckpoint } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  const evil = { witness: first.witness };
  Object.defineProperty(evil, 'checkpoint', {
    get() { throw new Error('boom'); },
  });
  const r = verifyWitnessedCheckpoint(evil, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-envelope-malformed');
});

test('transition refuses getter turning hostile after verify', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  let calls = 0;
  const evil = { checkpoint: first.checkpoint };
  Object.defineProperty(evil, 'witness', {
    get() {
      calls += 1;
      if (calls > 1) throw new Error('boom');
      return first.witness;
    },
  });
  const r = verifyWitnessedCheckpointTransition(first, evil, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-envelope-malformed');
});

test('chain tip refuses getter turning hostile after verify', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  let calls = 0;
  const evil = { checkpoint: first.checkpoint };
  Object.defineProperty(evil, 'witness', {
    get() {
      calls += 1;
      if (calls > 1) throw new Error('boom');
      return first.witness;
    },
  });
  const r = verifyWitnessedCheckpointChain([evil], {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-chain-malformed');
  assert.equal(r.index, 0);
});

test('verify refuses hostile cosignatures element getter', async () => {
  const { verifyWitnessedCheckpoint } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  const cosignatures = [first.witness.cosignature];
  Object.defineProperty(cosignatures, '0', {
    get() { throw new Error('boom'); },
  });
  const evil = { checkpoint: first.checkpoint,
    witness: { ...first.witness, cosignatures } };
  const r = verifyWitnessedCheckpoint(evil, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-envelope-malformed');
});

test('witnessPolicyFromEnv refuses throwing env getter', () => {
  const env = {};
  Object.defineProperty(env, 'ZION_REQUIRE_WITNESS', {
    get() { throw new Error('boom'); },
  });
  assert.throws(() => witnessPolicyFromEnv(env),
    { name: 'TypeError', message: 'witness policy env must be readable' });
});

test('policy paths refuse throwing policy getter without crashing', () => {
  const opts = {};
  Object.defineProperty(opts, 'requireWitness', {
    get() { throw new Error('boom'); },
  });
  for (const r of [verifyCheckpointPolicy({}, opts),
    verifyCheckpointWithEnvPolicy({}, {}, opts)]) {
    assert.equal(r.valid, false);
    assert.equal(r.code, 'witness-policy-malformed');
  }
});

test('creation refuses throwing witnessGates getter as malformed policy', () => {
  const args = {};
  Object.defineProperty(args, 'witnessGates', {
    get() { throw new Error('boom'); },
  });
  assert.throws(() => createCheckpointWithEnvPolicy(args, {}),
    { name: 'TypeError', message: 'witness policy malformed' });
});

test('env wrappers refuse throwing opts getter without crashing', async () => {
  const { verifyCheckpointTransitionWithEnvPolicy,
    verifyCheckpointChainWithEnvPolicy } =
    await import('../src/witness-anchor-bridge.js');
  const hostile = () => {
    const opts = {};
    Object.defineProperty(opts, 'extra', {
      enumerable: true, get() { throw new Error('boom'); },
    });
    return opts;
  };
  for (const result of [
    verifyCheckpointWithEnvPolicy({}, {}, hostile()),
    verifyCheckpointTransitionWithEnvPolicy({}, {}, {}, hostile()),
    verifyCheckpointChainWithEnvPolicy([], {}, hostile()),
  ]) {
    assert.equal(result.valid, false);
    assert.equal(result.code, 'witness-policy-malformed');
  }
});

test('witnessed creation refuses throwing args getter as malformed', () => {
  const args = {};
  Object.defineProperty(args, 'witnessGate', {
    enumerable: true, get() { throw new Error('boom'); },
  });
  assert.throws(() => createWitnessedCheckpoint(args),
    { name: 'TypeError', message: 'witness gate malformed' });
});

test('witnessed creation refuses throwing gate cosign getter as malformed', () => {
  const gate = {};
  Object.defineProperty(gate, 'cosign', {
    get() { throw new Error('boom'); },
  });
  assert.throws(() => createWitnessedCheckpoint({ witnessGate: gate }),
    { name: 'TypeError', message: 'witness gate malformed' });
});

test('witnessed creation refuses throwing gate identity getter as malformed', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const gate = { cosign: () => Buffer.alloc(64) };
  Object.defineProperty(gate, 'cosigner', {
    get() { throw new Error('boom'); },
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGate: gate, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), { name: 'TypeError', message: 'witness gate malformed' });
});

test('witnessed creation refuses non-buffer cosignature as malformed', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const gate = { cosign: () => ({ toString() { throw new Error('boom'); } }) };
  assert.throws(() => createWitnessedCheckpoint({
    witnessGate: gate, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), { name: 'TypeError', message: 'witness gate malformed' });
});

test('witnessed creation refuses wrong-length cosignature as malformed', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const gate = { cosign: () => Buffer.alloc(63) };
  assert.throws(() => createWitnessedCheckpoint({
    witnessGate: gate, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), { name: 'TypeError', message: 'witness gate malformed' });
});

test('witnessed creation refuses duplicate cosignatures', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const gate = () => ({ cosign: () => Buffer.alloc(64, 7) });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate(), gate()], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), { name: 'TypeError', message: 'witness gate malformed' });
});

test('witnessed creation encodes cosignature bytes, not hostile toString', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const signature = Buffer.alloc(64, 7);
  signature.toString = () => { throw new Error('hostile toString'); };
  const envelope = createWitnessedCheckpoint({
    witnessGate: { cosign: () => signature },
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  });
  assert.equal(envelope.witness.cosignatures[0],
    Buffer.alloc(64, 7).toString('base64'));
});

test('witnessed creation refuses same gate object twice', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const gate = { cosign: () => Buffer.alloc(64, ++calls) };
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate, gate], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses aliased gate state file twice', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const gate = (checkpointPath) => ({
    checkpointPath, cosign: () => Buffer.alloc(64, ++calls),
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate(join(ctx.root, 'state.json')),
      gate(join(ctx.root, 'sub', '..', 'state.json'))],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate state file/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses symlinked gate state file twice', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const stateDir = join(ctx.root, 'state');
  const aliasDir = join(ctx.root, 'state-alias');
  mkdirSync(stateDir);
  symlinkSync(stateDir, aliasDir, 'dir');
  let calls = 0;
  const gate = (checkpointPath) => ({
    checkpointPath, cosign: () => Buffer.alloc(64, ++calls),
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate(join(stateDir, 'state.json')),
      gate(join(aliasDir, 'state.json'))],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate state file/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses hardlinked gate state file twice', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const statePath = join(ctx.root, 'state.json');
  const aliasPath = join(ctx.root, 'state-hardlink.json');
  writeFileSync(statePath, '{}');
  linkSync(statePath, aliasPath);
  let calls = 0;
  const gate = (checkpointPath) => ({
    checkpointPath, cosign: () => Buffer.alloc(64, ++calls),
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate(statePath), gate(aliasPath)],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate state file/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses shared cosign function twice', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [{ cosign }, { cosign }],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses shared cosigner object twice', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosigner = {};
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [
      { cosigner, cosign: () => Buffer.alloc(64, ++calls) },
      { cosigner, cosign: () => Buffer.alloc(64, ++calls) },
    ],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses shared own cosign despite distinct paths', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [
      { cosign, checkpointPath: join(ctx.root, 'a.json') },
      { cosign, checkpointPath: join(ctx.root, 'b.json') },
    ],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses shared prototype cosign despite distinct paths', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const proto = { cosign: () => Buffer.alloc(64, ++calls) };
  const a = Object.assign(Object.create(proto),
    { checkpointPath: join(ctx.root, 'a.json') });
  const b = Object.assign(Object.create(proto),
    { checkpointPath: join(ctx.root, 'b.json') });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [a, b],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses duplicate direct public key', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const gate = (name) => ({
    publicKey: ctx.witness.publicKey,
    checkpointPath: join(ctx.root, name),
    cosign: () => Buffer.alloc(64, ++calls),
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate('a.json'), gate('b.json')],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses duplicate direct key hidden by cosigner key', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const gate = (name) => ({
    // Distinct cosigner keys claimed, but the direct public key is
    // the same witness on both gates: one witness, not a quorum.
    cosigner: { publicKey: generateKeyPairSync('ed25519').publicKey },
    publicKey: ctx.witness.publicKey,
    checkpointPath: join(ctx.root, name),
    cosign: () => Buffer.alloc(64, ++calls),
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate('a.json'), gate('b.json')],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});


test('witnessed creation refuses gates sharing one last-state object', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const last = { size: 0, root: Buffer.alloc(32) };
  const gate = () => ({
    last,
    cosign: () => Buffer.alloc(64, ++calls),
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate(), gate()],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});

test('witnessed creation refuses shared cosigner last-state object', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const last = { size: 0, root: Buffer.alloc(32) };
  const gate = (name) => ({
    cosigner: { last },
    checkpointPath: join(ctx.root, name),
    cosign: () => Buffer.alloc(64, ++calls),
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate('a.json'), gate('b.json')],
    registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});


test('cosigner last-state rollback refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const gates = [
    { checkpointPath: join(ctx.root, 'a.json'),
      cosign: () => Buffer.alloc(64, ++calls) },
    { checkpointPath: join(ctx.root, 'b.json'),
      cosigner: { last: { size: 99, root: Buffer.alloc(32) } },
      cosign: () => Buffer.alloc(64, ++calls) },
  ];
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: gates, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /witness rollback refused/);
  assert.equal(calls, 0);
});

test('malformed gate last-state refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  for (const last of [
    { size: -1, root: Buffer.alloc(32) },
    { size: 1.5, root: Buffer.alloc(32) },
    { size: '1', root: Buffer.alloc(32) },
    { root: Buffer.alloc(32) },
    { size: 1, root: 'x'.repeat(32) },
    { size: 1, root: Buffer.alloc(31) },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [{ last, cosign: () => Buffer.alloc(64, ++calls) }],
      registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
      privateKey: ctx.anchor.privateKey, issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('primitive gate last/path claims refuse before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  for (const gate of [
    { last: 'remembered', cosign },
    { last: 5, cosign },
    { cosigner: { last: true }, cosign },
    { checkpointPath: 123, cosign },
    { cosigner: { checkpointPath: {} }, cosign },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [gate], registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('primitive cosigner claim refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  for (const cosigner of ['witness-1', 5, true]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [{ cosigner, cosign: () => Buffer.alloc(64, ++calls) }],
      registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
      privateKey: ctx.anchor.privateKey, issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('primitive public-key claim refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  for (const gate of [
    { publicKey: 'witness-1', cosign },
    { publicKey: 5, cosign },
    { cosigner: { publicKey: true }, cosign },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [gate], registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('empty/NUL checkpoint-path claim refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  for (const gate of [
    { checkpointPath: '', cosign },
    { cosigner: { checkpointPath: '' }, cosign },
    { checkpointPath: 'state\0.json', cosign },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [gate], registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('directory checkpoint-path claim refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  for (const gate of [
    { checkpointPath: ctx.root, cosign },
    { cosigner: { checkpointPath: '.' }, cosign },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [gate], registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('non-regular checkpoint-path claim refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  for (const gate of [
    { checkpointPath: '/dev/null', cosign },
    { cosigner: { checkpointPath: '/dev/null' }, cosign },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [gate], registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('checkpoint-path under a regular file refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  // registryPath is a regular file: <file>/state.json can never be
  // created (ENOTDIR), so the claim binds no durable state file.
  for (const gate of [
    { checkpointPath: join(ctx.registryPath, 'state.json'), cosign },
    { cosigner: { checkpointPath: join(ctx.registryPath, 'state.json') }, cosign },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [gate], registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('symlink-loop checkpoint-path claim refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  // A symlink loop can never resolve to a durable state file
  // (stat ELOOP); the claim binds nothing and must refuse.
  const loop = join(ctx.root, 'loop-state.json');
  symlinkSync(loop, loop);
  for (const gate of [
    { checkpointPath: loop, cosign },
    { cosigner: { checkpointPath: loop }, cosign },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [gate], registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('trailing-slash checkpoint-path claim refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  // A trailing slash (or /. /.. segment) names a directory, never
  // a durable state file; stat ENOENT must not let it bind nothing.
  for (const suffix of ['/', '/.', '/..']) {
    const path = join(ctx.root, 'state.json') + suffix;
    for (const gate of [
      { checkpointPath: path, cosign },
      { cosigner: { checkpointPath: path }, cosign },
    ]) {
      assert.throws(() => createWitnessedCheckpoint({
        witnessGates: [gate], registryPath: ctx.registryPath,
        signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
        issuedAt: now,
      }), /witness gate malformed/);
    }
  }
  assert.equal(calls, 0);
});

test('missing-parent checkpoint-path claim refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const cosign = () => Buffer.alloc(64, ++calls);
  // saveWitnessCheckpoint never creates directories, so a state path
  // under a missing parent can never persist anti-rollback state;
  // stat ENOENT on the file must not let it bind nothing.
  const path = join(ctx.root, 'missing', 'state.json');
  for (const gate of [
    { checkpointPath: path, cosign },
    { cosigner: { checkpointPath: path }, cosign },
  ]) {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [gate], registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    }), /witness gate malformed/);
  }
  assert.equal(calls, 0);
});

test('dangling-symlink gate state alias refuses duplicate before cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const target = join(ctx.root, 'future-state.json');
  const alias = join(ctx.root, 'future-state-link.json');
  symlinkSync(target, alias);
  // The state file does not exist yet, so realpath fails on both
  // claims; the symlink aliases the same future durable file and
  // binds no durable state itself, so it refuses in preflight
  // and must not fill quorum as a second witness.
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [
      { checkpointPath: target, cosign: () => Buffer.alloc(64, ++calls) },
      { checkpointPath: alias, cosign: () => Buffer.alloc(64, ++calls) },
    ],
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  }), /witness gate malformed/);
  assert.equal(calls, 0);
});

test('non-Buffer public-key export refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0; let seq = 0;
  // One witness claiming the same key twice: a non-Buffer export
  // whose toString changes per call must not mint two identities
  // and fill quorum alone.
  const publicKey = { export: () => ({ toString: () => `key-${++seq}` }) };
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [
      { publicKey, cosign: () => Buffer.alloc(64, ++calls) },
      { publicKey, cosign: () => Buffer.alloc(64, ++calls) },
    ],
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  }), /witness gate public key is not exportable/);
  assert.equal(calls, 0);
});

test('same public-key object with minting export refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0; let seq = 0;
  // One witness claiming the same key object twice: an export that
  // returns different DER bytes per call must not mint two
  // identities and fill quorum alone.
  const publicKey = { export: () => Buffer.from(`der-${++seq}`) };
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [
      { publicKey, cosign: () => Buffer.alloc(64, ++calls) },
      { publicKey, cosign: () => Buffer.alloc(64, ++calls) },
    ],
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  }), /duplicate witness gate/);
  assert.equal(calls, 0);
});

test('swapping checkpoint-path getter refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0; let accesses = 0;
  // The getter presents a valid state path during validation, then
  // swaps in /dev/null (binding no durable state) for the snapshot:
  // the validated claim is not the presented claim, so creation
  // must refuse fail-closed instead of cosigning.
  const gate = { cosign: () => Buffer.alloc(64, ++calls) };
  Object.defineProperty(gate, 'checkpointPath', {
    get: () => (++accesses === 1
      ? join(ctx.root, 'state-b.json') : '/dev/null'),
  });
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /witness gate malformed/);
  assert.equal(calls, 0);
});

test('swapping last-state size getter refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0; let accesses = 0;
  // The remembered size presents huge during validation, then
  // swaps small for the snapshot: preflight would check rollback
  // against a state the gate no longer claims, so refuse.
  const last = { root: Buffer.alloc(32, 7) };
  Object.defineProperty(last, 'size', {
    get: () => (++accesses === 1 ? 999 : 0),
  });
  const gate = { cosign: () => Buffer.alloc(64, ++calls), last };
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [gate], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }), /witness gate malformed/);
  assert.equal(calls, 0);
});

test('checkpoint path in unwritable directory refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  // The claimed state file can never be persisted (saving writes
  // a temp file in the parent and renames; /proc is not writable),
  // so it binds no durable anti-rollback state and must refuse
  // in preflight, before any cosign.
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [{ cosign: () => Buffer.alloc(64, ++calls),
      checkpointPath: '/proc/witness-state.json' }],
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  }), /witness gate malformed/);
  assert.equal(calls, 0);
});

test('symlinked checkpoint path refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  // Loading the durable state is a no-follow read and saving
  // renames a temp file over the path, replacing the link: a
  // symlinked claim binds no durable anti-rollback state at its
  // target and must refuse in preflight, before any cosign.
  const target = join(ctx.root, 'real-state.json');
  writeFileSync(target, '{}\n');
  const link = join(ctx.root, 'linked-state.json');
  symlinkSync(target, link);
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [{ cosign: () => Buffer.alloc(64, ++calls),
      checkpointPath: link }],
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  }), /witness gate malformed/);
  assert.equal(calls, 0);
});

test('checkpoint path naming the registry refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  // The registry is not witness anti-rollback state: a gate
  // claiming it would persist its checkpoint over the event log
  // it is supposed to pin, so refuse in preflight.
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [{ cosign: () => Buffer.alloc(64, ++calls),
      checkpointPath: ctx.registryPath }],
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  }), /witness gate malformed/);
  assert.equal(calls, 0);
});


test('stale save temp beside checkpoint path refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const statePath = join(ctx.root, 'witness-state.json');
  // A leftover exclusive-create temp makes this gate's save fail
  // after earlier gates persisted; preflight must refuse first.
  writeFileSync(`${statePath}.tmp-${process.pid}`, 'stale');
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [{ cosign: () => Buffer.alloc(64, ++calls),
      checkpointPath: statePath }],
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  }), /witness gate malformed/);
  assert.equal(calls, 0);
});


test('gate state path colliding with another gate save temp refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const statePath = join(ctx.root, 'witness-state.json');
  // Second gate persists first onto the first gate's exclusive
  // save temp, making its save fail after a cosign persisted.
  assert.throws(() => createWitnessedCheckpoint({
    witnessGates: [
      { cosign: () => Buffer.alloc(64, ++calls),
        checkpointPath: `${statePath}.tmp-${process.pid}` },
      { cosign: () => Buffer.alloc(64, ++calls),
        checkpointPath: statePath },
    ],
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  }), /witness gate malformed/);
  assert.equal(calls, 0);
});

test('unreadable existing checkpoint path refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const statePath = join(ctx.root, 'witness-state.json');
  writeFileSync(statePath, '{}');
  chmodSync(statePath, 0o000);
  try {
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [{ cosign: () => Buffer.alloc(64, ++calls),
        checkpointPath: statePath }],
      registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
      privateKey: ctx.anchor.privateKey, issuedAt: now,
    }), /witness gate malformed/);
    assert.equal(calls, 0);
  } finally { chmodSync(statePath, 0o600); }
});

test('zero-write-bit checkpoint parent refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  let calls = 0;
  const dir = join(ctx.root, 'state-dir');
  mkdirSync(dir);
  chmodSync(dir, 0o555);
  try {
    // A privileged preflight could still write here, but the gate
    // process that must save its anti-rollback state later may
    // not: zero write bits bind no durable state.
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [{ cosign: () => Buffer.alloc(64, ++calls),
        checkpointPath: join(dir, 'witness-state.json') }],
      registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
      privateKey: ctx.anchor.privateKey, issuedAt: now,
    }), /witness gate malformed/);
    assert.equal(calls, 0);
  } finally { chmodSync(dir, 0o755); }
});

test('async or generator cosign refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  for (const bad of [async () => Buffer.alloc(64, 2),
                     function* () { yield Buffer.alloc(64, 2); }]) {
    let calls = 0;
    // Cosigning is synchronous: an async/generator cosign can
    // never return a signature Buffer, so it must refuse in
    // preflight, not after earlier gates cosigned and persisted.
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [{ cosign: () => Buffer.alloc(64, ++calls) },
                     { cosign: bad }],
      registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
      privateKey: ctx.anchor.privateKey, issuedAt: now,
    }), /witness gate malformed/);
    assert.equal(calls, 0);
  }
});


test('spoofed-tag async/generator or class cosign refuses before any cosign', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const spoof = (fn) => {
    Object.defineProperty(fn, Symbol.toStringTag, { value: 'Function' });
    return fn;
  };
  for (const bad of [spoof(async () => Buffer.alloc(64, 2)),
                     spoof(function* () { yield Buffer.alloc(64, 2); }),
                     class {}]) {
    let calls = 0;
    // A spoofed tag must not smuggle an async/generator cosign
    // past preflight, and a class constructor throws when called
    // without new: both refuse before earlier gates persist.
    assert.throws(() => createWitnessedCheckpoint({
      witnessGates: [{ cosign: () => Buffer.alloc(64, ++calls) },
                     { cosign: bad }],
      registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
      privateKey: ctx.anchor.privateKey, issuedAt: now,
    }), /witness gate malformed/);
    assert.equal(calls, 0);
  }
});


test('duplicate cosignatures cannot inflate transition witness count', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  const witness2 = generateKeyPairSync('ed25519');
  const gate2 = new WitnessGate({
    privateKey: witness2.privateKey, publicKey: witness2.publicKey,
    checkpointPath: join(ctx.root, 'witness2-checkpoint.json'),
  });
  ctx.trust('operator-a', now);
  const first = createWitnessedCheckpoint({
    witnessGates: [ctx.gate, gate2], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  });
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey, witness2.publicKey], now,
  };
  // A repeated cosignature is one witness, not two: a successor
  // carrying the same signature twice is a quorum downgrade from
  // two distinct cosignatures, even though its length claims two.
  const duplicated = { checkpoint: second.checkpoint, witness: {
    ...second.witness,
    cosignatures: [second.witness.cosignature, second.witness.cosignature],
  } };
  assert.equal(
    verifyWitnessedCheckpointTransition(first, duplicated, opts).code,
    'witness-transition-quorum-downgrade');
});

test('invalid cosignature padding cannot inflate transition count', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  const witness2 = generateKeyPairSync('ed25519');
  const gate2 = new WitnessGate({
    privateKey: witness2.privateKey, publicKey: witness2.publicKey,
    checkpointPath: join(ctx.root, 'witness2-checkpoint.json'),
  });
  ctx.trust('operator-a', now);
  const first = createWitnessedCheckpoint({
    witnessGates: [ctx.gate, gate2], registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  });
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const padded = { checkpoint: second.checkpoint, witness: {
    ...second.witness,
    cosignatures: [second.witness.cosignature,
      Buffer.alloc(64, 9).toString('base64')],
  } };
  assert.equal(verifyWitnessedCheckpointTransition(first, padded, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey, witness2.publicKey], now,
  }).code, 'witness-transition-quorum-downgrade');
});

test('swapping witness getter cannot report an unverified chain tip', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  let calls = 0;
  const evil = { checkpoint: first.checkpoint };
  Object.defineProperty(evil, 'witness', {
    get() {
      calls += 1;
      return calls > 1
        ? { ...first.witness, size: 999, root: 'f'.repeat(64) }
        : first.witness;
    },
  });
  const r = verifyWitnessedCheckpointChain([evil], {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-chain-malformed');
  assert.equal(r.index, 0);
});

test('swapping checkpoint field getter cannot pair another witness', () => {
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  let calls = 0;
  const checkpoint = { ...first.checkpoint };
  Object.defineProperty(checkpoint, 'auditHeadSha256', {
    enumerable: true,
    get() {
      calls += 1;
      return calls > 3
        ? second.checkpoint.auditHeadSha256
        : first.checkpoint.auditHeadSha256;
    },
  });
  const r = verifyWitnessedCheckpoint(
    { checkpoint, witness: second.witness }, {
      registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
      witnessPublicKeys: [ctx.witness.publicKey], now,
    });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-registry-mismatch');
});

test('throwing verify opts getter fails closed, never crashes', () => {
  const opts = {};
  Object.defineProperty(opts, 'registryPath', {
    enumerable: true,
    get() { throw new Error('hostile opts'); },
  });
  const r = verifyWitnessedCheckpoint(null, opts);
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-policy-malformed');
});

test('swapping transition opts getter cannot change policy mid-verify', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  let reads = 0;
  const opts = {
    publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  Object.defineProperty(opts, 'registryPath', {
    enumerable: true,
    get() { reads += 1; return reads === 1 ? ctx.registryPath : '/nonexistent/registry.json'; },
  });
  const r = verifyWitnessedCheckpointTransition(first, second, opts);
  assert.equal(r.valid, true);
});

test('swapping caller policy getter cannot lower the floor it presented', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const envelope = ctx.create();
  const swapping = (base) => {
    let reads = 0;
    Object.defineProperty(base, 'minWitnesses', {
      enumerable: true,
      get() { reads += 1; return reads === 1 ? 1 : 0; },
    });
    return base;
  };
  // First read presents a floor of 1; a second read must not be
  // able to drop it to 0 between validation and application.
  const opts = swapping({
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.deepEqual(
    verifyCheckpointWithEnvPolicy(envelope.checkpoint, {}, opts),
    { valid: false, code: 'witness-required' });
  const args = swapping({
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey, issuedAt: now,
  });
  assert.throws(() => createCheckpointWithEnvPolicy(args, {}), TypeError);
});

test('throwing chain index getter fails closed under env policy', async () => {
  const { verifyCheckpointChainWithEnvPolicy } =
    await import('../src/witness-anchor-bridge.js');
  const envelopes = [{}];
  Object.defineProperty(envelopes, '0', {
    get() { throw new Error('hostile index'); },
  });
  assert.deepEqual(
    verifyCheckpointChainWithEnvPolicy(
      envelopes, { ZION_REQUIRE_WITNESS: '1' }, {}),
    { valid: false, code: 'witness-chain-malformed', index: 0 });
});

test('throwing chain length getter fails closed', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const envelopes = new Proxy([{}], {
    get(target, prop, receiver) {
      if (prop === 'length') throw new Error('hostile length');
      return Reflect.get(target, prop, receiver);
    },
  });
  assert.deepEqual(verifyWitnessedCheckpointChain(envelopes, {}),
    { valid: false, code: 'witness-chain-malformed' });
});

test('pinned tip swapping pin getter cannot match after validation', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const tip = verifyWitnessedCheckpointChain([first], opts).tip;
  // Present a valid but non-matching pin to validation, then swap
  // every field to the chain tip for the containment check.
  let reads = 0;
  const pin = {};
  for (const [field, presented] of [['size', 999],
    ['root', 'a'.repeat(64)], ['checkpointSha256', 'b'.repeat(64)]]) {
    Object.defineProperty(pin, field, {
      enumerable: true,
      get() { reads += 1; return reads <= 4 ? presented : tip[field]; },
    });
  }
  const r = verifyWitnessedCheckpointChain([first],
    { ...opts, pinnedTip: pin });
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-chain-tip-mismatch');
});

test('swapping witnessPublicKeys getter cannot change keys mid-transition', async () => {
  const { verifyWitnessedCheckpointTransition } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const witness2 = generateKeyPairSync('ed25519');
  const gate2 = new WitnessGate({
    privateKey: witness2.privateKey, publicKey: witness2.publicKey,
    checkpointPath: join(ctx.root, 'witness2-checkpoint.json'),
  });
  const second = createWitnessedCheckpoint({
    witnessGate: gate2, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now, previousCheckpoint: first.checkpoint,
  });
  // Present witness A's key while the first endpoint verifies and
  // is counted, witness B's while the second is: no single key set
  // presented to the transition verifies both endpoints.
  let reads = 0;
  const keys = [ctx.witness.publicKey];
  Object.defineProperty(keys, '0', {
    enumerable: true,
    get() {
      reads += 1;
      return Math.floor((reads - 1) / 2) % 2 === 0
        ? ctx.witness.publicKey : witness2.publicKey;
    },
  });
  const r = verifyWitnessedCheckpointTransition(first, second, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: keys, now,
  });
  assert.equal(r.valid, false);
});

test('throwing witnessPublicKeys element getter fails closed', () => {
  const ctx = setup(); ctx.trust('operator-a', now);
  const envelope = ctx.create();
  const keys = [ctx.witness.publicKey];
  Object.defineProperty(keys, '0', {
    enumerable: true,
    get() { throw new Error('hostile key getter'); },
  });
  const r = verifyWitnessedCheckpoint(envelope, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: keys, now,
  });
  assert.deepEqual(r, { valid: false, code: 'witness-policy-malformed' });
});

test('oversized witnessPublicKeys refused before reading elements', () => {
  let reads = 0;
  const keys = new Array(65).fill(null);
  Object.defineProperty(keys, '64', {
    enumerable: true,
    get() { reads += 1; return null; },
  });
  const r = verifyWitnessedCheckpoint({}, { witnessPublicKeys: keys });
  assert.deepEqual(r, { valid: false, code: 'witness-policy-malformed' });
  assert.equal(reads, 0);
});

test('custom witnessPublicKeys iterator cannot bypass the cap', () => {
  let yielded = 0;
  const keys = [null];
  keys[Symbol.iterator] = function* () {
    for (let i = 0; i < 10000; i += 1) { yielded += 1; yield null; }
  };
  const r = verifyWitnessedCheckpoint({}, { witnessPublicKeys: keys });
  assert.deepEqual(r, { valid: false, code: 'witness-envelope-malformed' });
  assert.equal(yielded, 0);
});

test('verify copies cosignatures by index, iterator cannot bypass cap', () => {
  const ctx = setup(); ctx.trust('operator-a', now);
  const first = ctx.create();
  let iterated = 0;
  const cosignatures = [first.witness.cosignature];
  cosignatures[Symbol.iterator] = function* () {
    iterated += 1;
    for (let i = 0; i < 10000; i += 1) yield first.witness.cosignature;
  };
  const evil = { checkpoint: first.checkpoint,
    witness: { ...first.witness, cosignatures } };
  const r = verifyWitnessedCheckpoint(evil, {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  });
  assert.equal(r.valid, true);
  assert.equal(iterated, 0);
});

test('env creation copies witnessGates by index, iterator cannot bypass cap', () => {
  const ctx = setup();
  let iterated = 0;
  const gates = [ctx.gate];
  gates[Symbol.iterator] = function* () {
    iterated += 1;
    for (let i = 0; i < 10000; i += 1) yield ctx.gate;
  };
  const envelope = createCheckpointWithEnvPolicy({
    witnessGates: gates, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  }, { ZION_REQUIRE_WITNESS: '1' });
  assert.ok(envelope.witness.cosignature);
  assert.equal(iterated, 0);
});

test('direct creation snapshots witnessGates, swapping length cannot bypass cap', () => {
  const ctx = setup();
  let lengthReads = 0; let elementReads = 0;
  const gates = new Proxy([ctx.gate], {
    get(target, prop) {
      if (prop === 'length') {
        lengthReads += 1;
        return lengthReads <= 2 ? 1 : 100000;
      }
      if (typeof prop === 'string' && /^\d+$/.test(prop)) {
        elementReads += 1;
        return ctx.gate;
      }
      return Reflect.get(target, prop);
    },
    has() { return true; },
  });
  // The snapshot sees the first presented length (1) exactly
  // once: creation succeeds with that one gate instead of
  // walking the swapped-in 100000.
  const envelope = createWitnessedCheckpoint({
    witnessGates: gates, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  });
  assert.ok(envelope.witness.cosignature);
  assert.ok(elementReads <= 17);
});


test('env chain floor check enforces cap before reading links', () => {
  let elementReads = 0;
  const chain = new Proxy([], {
    get(target, prop) {
      if (prop === 'length') return 5000;
      if (typeof prop === 'string' && /^\d+$/.test(prop)) {
        elementReads += 1;
        return { witness: { size: 0 } };
      }
      return Reflect.get(target, prop);
    },
    has() { return true; },
  });
  const r = verifyCheckpointChainWithEnvPolicy(
    chain, { ZION_REQUIRE_WITNESS: '1' }, {});
  assert.equal(r.valid, false);
  assert.equal(r.code, 'witness-chain-malformed');
  assert.equal(elementReads, 0);
});


test('non-enumerable checkpoint args bind on creation paths', () => {
  const ctx = setup();
  const args = {
    witnessGate: ctx.gate, registryPath: ctx.registryPath,
    signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
    issuedAt: now,
  };
  Object.defineProperty(args, 'previousCheckpoint',
    { value: { bogus: 1 }, enumerable: false });
  assert.throws(() => createWitnessedCheckpoint(args));
  const envArgs = {
    registryPath: ctx.registryPath, signerKeyId: 'anchor-key',
    privateKey: ctx.anchor.privateKey,
  };
  Object.defineProperty(envArgs, 'issuedAt',
    { value: now, enumerable: false });
  assert.equal(createCheckpointWithEnvPolicy(envArgs, {}).issuedAt, now);
});


test('non-enumerable pinnedTip binds on chain verification', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  ctx.trust('operator-b', now + 1);
  const second = ctx.create(first.checkpoint);
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const chain = verifyWitnessedCheckpointChain([first, second], opts);
  assert.equal(chain.valid, true);
  // A pinned tip presented non-enumerably is still the caller's
  // anti-rollback pin: dropping it in the opts snapshot would let
  // a truncated chain verify as if no pin had been presented.
  const pinned = { ...opts };
  Object.defineProperty(pinned, 'pinnedTip',
    { value: chain.tip, enumerable: false });
  assert.equal(
    verifyWitnessedCheckpointChain([first, second], pinned).valid,
    true);
  const truncated = verifyWitnessedCheckpointChain([first], pinned);
  assert.equal(truncated.valid, false);
  assert.equal(truncated.code, 'witness-chain-tip-mismatch');
  const envTruncated = verifyCheckpointChainWithEnvPolicy(
    [first], {}, pinned);
  assert.equal(envTruncated.valid, false);
  assert.equal(envTruncated.code, 'witness-chain-tip-mismatch');
});


test('non-enumerable checkpoint fields bind on verification', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const checkpoint = {};
  for (const [field, value] of Object.entries(first.checkpoint))
    Object.defineProperty(checkpoint, field,
      { value, enumerable: false });
  const envelope = { checkpoint, witness: first.witness };
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  assert.equal(verifyWitnessedCheckpoint(envelope, opts).valid, true);
  assert.equal(
    verifyWitnessedCheckpointChain([envelope], opts).valid, true);
});


test('hidden extra checkpoint fields refuse exact shape', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  // A non-enumerable or symbol extra field is still presented
  // checkpoint content the signature does not cover: exact-shape
  // verification must refuse it, not verify as if absent.
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const checkpoint = { ...first.checkpoint };
    Object.defineProperty(checkpoint, key,
      { value: 'x', enumerable: false });
    const envelope = { checkpoint, witness: first.witness };
    assert.equal(verifyWitnessedCheckpoint(envelope, opts).valid,
      false);
    assert.equal(
      verifyWitnessedCheckpointChain([envelope], opts).valid, false);
  }
});


test('extra witness or envelope fields refuse exact shape', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  // Extra presented content is covered by neither the checkpoint
  // signature nor the cosignature: exact-shape verification must
  // refuse it wherever it hides, not verify as if absent.
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const witness = { ...first.witness };
    Object.defineProperty(witness, key,
      { value: 'x', enumerable: key === 'smuggled' });
    const envelope = { checkpoint: first.checkpoint, witness };
    assert.equal(verifyWitnessedCheckpoint(envelope, opts).valid,
      false);
    assert.equal(
      verifyWitnessedCheckpointChain([envelope], opts).valid, false);
    const outer = { ...first };
    Object.defineProperty(outer, key,
      { value: 'x', enumerable: key === 'smuggled' });
    assert.equal(verifyWitnessedCheckpoint(outer, opts).valid, false);
    assert.equal(
      verifyWitnessedCheckpointChain([outer], opts).valid, false);
  }
});

test('extra cosignatures array fields refuse exact shape', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const cosignatures = [...first.witness.cosignatures];
    Object.defineProperty(cosignatures, key,
      { value: 'x', enumerable: key === 'smuggled' });
    const envelope = { checkpoint: first.checkpoint,
      witness: { ...first.witness, cosignatures } };
    assert.equal(verifyWitnessedCheckpoint(envelope, opts).valid,
      false);
    assert.equal(
      verifyWitnessedCheckpointChain([envelope], opts).valid, false);
  }
});

test('extra chain array fields refuse exact shape', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const chain = [first];
    Object.defineProperty(chain, key,
      { value: 'x', enumerable: key === 'smuggled' });
    assert.equal(verifyWitnessedCheckpointChain(chain, opts).valid,
      false);
    assert.equal(verifyCheckpointChainWithEnvPolicy(
      chain, { ZION_REQUIRE_WITNESS: '1' }, opts).valid, false);
  }
});

test('extra witness public keys array fields refuse exact shape', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const witnessPublicKeys = [ctx.witness.publicKey];
    Object.defineProperty(witnessPublicKeys, key,
      { value: 'x', enumerable: key === 'smuggled' });
    const opts = {
      registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
      witnessPublicKeys, now,
    };
    assert.equal(verifyWitnessedCheckpoint(first, opts).valid, false);
    assert.equal(
      verifyWitnessedCheckpointChain([first], opts).valid, false);
  }
});

test('extra witness gates array fields refuse exact shape', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const witnessGates = [ctx.gate];
    Object.defineProperty(witnessGates, key,
      { value: 'x', enumerable: key === 'smuggled' });
    const args = {
      witnessGates, registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    };
    assert.throws(() => createWitnessedCheckpoint(args),
      /witness gate malformed/);
    assert.throws(() => createCheckpointWithEnvPolicy(args, {}),
      /witness policy malformed/);
  }
});

test('extra pinned tip fields refuse exact shape', async () => {
  const { verifyWitnessedCheckpointChain } =
    await import('../src/witness-anchor-bridge.js');
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  const chain = verifyWitnessedCheckpointChain([first], opts);
  assert.equal(chain.valid, true);
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const pinnedTip = { ...chain.tip };
    Object.defineProperty(pinnedTip, key,
      { value: 'x', enumerable: key === 'smuggled' });
    const refused = verifyWitnessedCheckpointChain([first],
      { ...opts, pinnedTip });
    assert.equal(refused.valid, false);
    assert.equal(refused.code, 'witness-policy-malformed');
    const envRefused = verifyCheckpointChainWithEnvPolicy([first], {},
      { ...opts, pinnedTip });
    assert.equal(envRefused.valid, false);
    assert.equal(envRefused.code, 'witness-policy-malformed');
  }
});

test('extra creation args fields refuse exact shape', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const args = {
      witnessGate: ctx.gate, registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    };
    Object.defineProperty(args, key,
      { value: 'x', enumerable: key === 'smuggled' });
    assert.throws(() => createWitnessedCheckpoint(args),
      /witness gate malformed/);
    assert.throws(() => createCheckpointWithEnvPolicy(args, {}),
      /witness policy malformed/);
  }
});

test('extra verify opts fields refuse exact shape', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const envelope = ctx.create();
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const opts = {
      registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
      witnessPublicKeys: [ctx.witness.publicKey], now,
    };
    Object.defineProperty(opts, key,
      { value: 'x', enumerable: key === 'smuggled' });
    assert.equal(verifyWitnessedCheckpoint(envelope, opts).code,
      'witness-policy-malformed');
    assert.equal(verifyCheckpointPolicy(envelope, opts).code,
      'witness-policy-malformed');
    assert.equal(verifyCheckpointWithEnvPolicy(envelope, {}, opts).code,
      'witness-policy-malformed');
  }
});

test('extra last state fields refuse exact shape', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const last = { size: 0, root: Buffer.alloc(32) };
    Object.defineProperty(last, key,
      { value: 'x', enumerable: key === 'smuggled' });
    const gate = {
      cosign: ctx.gate.cosign.bind(ctx.gate),
      checkpointPath: ctx.gate.checkpointPath,
      publicKey: ctx.witness.publicKey, last,
    };
    const args = {
      witnessGate: gate, registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now,
    };
    assert.throws(() => createWitnessedCheckpoint(args),
      /witness gate malformed/);
    assert.throws(() => createCheckpointWithEnvPolicy(args, {}),
      /witness gate malformed/);
  }
});

test('extra gate and cosigner fields refuse exact shape', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  for (const key of ['smuggled', Symbol('smuggled')]) {
    for (const target of ['gate', 'cosigner']) {
      const gate = {
        cosign: ctx.gate.cosign.bind(ctx.gate),
        checkpointPath: ctx.gate.checkpointPath,
        publicKey: ctx.witness.publicKey,
      };
      if (target === 'cosigner')
        gate.cosigner = { publicKey: ctx.witness.publicKey };
      Object.defineProperty(target === 'gate' ? gate : gate.cosigner, key,
        { value: 'x', enumerable: key === 'smuggled' });
      const args = {
        witnessGate: gate, registryPath: ctx.registryPath,
        signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
        issuedAt: now,
      };
      assert.throws(() => createWitnessedCheckpoint(args),
        /witness gate malformed/);
      assert.throws(() => createCheckpointWithEnvPolicy(args, {}),
        /witness gate malformed/);
    }
  }
});

test('extra previous checkpoint fields refuse exact shape', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const previousCheckpoint = { ...first.checkpoint };
    Object.defineProperty(previousCheckpoint, key,
      { value: 'x', enumerable: false });
    const args = {
      witnessGate: ctx.gate, registryPath: ctx.registryPath,
      signerKeyId: 'anchor-key', privateKey: ctx.anchor.privateKey,
      issuedAt: now, previousCheckpoint,
    };
    assert.throws(() => createWitnessedCheckpoint(args),
      /witness gate malformed/);
    assert.throws(() => createCheckpointWithEnvPolicy(args, {}),
      /witness gate malformed/);
  }
});

test('hidden extra bare checkpoint fields refuse exact shape', () => {
  const ctx = setup();
  ctx.trust('operator-a', now);
  const first = ctx.create();
  const opts = {
    registryPath: ctx.registryPath, publicKey: ctx.anchor.publicKey,
    witnessPublicKeys: [ctx.witness.publicKey], now,
  };
  for (const key of ['smuggled', Symbol('smuggled')]) {
    const checkpoint = { ...first.checkpoint };
    Object.defineProperty(checkpoint, key,
      { value: 'x', enumerable: false });
    assert.equal(verifyCheckpointPolicy(checkpoint, opts).code,
      'malformed-checkpoint');
    assert.equal(verifyCheckpointWithEnvPolicy(checkpoint, {}, opts).code,
      'malformed-checkpoint');
  }
});
