// Opt-in wiring of witness cosigning into the real audit-anchor path.
//
// NotificationRecoveryAuditAnchor checkpoints are hash-chained and
// revision-monotonic, but nothing external pins their history: an
// administrator who can rewrite the registry and the checkpoint file
// can present a forked history. This bridge cosigns a Merkle
// checkpoint over the registry event hashes through a WitnessGate
// (durable, anti-rollback) at checkpoint-creation time, so a fork or
// rollback of the event log is refused fail-closed before the
// witnessed envelope exists. The v1 checkpoint wire format is a
// closed field set, so the cosignature travels in a separate
// envelope; the default path (no witnessGate) is unchanged.
import { NotificationRecoveryAuditAnchor } from './notification-recovery-audit-anchor.js';
import { readBoundedFileSync } from './bounded-file-read.js';
import {
  consistencyProof, leafHash, merkleRoot, verifyCosigningQuorum,
} from './witness-cosigning.js';

const HASH_RE = /^[a-f0-9]{64}$/;
const MAX_REGISTRY_BYTES = 16 * 1024 * 1024;

function eventLeaves(registryPath) {
  const state = JSON.parse(
    readBoundedFileSync(registryPath, MAX_REGISTRY_BYTES).toString('utf8'));
  if (!state || !Array.isArray(state.events) ||
      state.events.length > 100_000 ||
      state.events.some((event) => !event || !HASH_RE.test(event.eventHash ?? '')))
    throw new Error('registry events are not witnessable');
  return {
    leaves: state.events.map((event) => leafHash(Buffer.from(event.eventHash, 'hex'))),
    head: state.events.at(-1)?.eventHash ?? '0'.repeat(64),
  };
}

export function createWitnessedCheckpoint({ witnessGate, ...checkpointArgs } = {}) {
  if (!witnessGate || typeof witnessGate.cosign !== 'function')
    throw new TypeError('witnessGate is required (opt-in wiring)');
  // Anchor creation validates registry integrity/digest first; only a
  // checkpoint bound to a valid registry state reaches the witness.
  const checkpoint = NotificationRecoveryAuditAnchor.createCheckpoint(checkpointArgs);
  const { leaves, head } = eventLeaves(checkpointArgs.registryPath);
  if (head !== checkpoint.auditHeadSha256)
    throw new Error('registry changed during witnessed checkpoint creation');
  if (witnessGate.last && witnessGate.last.size > leaves.length)
    throw new Error('witness rollback refused: event log shrank');
  const merkle = { size: leaves.length, root: merkleRoot(leaves) };
  const proof = consistencyProof(witnessGate.last?.size ?? 0, leaves);
  // Throws on rollback/fork; the gate persists before returning.
  const cosignature = witnessGate.cosign(merkle, proof);
  return Object.freeze({
    checkpoint,
    witness: Object.freeze({
      size: merkle.size,
      root: merkle.root.toString('hex'),
      cosignature: cosignature.toString('base64'),
    }),
  });
}

export function verifyWitnessedCheckpoint(envelope, {
  registryPath, publicKey, witnessPublicKeys, quorum = 1,
  expectedSignerKeyId, now, maxAgeMs,
} = {}) {
  if (!envelope || typeof envelope !== 'object' || !envelope.witness ||
      !Number.isSafeInteger(envelope.witness.size) ||
      !HASH_RE.test(envelope.witness.root ?? '') ||
      typeof envelope.witness.cosignature !== 'string')
    return { valid: false, code: 'witness-envelope-malformed' };
  const anchor = NotificationRecoveryAuditAnchor.verifyCheckpoint(
    envelope.checkpoint, { publicKey, expectedSignerKeyId, now, maxAgeMs });
  if (!anchor.valid) return anchor;
  // Bind the cosigned Merkle checkpoint to the actual registry: without
  // recomputing leaves, a valid checkpoint could be paired with a
  // cosignature over a different (e.g. older or forked) event log.
  if (typeof registryPath !== 'string' || !registryPath)
    return { valid: false, code: 'witness-registry-required' };
  let leaves, head;
  try { ({ leaves, head } = eventLeaves(registryPath)); }
  catch { return { valid: false, code: 'witness-registry-unreadable' }; }
  if (head !== envelope.checkpoint.auditHeadSha256 ||
      leaves.length !== envelope.witness.size ||
      merkleRoot(leaves).toString('hex') !== envelope.witness.root)
    return { valid: false, code: 'witness-registry-mismatch' };
  const cosignature = Buffer.from(envelope.witness.cosignature, 'base64');
  if (cosignature.length !== 64 ||
      cosignature.toString('base64') !== envelope.witness.cosignature)
    return { valid: false, code: 'witness-cosignature-malformed' };
  const merkle = {
    size: envelope.witness.size,
    root: Buffer.from(envelope.witness.root, 'hex'),
  };
  const ok = verifyCosigningQuorum(
    merkle, [cosignature], witnessPublicKeys, quorum);
  return ok
    ? { valid: true, code: 'witnessed-checkpoint-verified', ...anchor }
    : { valid: false, code: 'witness-quorum-not-met' };
}
