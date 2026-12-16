// Operator key lifecycle for the signed bootstrap manifest
// (bootstrap-manifest.js): rotation and revocation of the pinned
// operator identity.
//
// Gap closed here: the manifest pinned ONE operator nodeId forever, so
// a lost/compromised operator key meant every shipped client trusted
// it until an out-of-band re-pin. Now the pinned key can appoint a
// successor with a transition BOTH keys sign (predecessor authorizes,
// successor accepts, so a successor cannot be named without holding
// its key), bound to one networkId and a sequence position in a
// linear chain starting at the pin. During a bounded overlap both
// keys may sign manifests; after it only the successor may. A
// revocation signed by the revoked key itself or any ancestor in the
// chain kills that key and every descendant (a compromised key cannot
// launder trust through a successor it appointed); recovery from a
// revocation is a new out-of-band pin, deliberately. Verification is
// fail-closed and offline: transitions/revocations are distributable
// signed objects, but a client that never receives them cannot learn
// of a rotation or revocation -- distribution stays the operator's
// job, and nothing here proves public-network reachability.
import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { verifyBootstrapManifest } from './bootstrap-manifest.js';

const MAX_CHAIN = 8;
const MAX_OVERLAP_MS = 7 * 24 * 3_600_000;
const MAX_FUTURE_MS = 30 * 24 * 3_600_000;
const MAX_SKEW_MS = 300_000;
const ID = /^[a-f0-9]{64}$/;
const TRANSITION_FIELDS = ['schemaVersion', 'protocol', 'networkId',
  'sequence', 'fromNodeId', 'fromPublicKeyPem', 'toNodeId',
  'toPublicKeyPem', 'effectiveAt', 'predecessorValidUntil',
  'fromSignature', 'toSignature'];
const REVOCATION_FIELDS = ['schemaVersion', 'protocol', 'networkId',
  'signerNodeId', 'signerPublicKeyPem', 'revokedNodeId', 'revokedAt',
  'signature'];
const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
    : JSON.stringify(v);
const exact = (o, keys) => !!o && typeof o === 'object' && !Array.isArray(o) &&
  Reflect.ownKeys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));
const validIdentity = id => !!id?.privateKey && ID.test(id.nodeId ?? '') &&
  typeof id.publicKeyPem === 'string';
const keyFor = (pem, nodeId) => {
  if (typeof pem !== 'string' || pem.length > 512 || !ID.test(nodeId ?? '')) return null;
  let key;
  try { key = createPublicKey(pem); } catch { return null; }
  if (key.asymmetricKeyType !== 'ed25519') return null;
  const derived = createHash('sha256')
    .update(key.export({ type: 'spki', format: 'der' })).digest('hex');
  return derived === nodeId ? key : null;
};
const sigOk = (payload, key, signature) => {
  const sig = typeof signature === 'string' && signature.length <= 128
    ? Buffer.from(signature, 'base64') : null;
  if (!sig || sig.length !== 64 || sig.toString('base64') !== signature) return false;
  try { return verify(null, Buffer.from(canonical(payload)), key, sig); }
  catch { return false; }
};

export function createOperatorKeyTransition({ fromIdentity, toIdentity,
  networkId, sequence = 1, effectiveAt = Date.now(), overlapMs = 24 * 3_600_000 } = {}) {
  if (!validIdentity(fromIdentity) || !validIdentity(toIdentity) ||
      fromIdentity.nodeId === toIdentity.nodeId) {
    throw new TypeError('Transition needs two distinct operator identities');
  }
  if (!ID.test(networkId ?? '')) throw new TypeError('networkId must be a SHA-256 hex id');
  if (!Number.isSafeInteger(sequence) || sequence < 1 || sequence > MAX_CHAIN ||
      !Number.isSafeInteger(effectiveAt) || effectiveAt < 0 ||
      !Number.isSafeInteger(overlapMs) || overlapMs < 0 || overlapMs > MAX_OVERLAP_MS) {
    throw new RangeError('Invalid transition sequence or lifetime');
  }
  const payload = { schemaVersion: 1,
    protocol: 'zion-bootstrap-key-transition-v1', networkId, sequence,
    fromNodeId: fromIdentity.nodeId, fromPublicKeyPem: fromIdentity.publicKeyPem,
    toNodeId: toIdentity.nodeId, toPublicKeyPem: toIdentity.publicKeyPem,
    effectiveAt, predecessorValidUntil: effectiveAt + overlapMs };
  const bytes = Buffer.from(canonical(payload));
  return Object.freeze({ ...payload,
    fromSignature: sign(null, bytes, fromIdentity.privateKey).toString('base64'),
    toSignature: sign(null, bytes, toIdentity.privateKey).toString('base64') });
}

export function createOperatorKeyRevocation({ signerIdentity, revokedNodeId,
  networkId, revokedAt = Date.now() } = {}) {
  if (!validIdentity(signerIdentity) || !ID.test(revokedNodeId ?? '')) {
    throw new TypeError('Revocation needs a signer identity and revoked nodeId');
  }
  if (!ID.test(networkId ?? '')) throw new TypeError('networkId must be a SHA-256 hex id');
  if (!Number.isSafeInteger(revokedAt) || revokedAt < 0) {
    throw new RangeError('Invalid revocation time');
  }
  const payload = { schemaVersion: 1,
    protocol: 'zion-bootstrap-key-revocation-v1', networkId,
    signerNodeId: signerIdentity.nodeId,
    signerPublicKeyPem: signerIdentity.publicKeyPem, revokedNodeId, revokedAt };
  return Object.freeze({ ...payload,
    signature: sign(null, Buffer.from(canonical(payload)),
      signerIdentity.privateKey).toString('base64') });
}

/**
 * Resolve the trust chain from the pin. Returns each key's manifest
 * signing window (validFrom null = since pinning) and the index from
 * which keys are revoked (Infinity = none), or a fail-closed reason.
 */
export function resolveOperatorKeyChain({ pinnedOperatorNodeId, networkId,
  transitions = [], revocations = [], now = Date.now() } = {}) {
  const fail = reason => Object.freeze({ ok: false, reason });
  if (!ID.test(pinnedOperatorNodeId ?? '') || !ID.test(networkId ?? '') ||
      !Number.isSafeInteger(now)) return fail('invalid-pin');
  if (!Array.isArray(transitions) || transitions.length > MAX_CHAIN ||
      !Array.isArray(revocations) || revocations.length > MAX_CHAIN) {
    return fail('invalid-chain');
  }
  const keys = [{ nodeId: pinnedOperatorNodeId, validFrom: null, validUntil: null }];
  const seen = new Set([pinnedOperatorNodeId]);
  let prevEffectiveAt = -1;
  for (const [i, t] of transitions.entries()) {
    if (!exact(t, TRANSITION_FIELDS) || t.schemaVersion !== 1 ||
        t.protocol !== 'zion-bootstrap-key-transition-v1') return fail('invalid-transition');
    if (t.networkId !== networkId) return fail('wrong-network');
    if (t.sequence !== i + 1 || t.fromNodeId !== keys[i].nodeId ||
        seen.has(t.toNodeId) || t.fromNodeId === t.toNodeId) return fail('broken-chain');
    if (!Number.isSafeInteger(t.effectiveAt) || t.effectiveAt <= prevEffectiveAt ||
        t.effectiveAt > now + MAX_FUTURE_MS ||
        !Number.isSafeInteger(t.predecessorValidUntil) ||
        t.predecessorValidUntil < t.effectiveAt ||
        t.predecessorValidUntil - t.effectiveAt > MAX_OVERLAP_MS) {
      return fail('invalid-transition-time');
    }
    const fromKey = keyFor(t.fromPublicKeyPem, t.fromNodeId);
    const toKey = keyFor(t.toPublicKeyPem, t.toNodeId);
    if (!fromKey || !toKey) return fail('invalid-key');
    const { fromSignature, toSignature, ...payload } = t;
    if (!sigOk(payload, fromKey, fromSignature) ||
        !sigOk(payload, toKey, toSignature)) return fail('invalid-transition-signature');
    keys[i].validUntil = t.predecessorValidUntil;
    keys.push({ nodeId: t.toNodeId, validFrom: t.effectiveAt, validUntil: null });
    seen.add(t.toNodeId);
    prevEffectiveAt = t.effectiveAt;
  }
  let revokedFromIndex = Infinity;
  for (const r of revocations) {
    if (!exact(r, REVOCATION_FIELDS) || r.schemaVersion !== 1 ||
        r.protocol !== 'zion-bootstrap-key-revocation-v1') return fail('invalid-revocation');
    if (r.networkId !== networkId) return fail('wrong-network');
    const signerIndex = keys.findIndex(k => k.nodeId === r.signerNodeId);
    const revokedIndex = keys.findIndex(k => k.nodeId === r.revokedNodeId);
    if (signerIndex < 0 || revokedIndex < 0 || signerIndex > revokedIndex) {
      return fail('revocation-outside-chain');
    }
    if (!Number.isSafeInteger(r.revokedAt) || r.revokedAt < 0 ||
        r.revokedAt > now + MAX_SKEW_MS) return fail('invalid-revocation-time');
    const signerKey = keyFor(r.signerPublicKeyPem, r.signerNodeId);
    if (!signerKey) return fail('invalid-key');
    const { signature, ...payload } = r;
    if (!sigOk(payload, signerKey, signature)) return fail('invalid-revocation-signature');
    revokedFromIndex = Math.min(revokedFromIndex, revokedIndex);
  }
  const trusted = keys.slice(0, revokedFromIndex);
  const current = [...trusted].reverse()
    .find(k => k.validFrom === null || k.validFrom <= now) ?? null;
  return Object.freeze({ ok: true,
    keys: Object.freeze(keys.map(k => Object.freeze({ ...k }))),
    revokedFromIndex, currentNodeId: current?.nodeId ?? null });
}

/**
 * Manifest verification honoring rotation/revocation: the signing key
 * must sit in the resolved chain, outside the revoked suffix, and the
 * manifest must have been issued inside that key's signing window.
 * All manifest checks (pin, expiry, announcements) still run.
 */
export function verifyBootstrapManifestWithLifecycle(manifest, {
  pinnedOperatorNodeId, networkId, transitions = [], revocations = [],
  now = Date.now(), allowPrivateAddresses = false,
  requireSubnetDiversity = false, revokedNodeIds = null } = {}) {
  const chain = resolveOperatorKeyChain({ pinnedOperatorNodeId, networkId,
    transitions, revocations, now });
  if (!chain.ok) return chain;
  const fail = reason => Object.freeze({ ok: false, reason });
  const index = chain.keys.findIndex(k => k.nodeId === manifest?.operatorNodeId);
  if (index < 0) return fail('operator-not-pinned');
  if (index >= chain.revokedFromIndex) return fail('operator-key-revoked');
  const key = chain.keys[index];
  if (!Number.isSafeInteger(manifest.issuedAt)) return fail('invalid-manifest');
  if (key.validFrom !== null && manifest.issuedAt < key.validFrom - MAX_SKEW_MS) {
    return fail('operator-key-not-yet-valid');
  }
  if (key.validUntil !== null && manifest.issuedAt > key.validUntil + MAX_SKEW_MS) {
    return fail('operator-key-expired');
  }
  const v = verifyBootstrapManifest(manifest,
    { pinnedOperatorNodeId: manifest.operatorNodeId, networkId, now,
      allowPrivateAddresses, requireSubnetDiversity, revokedNodeIds });
  return v.ok ? Object.freeze({ ...v, operatorNodeId: manifest.operatorNodeId,
    currentOperatorNodeId: chain.currentNodeId }) : v;
}
