// Signed trust manifest: distributable governance for a public node --
// trusted-peer allowlist, relay allowlist, revoked nodeIds and revoked
// TLS certificate fingerprints in one operator-signed, expiring,
// sequence-pinned document (docs/public-network-profile.md).
//
// Gap closed here: the public profile took those four lists as raw,
// unsigned, non-expiring local options, so a stale or substituted
// allowlist/denylist was trusted as-is and revocation freshness
// (docs/mtls-lifecycle.md: CRL/OCSP or signed denylist distribution)
// had no authenticated vehicle. This manifest is signed by the pinned
// operator, bound to one networkId, expires (TTL <= 7 days), and
// carries a mandatory monotonic sequence so a caller pinning the
// highest accepted sequence refuses rollback to a still-unexpired
// manifest that re-admits a removed peer or drops a revocation.
// The operator can withhold a newer manifest (nodes then fail closed
// at expiry) but cannot forge one for another operator/network.
// This is distribution by file/config, not gossip, CRL or OCSP.
import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { normalizeTlsFingerprint } from './tls-identity.js';

const FIELDS = ['schemaVersion', 'protocol', 'operatorNodeId',
  'operatorPublicKeyPem', 'networkId', 'sequence', 'issuedAt',
  'expiresAt', 'trustedPeerIds', 'relayNodeIds', 'revokedNodeIds',
  'tlsRevokedFingerprints', 'signature'];
const MAX_IDS = 4096;
const MAX_FINGERPRINTS = 1024;
const MAX_TTL_MS = 7 * 24 * 3_600_000;
const MAX_SKEW_MS = 300_000;
const ID = /^[a-f0-9]{64}$/;
const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
    : JSON.stringify(v);
const exact = (o, keys) => !!o && typeof o === 'object' && !Array.isArray(o) &&
  Reflect.ownKeys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));

// Returns a sorted frozen copy, or null when malformed/duplicated.
function idList(value, { required = false } = {}) {
  if (!Array.isArray(value) || value.length > MAX_IDS ||
      (required && value.length === 0) ||
      value.some(id => typeof id !== 'string' || !ID.test(id)) ||
      new Set(value).size !== value.length) return null;
  return Object.freeze([...value].sort());
}
function fingerprintList(value) {
  if (!Array.isArray(value) || value.length > MAX_FINGERPRINTS) return null;
  const normalized = value.map(normalizeTlsFingerprint);
  if (normalized.some(fp => !fp) ||
      new Set(normalized).size !== normalized.length) return null;
  return Object.freeze(normalized.sort());
}
// Cross-list governance, shared by create (throw) and verify (reason).
function listProblem({ trusted, relay, revoked, operatorNodeId }) {
  if (!trusted || !relay || !revoked) return 'invalid-lists';
  const trustedSet = new Set(trusted);
  if (relay.some(id => !trustedSet.has(id))) return 'relay-not-trusted';
  const revokedSet = new Set(revoked);
  if (relay.some(id => revokedSet.has(id))) return 'relay-revoked';
  if (revokedSet.has(operatorNodeId)) return 'operator-revoked';
  return null;
}

export function createTrustManifest({ operatorIdentity, networkId, sequence,
  trustedPeerIds, relayNodeIds = [], revokedNodeIds = [],
  tlsRevokedFingerprints = [], issuedAt = Date.now(),
  ttlMs = 24 * 3_600_000 } = {}) {
  if (!operatorIdentity?.privateKey || !ID.test(operatorIdentity.nodeId ?? '') ||
      typeof operatorIdentity.publicKeyPem !== 'string') {
    throw new TypeError('Invalid operator identity');
  }
  if (!ID.test(networkId ?? '')) {
    throw new TypeError('networkId must be a SHA-256 hex id');
  }
  if (!Number.isSafeInteger(sequence) || sequence < 0) {
    throw new TypeError('sequence (anti-rollback) is required');
  }
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0 ||
      !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > MAX_TTL_MS) {
    throw new RangeError('Invalid manifest lifetime (TTL at most 7 days)');
  }
  const trusted = idList(trustedPeerIds, { required: true });
  if (!trusted) throw new TypeError('trustedPeerIds must be a non-empty array of unique SHA-256 node ids');
  const relay = idList(relayNodeIds);
  if (!relay) throw new TypeError('relayNodeIds must be an array of unique SHA-256 node ids');
  const revoked = idList(revokedNodeIds);
  if (!revoked) throw new TypeError('revokedNodeIds must be an array of unique SHA-256 node ids');
  const fingerprints = fingerprintList(tlsRevokedFingerprints);
  if (!fingerprints) throw new TypeError('tlsRevokedFingerprints must be unique SHA-256 fingerprints');
  const problem = listProblem({ trusted, relay, revoked,
    operatorNodeId: operatorIdentity.nodeId });
  if (problem) throw new TypeError(`Invalid trust lists: ${problem}`);
  const payload = { schemaVersion: 1, protocol: 'zion-trust-manifest-v1',
    operatorNodeId: operatorIdentity.nodeId,
    operatorPublicKeyPem: operatorIdentity.publicKeyPem,
    networkId, sequence, issuedAt, expiresAt: issuedAt + ttlMs,
    trustedPeerIds: trusted, relayNodeIds: relay,
    revokedNodeIds: revoked, tlsRevokedFingerprints: fingerprints };
  return Object.freeze({ ...payload,
    signature: sign(null, Buffer.from(canonical(payload)),
      operatorIdentity.privateKey).toString('base64') });
}

/**
 * Fail-closed verification against a pinned operator nodeId, the
 * expected network and (when given) the anti-rollback sequence pin.
 * Lists are re-validated here; a manifest not produced by
 * createTrustManifest gets no trust from its shape alone.
 */
export function verifyTrustManifest(manifest, { pinnedOperatorNodeId,
  networkId, now = Date.now(), minSequence = null } = {}) {
  const fail = reason => Object.freeze({ ok: false, reason });
  if (!ID.test(pinnedOperatorNodeId ?? '') || !ID.test(networkId ?? '')) {
    return fail('invalid-pin');
  }
  if (minSequence !== null &&
      (!Number.isSafeInteger(minSequence) || minSequence < 0)) {
    return fail('invalid-min-sequence');
  }
  if (!exact(manifest, FIELDS) || manifest.schemaVersion !== 1 ||
      manifest.protocol !== 'zion-trust-manifest-v1' ||
      typeof manifest.operatorPublicKeyPem !== 'string' ||
      manifest.operatorPublicKeyPem.length > 512 ||
      !Number.isSafeInteger(manifest.sequence) || manifest.sequence < 0) {
    return fail('invalid-manifest');
  }
  if (manifest.operatorNodeId !== pinnedOperatorNodeId) {
    return fail('operator-not-pinned');
  }
  if (manifest.networkId !== networkId) return fail('wrong-network');
  if (minSequence !== null && manifest.sequence < minSequence) {
    return fail('manifest-rollback');
  }
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(manifest.issuedAt) ||
      !Number.isSafeInteger(manifest.expiresAt) ||
      manifest.issuedAt > now + MAX_SKEW_MS || manifest.expiresAt <= now ||
      manifest.expiresAt <= manifest.issuedAt ||
      manifest.expiresAt - manifest.issuedAt > MAX_TTL_MS) {
    return fail('expired-or-time-invalid');
  }
  const trusted = idList(manifest.trustedPeerIds, { required: true });
  const relay = idList(manifest.relayNodeIds);
  const revoked = idList(manifest.revokedNodeIds);
  const fingerprints = fingerprintList(manifest.tlsRevokedFingerprints);
  if (!fingerprints) return fail('invalid-lists');
  const problem = listProblem({ trusted, relay, revoked,
    operatorNodeId: manifest.operatorNodeId });
  if (problem) return fail(problem);
  let publicKey;
  try { publicKey = createPublicKey(manifest.operatorPublicKeyPem); }
  catch { return fail('invalid-key'); }
  if (publicKey.asymmetricKeyType !== 'ed25519') return fail('invalid-key');
  const derived = createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  if (derived !== manifest.operatorNodeId) return fail('identity-mismatch');
  const sig = typeof manifest.signature === 'string' &&
    manifest.signature.length <= 128
    ? Buffer.from(manifest.signature, 'base64') : null;
  if (!sig || sig.length !== 64 || sig.toString('base64') !== manifest.signature) {
    return fail('invalid-signature');
  }
  const { signature: _s, ...payload } = manifest;
  let ok = false;
  try { ok = verify(null, Buffer.from(canonical(payload)), publicKey, sig); }
  catch { ok = false; }
  if (!ok) return fail('invalid-signature');
  return Object.freeze({ ok: true, sequence: manifest.sequence,
    expiresAt: manifest.expiresAt, trustedPeerIds: trusted,
    relayNodeIds: relay, revokedNodeIds: revoked,
    tlsRevokedFingerprints: fingerprints });
}
