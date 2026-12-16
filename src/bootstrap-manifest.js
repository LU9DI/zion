// Signed public bootstrap manifest: the distributable form of the
// operator-chosen bootstrap announcements bootstrap-join.js consumes.
//
// Gap closed here: join() took announcements from memory only, so a
// public release had no authenticated, expiring way to ship bootstrap
// seeds -- a stale or substituted seed list would be trusted as-is.
// A manifest is signed by an operator identity the client pins out of
// band, bound to one networkId, and expires; every contained
// announcement is still individually signed by its own peer and is
// re-verified here. The operator can withhold or stale the list (join
// then fails closed) but cannot forge a peer announcement or redirect
// a seed to an identity that did not sign it. This does not make the
// listed peers reachable: NAT limits in bootstrap-join.js still apply,
// and loopback tests prove nothing about the public internet.
//
// Anti-rollback: an optional signed monotonic `sequence` lets a caller
// pin the highest sequence it has accepted (`minSequence`); an older,
// still-unexpired manifest (e.g. reintroducing a removed seed) is then
// refused as 'manifest-rollback'. Without a pin, previous behavior is
// unchanged. The pin itself is operator state (persist it like the
// operator pin); this module only enforces it fail-closed.
import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { classifyHost, verifyPeerAnnouncement } from './peer-discovery.js';

const FIELDS = ['schemaVersion', 'protocol', 'operatorNodeId',
  'operatorPublicKeyPem', 'networkId', 'issuedAt', 'expiresAt',
  'announcements', 'signature'];
const MAX_BOOTSTRAP = 8;
const MAX_TTL_MS = 7 * 24 * 3_600_000;
const MAX_SKEW_MS = 300_000;
const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object'
    ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
    : JSON.stringify(v);
const ID = /^[a-f0-9]{64}$/;
// Optional tombstone seed (docs/bootstrap-manifest-tombstone-seed.md):
// array snapshot or live Set re-read per call, <=4096. Absent (null) =
// previous behavior; malformed fails closed, never silently ignored.
const seedSet = seed => {
  if (seed === null) return null;
  const ids = seed instanceof Set ? [...seed] : seed;
  return Array.isArray(ids) && ids.length <= 4096 &&
    ids.every(id => ID.test(id ?? '')) ? new Set(ids) : false;
};
const exact = (o, keys) => !!o && typeof o === 'object' && !Array.isArray(o) &&
  Reflect.ownKeys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));

export function createBootstrapManifest({ operatorIdentity, networkId,
  announcements, issuedAt = Date.now(), ttlMs = 24 * 3_600_000,
  allowPrivateAddresses = false, revokedNodeIds = null,
  sequence = null } = {}) {
  const revoked = seedSet(revokedNodeIds);
  if (revoked === false) throw new TypeError('Invalid revokedNodeIds seed');
  if (revoked?.has(operatorIdentity?.nodeId)) {
    throw new TypeError('Operator is revoked');
  }
  if (!operatorIdentity?.privateKey ||
      !/^[a-f0-9]{64}$/.test(operatorIdentity.nodeId ?? '') ||
      typeof operatorIdentity.publicKeyPem !== 'string') {
    throw new TypeError('Invalid operator identity');
  }
  if (typeof networkId !== 'string' || !/^[a-f0-9]{64}$/.test(networkId)) {
    throw new TypeError('networkId must be a SHA-256 hex id');
  }
  if (!Array.isArray(announcements) || announcements.length < 1 ||
      announcements.length > MAX_BOOTSTRAP) {
    throw new RangeError(`announcements must hold 1..${MAX_BOOTSTRAP} entries`);
  }
  if (sequence !== null &&
      (!Number.isSafeInteger(sequence) || sequence < 0)) {
    throw new TypeError('sequence must be a non-negative safe integer');
  }
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0 ||
      !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > MAX_TTL_MS) {
    throw new RangeError('Invalid manifest lifetime');
  }
  const seen = new Set();
  for (const ann of announcements) {
    const v = verifyPeerAnnouncement(ann, { now: issuedAt, allowPrivateAddresses });
    if (!v.ok) throw new TypeError(`Invalid bootstrap announcement: ${v.reason}`);
    if (revoked?.has(ann.nodeId)) throw new TypeError('Bootstrap seed is revoked');
    if (seen.has(ann.nodeId)) throw new TypeError('Duplicate bootstrap nodeId');
    seen.add(ann.nodeId);
  }
  const payload = { schemaVersion: 1, protocol: 'zion-bootstrap-manifest-v1',
    operatorNodeId: operatorIdentity.nodeId,
    operatorPublicKeyPem: operatorIdentity.publicKeyPem,
    networkId, issuedAt, expiresAt: issuedAt + ttlMs,
    ...(sequence !== null ? { sequence } : {}),
    announcements: announcements.map(a => ({ ...a })) };
  return Object.freeze({ ...payload,
    signature: sign(null, Buffer.from(canonical(payload)),
      operatorIdentity.privateKey).toString('base64') });
}

/**
 * Fail-closed verification against a pinned operator nodeId and the
 * expected network. On success returns the announcements plus subnet
 * diversity of the seed set (a single-subnet list is eclipse-prone;
 * callers may require diversity, it is always reported).
 */
export function verifyBootstrapManifest(manifest, { pinnedOperatorNodeId,
  networkId, now = Date.now(), allowPrivateAddresses = false,
  requireSubnetDiversity = false, revokedNodeIds = null,
  minSequence = null } = {}) {
  const fail = reason => Object.freeze({ ok: false, reason });
  const revoked = seedSet(revokedNodeIds);
  if (revoked === false) return fail('invalid-revocation-seed');
  if (!/^[a-f0-9]{64}$/.test(pinnedOperatorNodeId ?? '') ||
      !/^[a-f0-9]{64}$/.test(networkId ?? '')) return fail('invalid-pin');
  if (minSequence !== null &&
      (!Number.isSafeInteger(minSequence) || minSequence < 0)) {
    return fail('invalid-min-sequence');
  }
  const fields = manifest && typeof manifest === 'object' &&
    Object.hasOwn(manifest, 'sequence') ? [...FIELDS, 'sequence'] : FIELDS;
  if (!exact(manifest, fields) || manifest.schemaVersion !== 1 ||
      manifest.protocol !== 'zion-bootstrap-manifest-v1' ||
      !Array.isArray(manifest.announcements) ||
      manifest.announcements.length < 1 ||
      manifest.announcements.length > MAX_BOOTSTRAP ||
      typeof manifest.operatorPublicKeyPem !== 'string' ||
      manifest.operatorPublicKeyPem.length > 512) return fail('invalid-manifest');
  if (manifest.operatorNodeId !== pinnedOperatorNodeId) return fail('operator-not-pinned');
  // Tombstone wins over the pin: a seeded operator verifies nothing.
  if (revoked?.has(manifest.operatorNodeId)) return fail('operator-revoked');
  if (manifest.networkId !== networkId) return fail('wrong-network');
  // Anti-rollback pin: a sequenced manifest below the pin, or an
  // unsequenced manifest presented against any pin, is a rollback.
  // Sequence validity itself is inside the signed payload checked below.
  if (minSequence !== null &&
      (!Number.isSafeInteger(manifest.sequence) ||
       manifest.sequence < minSequence)) {
    return fail('manifest-rollback');
  }
  if (Object.hasOwn(manifest, 'sequence') &&
      (!Number.isSafeInteger(manifest.sequence) || manifest.sequence < 0)) {
    return fail('invalid-manifest');
  }
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(manifest.issuedAt) ||
      !Number.isSafeInteger(manifest.expiresAt) ||
      manifest.issuedAt > now + MAX_SKEW_MS || manifest.expiresAt <= now ||
      manifest.expiresAt <= manifest.issuedAt ||
      manifest.expiresAt - manifest.issuedAt > MAX_TTL_MS) {
    return fail('expired-or-time-invalid');
  }
  let publicKey;
  try { publicKey = createPublicKey(manifest.operatorPublicKeyPem); }
  catch { return fail('invalid-key'); }
  if (publicKey.asymmetricKeyType !== 'ed25519') return fail('invalid-key');
  const derived = createHash('sha256')
    .update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  if (derived !== manifest.operatorNodeId) return fail('identity-mismatch');
  const seen = new Set(); const subnets = new Set(); const survivors = [];
  for (const ann of manifest.announcements) {
    const v = verifyPeerAnnouncement(ann, { now, allowPrivateAddresses });
    if (!v.ok) return fail(`announcement:${v.reason}`);
    if (seen.has(ann.nodeId)) return fail('duplicate-bootstrap-node');
    seen.add(ann.nodeId);
    // Seeded seeds are dropped, never returned/dialed; the operator
    // signature below still covers the full presented list.
    if (revoked?.has(ann.nodeId)) continue;
    survivors.push(ann);
    subnets.add(classifyHost(ann.host)?.subnet);
  }
  if (survivors.length < 1) return fail('all-bootstrap-revoked');
  if (requireSubnetDiversity && manifest.announcements.length > 1 &&
      subnets.size < 2) return fail('single-subnet-bootstrap');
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
  return Object.freeze({ ok: true,
    announcements: Object.freeze(survivors.map(a => Object.freeze({ ...a }))),
    subnetCount: subnets.size, expiresAt: manifest.expiresAt,
    sequence: Object.hasOwn(manifest, 'sequence') ? manifest.sequence : null });
}
