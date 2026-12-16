import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { createStorageChallenge, verifyStorageChallengeResponse } from './storage-challenge.js';

const ID = /^[a-f0-9]{64}$/;
const MAX_REVOKED_PEERS = 10_000;
const sha256 = value => createHash('sha256').update(value).digest('hex');
function nodeIdFromPublicKey(pem) {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new TypeError('Storage audit identities must use Ed25519');
  return sha256(key.export({ type:'spki', format:'der' }));
}
function challengePayload(envelope) {
  const c = envelope.challenge;
  return JSON.stringify({ version:envelope.version, auditorNodeId:envelope.auditorNodeId,
    auditorPublicKeyPem:envelope.auditorPublicKeyPem, expiresAt:envelope.expiresAt, challenge:{
      version:c.version, challengeId:c.challengeId, root:c.root, byteLength:c.byteLength,
      leafSize:c.leafSize, leafCount:c.leafCount, indices:c.indices
    } });
}
function responsePayload({ version, peerNodeId, response }) {
  return JSON.stringify({ version, peerNodeId, response });
}
function validId(value) { return typeof value === 'string' && ID.test(value); }
// Strict v1 wire conformance (docs/WHITEPAPER.md section 12;
// AUDIT_CURRENT_ZION P2-17): closed envelope field sets, bounded PEM,
// canonical base64 signature of 64 bytes.
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function decodeCanonicalSignature(value) {
  if (typeof value !== 'string' || value.length > 128) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}
function privateMatchesIdentity(identity) {
  try {
    return identity.privateKey.asymmetricKeyType === 'ed25519' &&
      sha256(createPublicKey(identity.privateKey).export({ type:'spki', format:'der' })) === identity.nodeId;
  } catch { return false; }
}
function validChallengeId(value) { return typeof value === 'string' && /^[a-f0-9]{32}$/.test(value); }

/** Sign an audit challenge so peers can authenticate who requested the proof. */
export function signStorageAuditChallenge({ challenge, auditorIdentity, expiresAt } = {}) {
  if (!exactFields(challenge, ['version','challengeId','root','byteLength','leafSize','leafCount','indices']) ||
      !Number.isSafeInteger(expiresAt) || expiresAt <= 0 || !auditorIdentity?.privateKey || !validId(auditorIdentity.nodeId) ||
      typeof auditorIdentity.publicKeyPem !== 'string' || auditorIdentity.publicKeyPem.length > 512 ||
      nodeIdFromPublicKey(auditorIdentity.publicKeyPem) !== auditorIdentity.nodeId ||
      !privateMatchesIdentity(auditorIdentity)) {
    throw new TypeError('Invalid auditor identity or challenge');
  }
  const envelope = { version:1, auditorNodeId:auditorIdentity.nodeId,
    auditorPublicKeyPem:auditorIdentity.publicKeyPem, expiresAt, challenge };
  return Object.freeze({ ...envelope, signature:sign(null, Buffer.from(challengePayload(envelope)), auditorIdentity.privateKey).toString('base64') });
}

/** Verify challenge signature and bind the claimed auditor ID to its Ed25519 public key. */
export function verifyStorageAuditChallenge(envelope, { isTrustedAuditor = () => false, now = Date.now() } = {}) {
  if (!exactFields(envelope, ['version','auditorNodeId','auditorPublicKeyPem','expiresAt','challenge','signature']) ||
      envelope.version !== 1 ||
      !exactFields(envelope.challenge, ['version','challengeId','root','byteLength','leafSize','leafCount','indices']) ||
      !validId(envelope.auditorNodeId) || !Number.isSafeInteger(envelope.expiresAt) || envelope.expiresAt <= now || typeof envelope.auditorPublicKeyPem !== 'string' ||
      envelope.auditorPublicKeyPem.length > 512 || !decodeCanonicalSignature(envelope.signature) ||
      typeof isTrustedAuditor !== 'function') return { ok:false, reason:'invalid-envelope' };
  try {
    if (nodeIdFromPublicKey(envelope.auditorPublicKeyPem) !== envelope.auditorNodeId ||
        isTrustedAuditor(envelope.auditorNodeId, envelope.auditorPublicKeyPem) !== true ||
        !verify(null, Buffer.from(challengePayload(envelope)), createPublicKey(envelope.auditorPublicKeyPem), decodeCanonicalSignature(envelope.signature))) {
      return { ok:false, reason:'untrusted-or-invalid-auditor' };
    }
  } catch { return { ok:false, reason:'untrusted-or-invalid-auditor' }; }
  return { ok:true, auditorNodeId:envelope.auditorNodeId, challenge:envelope.challenge };
}

/** Sign the sampled Merkle proof response with the storage provider's peer identity. */
export function signStorageAuditResponse({ response, peerIdentity } = {}) {
  if (!exactFields(response, ['version','challengeId','root','samples']) || !peerIdentity?.privateKey || !validId(peerIdentity.nodeId) ||
      typeof peerIdentity.publicKeyPem !== 'string' || peerIdentity.publicKeyPem.length > 512 ||
      nodeIdFromPublicKey(peerIdentity.publicKeyPem) !== peerIdentity.nodeId ||
      !privateMatchesIdentity(peerIdentity)) throw new TypeError('Invalid peer identity or response');
  const payload = { version:1, peerNodeId:peerIdentity.nodeId, response };
  return Object.freeze({ ...payload, peerPublicKeyPem:peerIdentity.publicKeyPem,
    signature:sign(null, Buffer.from(responsePayload(payload)), peerIdentity.privateKey).toString('base64') });
}

/**
 * Stateful auditor: limits outstanding work, expires sessions, authenticates responses,
 * validates Merkle samples, and consumes each challenge exactly once. State is in-memory;
 * production deployments must persist/coordinate consumed IDs across restarts or replicas.
 * Optional authorizePeer(nodeId): synchronous voucher-admission gate (exact true,
 * default off) checked before a session slot is consumed and re-checked at verify
 * time before any signature/Merkle work; a revokePeer tombstone wins over the
 * authorizer, purges that peer's pending sessions, and is persisted as a purge
 * when a stateStore is configured. See docs/storage-audit-authorizer.md.
 */
export class StorageAuditSessions {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !['auditorIdentity', 'now', 'ttlMs', 'maxPending', 'isTrustedPeer', 'stateStore', 'authorizePeer', 'revokedNodeIds'].includes(k))) {
      throw new TypeError('Unknown storage audit sessions option');
    }
    const { auditorIdentity, now = () => Date.now(), ttlMs = 60_000, maxPending = 10_000,
      isTrustedPeer = () => true, stateStore = null, authorizePeer = null, revokedNodeIds = null } = options;
    if (!auditorIdentity?.privateKey || !validId(auditorIdentity.nodeId) ||
        nodeIdFromPublicKey(auditorIdentity.publicKeyPem) !== auditorIdentity.nodeId ||
        typeof now !== 'function' || !Number.isSafeInteger(ttlMs) || ttlMs < 1000 || ttlMs > 24*60*60_000 ||
        !Number.isSafeInteger(maxPending) || maxPending < 1 || maxPending > 1_000_000 ||
        typeof isTrustedPeer !== 'function' || (authorizePeer !== null && typeof authorizePeer !== 'function') || (stateStore !== null && (typeof stateStore.load !== 'function' || typeof stateStore.save !== 'function'))) throw new TypeError('Invalid storage audit session configuration');
    this.auditorIdentity = auditorIdentity;
    this.now = now; this.ttlMs = ttlMs; this.maxPending = maxPending; this.isTrustedPeer = isTrustedPeer;
    this.pending = new Map(); this.consumed = new Map(); this.stateStore = stateStore;
    // Optional revokedNodeIds seed/live Set (docs/storage-tombstone-seeds.md):
    // tombstones win over authorizePeer; absent = previous behavior.
    if (revokedNodeIds !== null && (!(revokedNodeIds instanceof Set || Array.isArray(revokedNodeIds)) ||
        revokedNodeIds.size > 4096 || revokedNodeIds.length > 4096 ||
        [...revokedNodeIds].some(id => typeof id !== 'string' || id.length < 1 ||
          id.length > 256 || /[\r\n\0]/.test(id)))) {
      throw new TypeError('revokedNodeIds must be an array/Set of at most 4096 peer IDs');
    }
    this.authorizePeer = authorizePeer;
    this.revokedPeers = revokedNodeIds instanceof Set ? revokedNodeIds
      : new Set(revokedNodeIds ?? []);
    if (stateStore) {
      const state = stateStore.load();
      if (!state || !Array.isArray(state.pending) || !Array.isArray(state.consumed) ||
          state.pending.length > maxPending || state.consumed.length > maxPending * 10) {
        throw Object.assign(new Error('Persisted storage audit state is invalid or exceeds configured bounds'), { code:'ZION_AUDIT_STATE_CORRUPT' });
      }
      for (const item of state.pending) {
        if (!item || !validChallengeId(item.id) || !validId(item.peerNodeId) || !Number.isSafeInteger(item.issuedAt) ||
            !Number.isSafeInteger(item.expiresAt) || !item.challenge || item.challenge.challengeId !== item.id ||
            this.pending.has(item.id)) throw Object.assign(new Error('Persisted pending audit record is invalid'), { code:'ZION_AUDIT_STATE_CORRUPT' });
        if (this.revokedPeers.has(item.peerNodeId)) continue; // seeded tombstone purges persisted session
        this.pending.set(item.id, { challenge:item.challenge, peerNodeId:item.peerNodeId, issuedAt:item.issuedAt, expiresAt:item.expiresAt });
      }
      for (const item of state.consumed) {
        if (!Array.isArray(item) || !validChallengeId(item[0]) || !Number.isSafeInteger(item[1]) || this.consumed.has(item[0])) {
          throw Object.assign(new Error('Persisted consumed audit record is invalid'), { code:'ZION_AUDIT_STATE_CORRUPT' });
        }
        this.consumed.set(item[0], item[1]);
      }
    }
  }
  #admitted(nodeId) {
    if (this.revokedPeers.has(nodeId)) return false;
    if (!this.authorizePeer) return true;
    try { return this.authorizePeer(nodeId) === true; } catch { return false; }
  }
  /** Tombstone a peer: no new sessions, pending sessions purged, proofs refused. */
  revokePeer(nodeId) {
    if (typeof nodeId !== 'string' || nodeId.length < 1 || nodeId.length > 256 || /[\r\n\0]/.test(nodeId)) {
      throw new TypeError('nodeId must be a peer id');
    }
    if (!this.revokedPeers.has(nodeId) && this.revokedPeers.size >= MAX_REVOKED_PEERS) {
      throw new RangeError('Revoked-peer tombstone capacity reached');
    }
    this.revokedPeers.add(nodeId);
    const nextPending = new Map([...this.pending].filter(([, item]) => item.peerNodeId !== nodeId));
    if (nextPending.size !== this.pending.size) {
      this.#saveState(nextPending, this.consumed);
      this.pending = nextPending;
    }
  }
  #saveState(pending = this.pending, consumed = this.consumed) {
    if (!this.stateStore) return;
    this.stateStore.save({
      pending: [...pending.entries()].map(([id, item]) => ({ id, peerNodeId:item.peerNodeId, issuedAt:item.issuedAt, expiresAt:item.expiresAt, challenge:item.challenge })),
      consumed: [...consumed.entries()]
    });
  }
  #prune(now) {
    for (const [id, item] of this.pending) if (item.expiresAt <= now) this.pending.delete(id);
    for (const [id, expiresAt] of this.consumed) if (expiresAt <= now) this.consumed.delete(id);
  }
  issue({ commitment, peerNodeId, sampleCount = 3 } = {}) {
    if (!validId(peerNodeId)) throw new TypeError('Invalid target peer ID');
    if (!this.#admitted(peerNodeId)) {
      throw Object.assign(new Error('Peer is not admitted'), { code:'ZION_AUDIT_NOT_ADMITTED' });
    }
    const now = this.now(); this.#prune(now);
    if (this.pending.size >= this.maxPending) throw Object.assign(new Error('Too many pending storage audits'), { code:'ZION_AUDIT_CAPACITY' });
    const challenge = createStorageChallenge({ commitment, sampleCount });
    if (this.pending.has(challenge.challengeId) || this.consumed.has(challenge.challengeId)) throw new Error('Challenge ID collision');
    const expiresAt = now + this.ttlMs;
    const item = { challenge, peerNodeId, issuedAt:now, expiresAt };
    const nextPending = new Map(this.pending); nextPending.set(challenge.challengeId, item);
    this.#saveState(nextPending, this.consumed);
    this.pending.set(challenge.challengeId, item);
    return Object.freeze(signStorageAuditChallenge({ challenge, auditorIdentity:this.auditorIdentity, expiresAt }));
  }
  verify({ envelope, signedResponse } = {}) {
    const now = this.now(); this.#prune(now);
    const challenge = envelope?.challenge;
    const id = challenge?.challengeId;
    if (typeof id !== 'string' || !this.pending.has(id)) {
      return { ok:false, reason:this.consumed.has(id) ? 'replay' : 'unknown-or-expired-challenge' };
    }
    const session = this.pending.get(id);
    if (session.expiresAt <= now) { this.pending.delete(id); return { ok:false, reason:'expired-challenge' }; }
    if (!this.#admitted(session.peerNodeId)) return { ok:false, reason:'peer-not-admitted' };
    if (!exactFields(signedResponse, ['version','peerNodeId','response','peerPublicKeyPem','signature']) ||
        signedResponse.version !== 1 || signedResponse.peerNodeId !== session.peerNodeId ||
        typeof signedResponse.peerPublicKeyPem !== 'string' || signedResponse.peerPublicKeyPem.length > 512 ||
        !decodeCanonicalSignature(signedResponse.signature)) return { ok:false, reason:'invalid-peer-envelope' };
    try {
      if (nodeIdFromPublicKey(signedResponse.peerPublicKeyPem) !== session.peerNodeId ||
          this.isTrustedPeer(session.peerNodeId, signedResponse.peerPublicKeyPem) !== true ||
          !verify(null, Buffer.from(responsePayload({version:1,peerNodeId:signedResponse.peerNodeId,response:signedResponse.response})),
            createPublicKey(signedResponse.peerPublicKeyPem), decodeCanonicalSignature(signedResponse.signature))) {
        return { ok:false, reason:'invalid-peer-signature' };
      }
    } catch { return { ok:false, reason:'invalid-peer-signature' }; }
    const result = verifyStorageChallengeResponse({ challenge:session.challenge, response:signedResponse.response });
    if (!result.ok) return { ...result, reason:`invalid-proof:${result.reason}` };
    // Mirror the restart-load consumed ceiling (maxPending*10) on write:
    // crossing it would persist a snapshot the constructor rejects as
    // corrupt, bricking anti-replay state. Fail closed, challenge pending.
    if (this.consumed.size >= this.maxPending * 10) return { ok:false, reason:'consumed-capacity-reached' };
    const nextPending = new Map(this.pending); nextPending.delete(id);
    const nextConsumed = new Map(this.consumed); nextConsumed.set(id, now + this.ttlMs);
    this.#saveState(nextPending, nextConsumed);
    this.pending.delete(id);
    this.consumed.set(id, now + this.ttlMs);
    return Object.freeze({ ok:true, peerNodeId:session.peerNodeId, challengeId:id, verifiedSamples:result.verifiedSamples,
      issuedAt:session.issuedAt, verifiedAt:now });
  }
  get pendingCount() { return this.pending.size; }
}
