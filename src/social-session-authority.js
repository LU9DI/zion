import {
  createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify,
} from 'node:crypto';

const VERSION = 1;
const DEFAULT_CHALLENGE_TTL_MS = 60_000;
const DEFAULT_SESSION_TTL_MS = 30 * 60_000;

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  return JSON.stringify(value);
}
function digest(token) { return createHash('sha256').update(token).digest('hex'); }
// Strict v1 wire conformance (docs/SOCIAL_SESSION_AUTH.md;
// docs/WHITEPAPER.md section 12): closed challenge/proof field sets,
// Ed25519 keys only, canonical base64 signature of 64 bytes.
const CHALLENGE_FIELDS = ['version', 'challengeId', 'nonce', 'identityId', 'issuedAt', 'expiresAt'];
const exactFields = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
function decodeCanonicalSignature(value) {
  if (typeof value !== 'string' || value.length > 128) return null;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 64 && decoded.toString('base64') === value ? decoded : null;
}

/** Client helper: signs the exact challenge fields returned by the authority. */
export function createSocialAuthenticationProof(challenge, signingPrivateKeyPem) {
  // Bounded field lengths match what issueChallenge mints (32-hex id,
  // 43-char base64url nonce, zion:<64-hex> identity); anything larger is not
  // a challenge this authority issued and must not be signed over.
  if (!exactFields(challenge, CHALLENGE_FIELDS) || challenge.version !== VERSION ||
    typeof challenge.challengeId !== 'string' || challenge.challengeId.length < 1 || challenge.challengeId.length > 128 ||
    typeof challenge.nonce !== 'string' || challenge.nonce.length < 1 || challenge.nonce.length > 128 ||
    typeof challenge.identityId !== 'string' || challenge.identityId.length < 1 || challenge.identityId.length > 128 ||
    !Number.isSafeInteger(challenge.issuedAt) || !Number.isSafeInteger(challenge.expiresAt)) throw new TypeError('invalid authentication challenge');
  let privateKey;
  try { privateKey = createPrivateKey(signingPrivateKeyPem); } catch { throw new TypeError('signingPrivateKeyPem is invalid'); }
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new TypeError('Signing keys must use Ed25519');
  const payload = { version: VERSION, challengeId: challenge.challengeId, nonce: challenge.nonce, identityId: challenge.identityId, issuedAt: challenge.issuedAt, expiresAt: challenge.expiresAt };
  return Object.freeze({ ...payload, signature: sign(null, Buffer.from(canonical(payload)), privateKey).toString('base64') });
}

/**
 * In-memory one-time challenge and identity-bound session authority.
 * Sessions intentionally expire on process restart; persist neither raw tokens nor private keys.
 */
export class SocialSessionAuthority {
  #challenges = new Map();
  #challengeCountByIdentity = new Map();
  #sessions = new Map();
  #lastPruneAt = null;
  // Revocation fencing: revokeIdentity() bumps the identity's generation so
  // a createSession()/issueChallenge() that is awaiting the directory lookup
  // cannot mint a session/challenge after revocation has already returned.
  #revocationGeneration = new Map();
  #inFlightByIdentity = new Map();

  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !['identityDirectory', 'now', 'challengeTtlMs', 'sessionTtlMs', 'maxPendingChallenges', 'maxSessions', 'maxPendingChallengesPerIdentity', 'pruneIntervalMs', 'revokedIdentityIds'].includes(k))) {
      throw new TypeError('Unknown social session authority option');
    }
    const { identityDirectory, now = () => Date.now(), challengeTtlMs = DEFAULT_CHALLENGE_TTL_MS,
      sessionTtlMs = DEFAULT_SESSION_TTL_MS, maxPendingChallenges = 10_000, maxSessions = 100_000,
      maxPendingChallengesPerIdentity = 5, pruneIntervalMs = 1_000, revokedIdentityIds = null } = options;
    if (!identityDirectory || typeof identityDirectory.getById !== 'function') throw new TypeError('identityDirectory.getById is required');
    if (typeof now !== 'function') throw new TypeError('now must be a function');
    if (!Number.isSafeInteger(challengeTtlMs) || challengeTtlMs < 5_000 || challengeTtlMs > 5 * 60_000) throw new RangeError('challengeTtlMs must be 5000..300000');
    if (!Number.isSafeInteger(sessionTtlMs) || sessionTtlMs < 60_000 || sessionTtlMs > 24 * 60 * 60_000) throw new RangeError('sessionTtlMs must be 60000..86400000');
    if (!Number.isSafeInteger(maxPendingChallenges) || maxPendingChallenges < 1 || maxPendingChallenges > 1_000_000 || !Number.isSafeInteger(maxSessions) || maxSessions < 1 || maxSessions > 1_000_000) throw new RangeError('invalid capacity limits');
    if (!Number.isSafeInteger(maxPendingChallengesPerIdentity) || maxPendingChallengesPerIdentity < 1 || maxPendingChallengesPerIdentity > 100) throw new RangeError('maxPendingChallengesPerIdentity must be 1..100');
    if (!Number.isSafeInteger(pruneIntervalMs) || pruneIntervalMs < 0 || pruneIntervalMs > 60_000) throw new RangeError('pruneIntervalMs must be 0..60000');
    this.identityDirectory = identityDirectory; this.now = now; this.challengeTtlMs = challengeTtlMs;
    this.sessionTtlMs = sessionTtlMs; this.maxPendingChallenges = maxPendingChallenges; this.maxSessions = maxSessions;
    this.maxPendingChallengesPerIdentity = maxPendingChallengesPerIdentity; this.pruneIntervalMs = pruneIntervalMs;
    // Optional identity tombstone seed (array snapshot or live Set,
    // docs/session-authority-tombstone-seed.md): a restarted authority
    // need not replay revokeIdentity() per id before first use. Wins
    // over directory admission at challenge/session/authenticate.
    if (revokedIdentityIds !== null) {
      const ids = revokedIdentityIds instanceof Set ? [...revokedIdentityIds] : revokedIdentityIds;
      if (!Array.isArray(ids) || ids.length > 4096 ||
          ids.some(id => typeof id !== 'string' || id.length < 1 || id.length > 128 || /[\r\n\0]/.test(id))) {
        throw new TypeError('revokedIdentityIds must be an array/Set of at most 4096 bounded identity ids');
      }
    }
    this.revokedIdentityIds = revokedIdentityIds instanceof Set ? revokedIdentityIds
      : revokedIdentityIds === null ? null : new Set(revokedIdentityIds);
  }
  #tombstoned(identityId) { return this.revokedIdentityIds?.has(identityId) === true; }

  #trackInFlight(identityId) {
    this.#inFlightByIdentity.set(identityId, (this.#inFlightByIdentity.get(identityId) ?? 0) + 1);
    return this.#revocationGeneration.get(identityId) ?? 0;
  }
  #untrackInFlight(identityId) {
    const remaining = (this.#inFlightByIdentity.get(identityId) ?? 1) - 1;
    if (remaining > 0) this.#inFlightByIdentity.set(identityId, remaining);
    else {
      this.#inFlightByIdentity.delete(identityId);
      // Generation entries only need to outlive in-flight work; dropping
      // them here keeps the map bounded by concurrent activity.
      if (!this.#challengeCountByIdentity.has(identityId)) this.#revocationGeneration.delete(identityId);
    }
  }
  #revokedSince(identityId, generation) {
    return (this.#revocationGeneration.get(identityId) ?? 0) !== generation;
  }

  async issueChallenge(identityId) {
    // Unauthenticated endpoint: reject oversized ids before they become map
    // keys or directory lookup work. Real ids are zion:<64-hex> (69 chars).
    if (typeof identityId !== 'string' || identityId.length < 1 || identityId.length > 128) {
      throw Object.assign(new Error('identity_not_found'), { code: 'IDENTITY_NOT_FOUND' });
    }
    if (this.#tombstoned(identityId)) throw Object.assign(new Error('identity_not_found'), { code: 'IDENTITY_NOT_FOUND' });
    this.#maybePrune();
    const generation = this.#trackInFlight(identityId);
    try {
      const profile = await this.identityDirectory.getById(identityId);
      if (!profile || this.#tombstoned(identityId) || this.#revokedSince(identityId, generation)) throw Object.assign(new Error('identity_not_found'), { code: 'IDENTITY_NOT_FOUND' });
      if (this.#challenges.size >= this.maxPendingChallenges) this.#prune();
      if (this.#challenges.size >= this.maxPendingChallenges) throw Object.assign(new Error('challenge_capacity_reached'), { code: 'CAPACITY' });
      // identityIds are public and this endpoint is unauthenticated, so the
      // per-identity cap must not become a lockout: rejecting at the cap
      // would let anyone fill it and keep the owner from logging in.
      // Instead, at the cap only the OLDEST pending challenge for that
      // identity is evicted (FIFO); every other pending challenge stays
      // usable, and the owner can always obtain a fresh challenge.
      if ((this.#challengeCountByIdentity.get(identityId) ?? 0) >= this.maxPendingChallengesPerIdentity) this.#prune();
      while ((this.#challengeCountByIdentity.get(identityId) ?? 0) >= this.maxPendingChallengesPerIdentity) {
        let evicted = false;
        for (const [id, pending] of this.#challenges) {
          if (pending.identityId === identityId) { this.#deleteChallenge(id); evicted = true; break; }
        }
        if (!evicted) break;
      }
      const issuedAt = this.now();
      const challenge = Object.freeze({ version: VERSION, challengeId: randomBytes(16).toString('hex'), nonce: randomBytes(32).toString('base64url'), identityId, issuedAt, expiresAt: issuedAt + this.challengeTtlMs });
      this.#challenges.set(challenge.challengeId, challenge);
      this.#challengeCountByIdentity.set(identityId, (this.#challengeCountByIdentity.get(identityId) ?? 0) + 1);
      return challenge;
    } finally { this.#untrackInFlight(identityId); }
  }

  #deleteChallenge(challengeId) {
    const challenge = this.#challenges.get(challengeId);
    if (!challenge) return false;
    this.#challenges.delete(challengeId);
    const remaining = (this.#challengeCountByIdentity.get(challenge.identityId) ?? 1) - 1;
    if (remaining > 0) this.#challengeCountByIdentity.set(challenge.identityId, remaining);
    else this.#challengeCountByIdentity.delete(challenge.identityId);
    return true;
  }

  async createSession(proof) {
    if (!proof || typeof proof !== 'object' || Array.isArray(proof) || typeof proof.challengeId !== 'string') throw new TypeError('invalid authentication proof');
    const challenge = this.#challenges.get(proof.challengeId);
    // Consume before verification: every proof attempt is one-shot, including invalid attempts.
    this.#deleteChallenge(proof.challengeId);
    const now = this.now();
    if (!challenge || challenge.expiresAt <= now || !exactFields(proof, [...CHALLENGE_FIELDS, 'signature']) || proof.version !== VERSION || proof.identityId !== challenge.identityId || proof.nonce !== challenge.nonce || proof.issuedAt !== challenge.issuedAt || proof.expiresAt !== challenge.expiresAt || !decodeCanonicalSignature(proof.signature)) throw Object.assign(new Error('invalid_or_expired_challenge'), { code: 'INVALID_PROOF' });
    const generation = this.#trackInFlight(challenge.identityId);
    let profile;
    try { profile = await this.identityDirectory.getById(challenge.identityId); }
    catch (error) { this.#untrackInFlight(challenge.identityId); throw error; }
    // Fence: a revokeIdentity() that ran during the directory lookup must
    // win over this in-flight login, even though it saw no session yet.
    const revoked = this.#tombstoned(challenge.identityId) || this.#revokedSince(challenge.identityId, generation);
    this.#untrackInFlight(challenge.identityId);
    if (revoked) throw Object.assign(new Error('invalid_or_expired_challenge'), { code: 'INVALID_PROOF' });
    if (!profile) throw Object.assign(new Error('identity_not_found'), { code: 'IDENTITY_NOT_FOUND' });
    const { signature, ...payload } = proof;
    let valid = false;
    try {
      const key = createPublicKey(profile.signingPublicKeyPem);
      valid = key.asymmetricKeyType === 'ed25519' &&
        verify(null, Buffer.from(canonical(payload)), key, decodeCanonicalSignature(signature));
    } catch { valid = false; }
    if (!valid) throw Object.assign(new Error('invalid_or_expired_challenge'), { code: 'INVALID_PROOF' });
    this.#maybePrune();
    if (this.#sessions.size >= this.maxSessions) this.#prune();
    if (this.#sessions.size >= this.maxSessions) throw Object.assign(new Error('session_capacity_reached'), { code: 'CAPACITY' });
    const token = randomBytes(32).toString('base64url');
    const expiresAt = now + this.sessionTtlMs;
    this.#sessions.set(digest(token), { identityId: challenge.identityId, expiresAt });
    return Object.freeze({ token, tokenType: 'Bearer', identityId: challenge.identityId, expiresAt });
  }

  authenticateToken(token) {
    if (typeof token !== 'string' || token.length < 40 || token.length > 256) return null;
    const key = digest(token);
    const session = this.#sessions.get(key);
    if (!session) return null;
    if (session.expiresAt <= this.now() || this.#tombstoned(session.identityId)) { this.#sessions.delete(key); return null; }
    // Hash lookup avoids retaining the bearer token itself in memory.
    return Object.freeze({ identityId: session.identityId, expiresAt: session.expiresAt });
  }

  /** Revoke every session (and pending challenge) for an identity, e.g. on key rotation/removal. Returns sessions revoked. */
  revokeIdentity(identityId) {
    if (typeof identityId !== 'string' || identityId.length < 1 || identityId.length > 128) return 0;
    // Bump the generation first so in-flight issueChallenge/createSession
    // calls for this identity fail instead of minting after revocation.
    // Only tracked when there is state or in-flight work to fence, so
    // revoking arbitrary unknown ids cannot grow the map unboundedly.
    if (this.#inFlightByIdentity.has(identityId) || this.#challengeCountByIdentity.has(identityId) ||
        [...this.#sessions.values()].some(session => session.identityId === identityId)) {
      this.#revocationGeneration.set(identityId, (this.#revocationGeneration.get(identityId) ?? 0) + 1);
    }
    let revoked = 0;
    for (const [hash, session] of this.#sessions) if (session.identityId === identityId) { this.#sessions.delete(hash); revoked += 1; }
    for (const [id, challenge] of this.#challenges) if (challenge.identityId === identityId) this.#deleteChallenge(id);
    if (!this.#inFlightByIdentity.has(identityId)) this.#revocationGeneration.delete(identityId);
    return revoked;
  }

  revokeToken(token) {
    if (typeof token !== 'string' || token.length < 40 || token.length > 256) return false;
    return this.#sessions.delete(digest(token));
  }

  stats() { this.#prune(); return Object.freeze({ pendingChallenges: this.#challenges.size, activeSessions: this.#sessions.size }); }
  // Amortized expiry: the unauthenticated challenge path must not pay an
  // O(challenges+sessions) scan per request. Full prune runs at most once
  // per pruneIntervalMs, and immediately under capacity pressure or stats().
  #maybePrune() {
    const now = this.now();
    if (this.#lastPruneAt === null || now - this.#lastPruneAt >= this.pruneIntervalMs || now < this.#lastPruneAt) this.#prune();
  }
  #prune() {
    const now = this.now();
    this.#lastPruneAt = now;
    for (const [id, challenge] of this.#challenges) if (challenge.expiresAt <= now) this.#deleteChallenge(id);
    for (const [hash, session] of this.#sessions) if (session.expiresAt <= now) this.#sessions.delete(hash);
  }
}
