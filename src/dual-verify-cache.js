import { createHash } from 'node:crypto';
import {
  dualRegistrationShapeOk, verifySocialIdentityRegistrationDual,
} from './social-identity-directory.js';

// Opt-in verify cache + rate guard for dual registrations
// (optimization cycle 2, docs/OPTIMIZATION_CYCLES_2026-12-14.md).
// Order per call: cheap shape/freshness pre-check -> revocation ->
// cache lookup by hash of the exact record -> per-peer rate limit ->
// full dual verification. Only positive results are cached, freshness
// is re-checked on every call (never served from cache), and
// revoking an ML-DSA keyId purges and permanently denies its entries
// for the life of this verifier. Default verification paths do not
// use this class.
export class DualRegistrationVerifier {
  #cache = new Map(); // hash -> { mlDsaKeyId, expiresAt }
  #revoked = new Set();
  #buckets = new Map(); // peerId -> { tokens, at }
  #stats = { hits: 0, misses: 0, shapeRejected: 0, revokedRejected: 0, rateLimited: 0 };

  constructor({ maxEntries = 1024, ttlMs = 60_000, burst = 20,
    refillPerSecond = 5, maxPeers = 10_000, maxRevoked = 100_000,
    now = () => Date.now() } = {}) {
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 1_000_000 ||
        !Number.isFinite(ttlMs) || ttlMs < 1 ||
        !Number.isSafeInteger(burst) || burst < 1 ||
        !Number.isFinite(refillPerSecond) || refillPerSecond < 0 ||
        !Number.isSafeInteger(maxPeers) || maxPeers < 1 ||
        !Number.isSafeInteger(maxRevoked) || maxRevoked < 1 ||
        typeof now !== 'function') {
      throw new TypeError('invalid dual registration verifier configuration');
    }
    Object.assign(this, { maxEntries, ttlMs, burst, refillPerSecond, maxPeers, maxRevoked, now });
  }

  get stats() { return Object.freeze({ ...this.#stats, entries: this.#cache.size }); }

  isRevoked(mlDsaKeyId) { return this.#revoked.has(mlDsaKeyId); }

  // Persistence (optimization cycle 9): revocations survive restart via
  // export/restore (see opt-state-store.js for the file format).
  exportRevocations() { return Object.freeze([...this.#revoked].sort()); }

  restoreRevocations(ids) {
    if (!Array.isArray(ids) || ids.length > this.maxRevoked ||
        ids.some(id => typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id)) ||
        new Set(ids).size !== ids.length) {
      throw new TypeError('invalid revocation list');
    }
    const merged = new Set([...this.#revoked, ...ids]);
    if (merged.size > this.maxRevoked) throw new Error('revocation set capacity reached');
    // Atomic: everything validated above before any mutation.
    this.#revoked = merged;
    for (const [hash, entry] of this.#cache) {
      if (this.#revoked.has(entry.mlDsaKeyId)) this.#cache.delete(hash);
    }
    return this.#revoked.size;
  }

  revokeMlDsaKeyId(mlDsaKeyId) {
    if (typeof mlDsaKeyId !== 'string' || !/^[a-f0-9]{64}$/.test(mlDsaKeyId)) {
      throw new TypeError('mlDsaKeyId must be a sha256 hex fingerprint');
    }
    if (!this.#revoked.has(mlDsaKeyId) && this.#revoked.size >= this.maxRevoked) {
      throw new Error('revocation set capacity reached');
    }
    this.#revoked.add(mlDsaKeyId);
    for (const [hash, entry] of this.#cache) {
      if (entry.mlDsaKeyId === mlDsaKeyId) this.#cache.delete(hash);
    }
  }

  #takeToken(peerId, at) {
    let bucket = this.#buckets.get(peerId);
    if (!bucket) {
      if (this.#buckets.size >= this.maxPeers) return false; // fail closed
      bucket = { tokens: this.burst, at };
      this.#buckets.set(peerId, bucket);
    }
    bucket.tokens = Math.min(this.burst,
      bucket.tokens + Math.max(0, at - bucket.at) * this.refillPerSecond / 1000);
    bucket.at = Math.max(bucket.at, at);
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }

  verify(registration, { peerId } = {}) {
    const at = this.now();
    if (!dualRegistrationShapeOk(registration, { now: at })) {
      this.#stats.shapeRejected++;
      return false;
    }
    if (this.#revoked.has(registration.mlDsaKeyId)) {
      this.#stats.revokedRejected++;
      return false;
    }
    const hash = createHash('sha256').update(JSON.stringify(registration)).digest('hex');
    const cached = this.#cache.get(hash);
    if (cached && cached.expiresAt > at && cached.mlDsaKeyId === registration.mlDsaKeyId) {
      this.#cache.delete(hash); // LRU refresh
      this.#cache.set(hash, cached);
      this.#stats.hits++;
      return true;
    }
    if (cached) this.#cache.delete(hash);
    if (peerId !== undefined) {
      if (typeof peerId !== 'string' || peerId.length < 1 || peerId.length > 256 ||
          !this.#takeToken(peerId, at)) {
        this.#stats.rateLimited++;
        return false;
      }
    }
    this.#stats.misses++;
    if (!verifySocialIdentityRegistrationDual(registration, { now: at })) return false;
    if (this.#cache.size >= this.maxEntries) {
      this.#cache.delete(this.#cache.keys().next().value);
    }
    this.#cache.set(hash, { mlDsaKeyId: registration.mlDsaKeyId, expiresAt: at + this.ttlMs });
    return true;
  }
}
