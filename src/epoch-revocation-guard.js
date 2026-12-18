// Epoch-plane revocation guard (opt-in, fail-closed, unwired;
// docs/epoch-revocation-guard.md). Gap after #233 and the queued
// multi-peer registries: unregister() removes a session, but nothing
// stops the same peerNodeId from being re-registered immediately, and
// no epoch wire consults any revocation state. Operator key
// revocation exists for the bootstrap manifest
// (bootstrap-key-lifecycle.js) but does not reach the epoch data
// plane. On a public network a compromised peer key must stay out
// for a bounded window, not just until its next reconnect:
//
// - Tombstones: revoke(peerNodeId) records an expiry; assertAllowed
//   throws while the tombstone is live. A future composer checks the
//   guard before register/routing in the session and NACK
//   registries, so re-registering a revoked peer fails closed.
// - No early release: there is deliberately no unrevoke(). A
//   tombstone ends only by TTL expiry; re-revoking can extend the
//   expiry, never shorten it.
// - Bounded, never evicting: at maxTombstones, expired entries are
//   pruned first; if still full, revoke() throws instead of
//   evicting a live tombstone (eviction would silently re-admit a
//   compromised peer). Only local code can call revoke() -- there is
//   no wire parser here, so a remote peer cannot fill the table.
// - Fail closed: malformed peer IDs throw on every entry point
//   (never treated as "allowed"), unknown options/reasons throw,
//   and while disabled every operation except snapshot() throws,
//   mirroring the epoch wires. No default or wire change; nothing
//   calls this yet.
const KNOWN = ['enabled', 'maxTombstones', 'ttlMs', 'now'];
const HASH = /^[a-f0-9]{64}$/;
const REASONS = new Set(['compromised', 'operator',
  'protocol-violation']);
const MIN_TTL_MS = 60000;
const MAX_TTL_MS = 2592000000; // 30 days

export class EpochRevocationGuard {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-revocation guard option');
    }
    const { enabled = false, maxTombstones = 1024,
      ttlMs = 86400000, now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch-revocation guard: enabled must be boolean');
    }
    if (!Number.isInteger(maxTombstones) || maxTombstones < 1 ||
        maxTombstones > 65536) {
      throw new TypeError('epoch-revocation guard: maxTombstones ' +
        'must be an integer in 1..65536 (no off value)');
    }
    if (!Number.isInteger(ttlMs) || ttlMs < MIN_TTL_MS ||
        ttlMs > MAX_TTL_MS || typeof now !== 'function') {
      throw new TypeError('epoch-revocation guard: ttlMs must be an ' +
        'integer in 60000..2592000000 and now a function');
    }
    this.enabled = enabled;
    this.maxTombstones = maxTombstones;
    this.ttlMs = ttlMs;
    this.now = now;
    this.tombstones = new Map(); // peerNodeId -> { expiresAt, reason }
    this.generation = 0;
    this.stats = { revokedTotal: 0, deniedChecks: 0, expiredTotal: 0 };
  }

  #requireEnabled() {
    if (!this.enabled) {
      throw new Error('epoch-revocation guard: disabled');
    }
  }

  #requirePeer(peerNodeId) {
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
  }

  #live(peerNodeId, at) {
    const entry = this.tombstones.get(peerNodeId);
    if (!entry) return null;
    if (entry.expiresAt <= at) {
      this.tombstones.delete(peerNodeId);
      this.stats.expiredTotal++;
      this.generation++;
      return null;
    }
    return entry;
  }

  /** Tombstone a peer for ttlMs from now. Re-revoking a live
   * tombstone extends (never shortens) its expiry. Throws when the
   * table is full of live tombstones rather than evicting one. */
  revoke(peerNodeId, { reason = 'operator' } = {}) {
    this.#requireEnabled();
    this.#requirePeer(peerNodeId);
    if (!REASONS.has(reason)) {
      throw new TypeError('epoch-revocation guard: unknown reason');
    }
    const at = this.now();
    const existing = this.#live(peerNodeId, at);
    const expiresAt = Math.max(at + this.ttlMs,
      existing?.expiresAt ?? 0);
    if (!existing) {
      if (this.tombstones.size >= this.maxTombstones) this.prune();
      if (this.tombstones.size >= this.maxTombstones) {
        throw new Error('epoch-revocation guard: tombstone table ' +
          'full, refusing to evict a live revocation');
      }
      this.stats.revokedTotal++;
    }
    this.tombstones.set(peerNodeId, { expiresAt, reason });
    this.generation++;
    return Object.freeze({ revoked: true,
      alreadyRevoked: !!existing, expiresAt,
      generation: this.generation });
  }

  isRevoked(peerNodeId) {
    this.#requireEnabled();
    this.#requirePeer(peerNodeId);
    return this.#live(peerNodeId, this.now()) !== null;
  }

  /** Throw if the peer is tombstoned; return true otherwise. This is
   * the check a future registry composer runs before register/route,
   * so a revoked peer cannot rejoin by reconnecting. */
  assertAllowed(peerNodeId) {
    this.#requireEnabled();
    this.#requirePeer(peerNodeId);
    if (this.#live(peerNodeId, this.now())) {
      this.stats.deniedChecks++;
      throw new Error('epoch-revocation guard: peer is revoked');
    }
    return true;
  }

  /** Drop expired tombstones; returns how many were removed. Live
   * tombstones are never removed here. */
  prune() {
    this.#requireEnabled();
    const at = this.now();
    let removed = 0;
    for (const [peerNodeId, entry] of this.tombstones) {
      if (entry.expiresAt <= at) {
        this.tombstones.delete(peerNodeId);
        removed++;
      }
    }
    if (removed > 0) {
      this.stats.expiredTotal += removed;
      this.generation++;
    }
    return removed;
  }

  /** Counts only: no peer IDs, no per-peer reasons or expiries, so a
   * snapshot cannot leak who was revoked. */
  snapshot() {
    return Object.freeze({ enabled: this.enabled,
      tombstones: this.tombstones.size,
      maxTombstones: this.maxTombstones,
      generation: this.generation, ...this.stats });
  }
}
