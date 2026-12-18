// Idle expiry for epoch sessions (opt-in, fail-closed, unwired;
// docs/epoch-session-idle-sweeper.md). The queued multi-peer
// registries (epoch-session / epoch-nack) only remove a session on
// explicit unregister(): a peer that disconnects without a clean
// close keeps its slot forever. With maxPeers slots that is a
// liveness hole -- churned/dead peers exhaust the table and honest
// peers can no longer register -- and each stale session pins its
// reorder buffer (up to 64 buffered 4096 B cells) indefinitely.
// Nothing in main or the queued slices tracks last activity.
//
// This sweeper is the missing clock, deliberately separate from
// any registry so it composes with either one:
// - track(peerNodeId) is local-only, at register time. touch() on
//   an untracked peer throws: peer input can never create an entry
//   (bounded by maxTracked, default 32, matching the registries).
// - The caller touches only on accepted, authenticated activity
//   (e.g. an ok EPOCH_CELL/EPOCH_END/EPOCH_NACK frame), never on
//   rejected input, so an invalid-frame flood cannot keep a zombie
//   session alive. That discipline is the caller's; see docs.
// - sweep(onExpire) expires entries idle >= idleTtlMs (default
//   10 min). onExpire(peerNodeId) runs BEFORE the entry is dropped
//   (it is where the caller unregisters the real session); if it
//   throws, that entry stays tracked for the next sweep -- a
//   session is never forgotten while still registered. Other
//   expired entries still sweep; failures are reported, not hidden.
// - A full table fails closed: track() first sweeps expired
//   entries (without a callback, tracking only -- callers that
//   need unregister-on-expire must sweep(onExpire) themselves
//   before registering), then throws rather than evicting a live
//   session to make room.
// - Clock regression never expires a session and never moves last
//   activity backwards. Malformed IDs / clocks throw everywhere.
// - snapshot() carries counts only, no peer IDs.
//
// Disabled is not a passthrough: track/touch/sweep throw, mirroring
// the epoch wires. No default or wire change; nothing is wired
// into bootstrap-join or the registries here.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'idleTtlMs', 'maxTracked', 'now'];

export class EpochSessionIdleSweeper {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch-session idle-sweeper option');
    }
    const { enabled = false, idleTtlMs = 600000, maxTracked = 32,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch idle sweeper: enabled must be boolean');
    }
    if (!Number.isInteger(idleTtlMs) || idleTtlMs < 1000 ||
        idleTtlMs > 86400000) {
      throw new TypeError('epoch idle sweeper: idleTtlMs must be ' +
        '1000..86400000');
    }
    if (!Number.isInteger(maxTracked) || maxTracked < 1 ||
        maxTracked > 1024) {
      throw new TypeError('epoch idle sweeper: maxTracked must be 1..1024');
    }
    if (typeof now !== 'function') {
      throw new TypeError('epoch idle sweeper: now must be a function');
    }
    this.enabled = enabled;
    this.idleTtlMs = idleTtlMs;
    this.maxTracked = maxTracked;
    this.now = now;
    this.lastActivity = new Map(); // peerNodeId -> ms
    this.stats = { trackedTotal: 0, touches: 0, expiredTotal: 0,
      expireFailures: 0, capacityRejections: 0 };
  }

  #assertEnabled(op) {
    if (!this.enabled) {
      throw new Error(`epoch idle sweeper: disabled, refusing to ${op}`);
    }
  }

  #assertPeer(peerNodeId) {
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
  }

  #clock() {
    const at = this.now();
    if (!Number.isFinite(at)) {
      throw new TypeError('epoch idle sweeper: invalid clock');
    }
    return at;
  }

  #expiredIds(at) {
    const out = [];
    for (const [peerNodeId, last] of this.lastActivity) {
      // Regression (at < last) yields a negative idle span: kept.
      if (at - last >= this.idleTtlMs) out.push(peerNodeId);
    }
    return out;
  }

  /** Start tracking a freshly registered session. Throws when
   * disabled, on a malformed/duplicate ID, or at capacity (after
   * dropping already-expired tracking entries). */
  track(peerNodeId) {
    this.#assertEnabled('track');
    this.#assertPeer(peerNodeId);
    if (this.lastActivity.has(peerNodeId)) {
      throw new Error('epoch idle sweeper: peer already tracked');
    }
    const at = this.#clock();
    if (this.lastActivity.size >= this.maxTracked) {
      for (const id of this.#expiredIds(at)) {
        this.lastActivity.delete(id);
        this.stats.expiredTotal++;
      }
    }
    if (this.lastActivity.size >= this.maxTracked) {
      this.stats.capacityRejections++;
      throw new Error('epoch idle sweeper: maxTracked reached, ' +
        'refusing to evict a live session');
    }
    this.lastActivity.set(peerNodeId, at);
    this.stats.trackedTotal++;
    return Object.freeze({ peerNodeId, expiresAt: at + this.idleTtlMs });
  }

  /** Record accepted authenticated activity. Unknown peer throws:
   * activity can extend a session, never create one. */
  touch(peerNodeId) {
    this.#assertEnabled('touch');
    this.#assertPeer(peerNodeId);
    const last = this.lastActivity.get(peerNodeId);
    if (last === undefined) {
      throw new Error('epoch idle sweeper: unknown peer, ' +
        'refusing to create a session from activity');
    }
    const at = Math.max(last, this.#clock());
    this.lastActivity.set(peerNodeId, at);
    this.stats.touches++;
    return Object.freeze({ peerNodeId, expiresAt: at + this.idleTtlMs });
  }

  /** Stop tracking (explicit unregister path). Returns whether an
   * entry existed; allowed while disabled so teardown never wedges. */
  untrack(peerNodeId) {
    this.#assertPeer(peerNodeId);
    return this.lastActivity.delete(peerNodeId);
  }

  has(peerNodeId) {
    this.#assertPeer(peerNodeId);
    return this.lastActivity.has(peerNodeId);
  }

  /** Expire idle entries. onExpire(peerNodeId), when given, runs
   * before each drop; a throw keeps that entry tracked (retry on
   * the next sweep) and is reported in `failed`, while the rest
   * still expire. Returns frozen { expired, failed } ID lists --
   * local caller only, never exported (snapshot has counts only). */
  sweep(onExpire = null) {
    this.#assertEnabled('sweep');
    if (onExpire !== null && typeof onExpire !== 'function') {
      throw new TypeError('epoch idle sweeper: onExpire must be ' +
        'a function or null');
    }
    const expired = [];
    const failed = [];
    for (const peerNodeId of this.#expiredIds(this.#clock())) {
      try {
        if (onExpire) onExpire(peerNodeId);
      } catch {
        this.stats.expireFailures++;
        failed.push(peerNodeId);
        continue;
      }
      this.lastActivity.delete(peerNodeId);
      this.stats.expiredTotal++;
      expired.push(peerNodeId);
    }
    return Object.freeze({ expired: Object.freeze(expired),
      failed: Object.freeze(failed) });
  }

  snapshot() {
    return Object.freeze({ enabled: this.enabled,
      tracked: this.lastActivity.size, maxTracked: this.maxTracked,
      idleTtlMs: this.idleTtlMs, ...this.stats });
  }
}
