// Per-peer circuit breaker for the epoch plane (opt-in,
// fail-closed, unwired; docs/epoch-peer-circuit-breaker.md).
// Composition gap after #233 and the queued epoch slices: budgets
// bound how much work a peer may drive per window, the queued
// revocation guard bans a peer only when local code decides, and
// the queued idle sweeper expires quiet sessions -- but nothing
// reacts adaptively to a peer that keeps sending protocol-invalid
// epoch frames. Such a peer (buggy/version-skewed, or hostile but
// admitted) still forces full per-frame work every window forever:
// base64 decode of 4096 B cells before the peer check, receiver
// CRC/seq validation, nackThrough scans, retransmit triggers.
// This breaker counts consecutive protocol failures per
// transport-authenticated peer and, at a threshold, opens: further
// frames are rejected by a cheap table lookup before any wire
// delegation, until a cooldown elapses and exactly one half-open
// probe is admitted. Probe success closes and resets; probe
// failure (or an abandoned probe) reopens with doubled cooldown,
// capped. It is short-term adaptive quarantine, not revocation:
// state is in-memory only and expiry is automatic.
//
// Attribution safety: callers must pass only the
// transport-authenticated (genesis-bound) fromNodeId, exactly as
// the queued registries require for routing. Failures must never
// be recorded against a claimed/unauthenticated id, or a third
// party could lock an honest peer out by spoofing bad frames in
// its name; guard()'s default failure classifier therefore counts
// only protocol-invalid results (invalid-frame / invalid-cell)
// and never unauthenticated-peer, rate-limited, or local-config
// reasons (disabled / no-receiver / no-sender / not-retained /
// invalid-clock), so an honest fast peer or a local misconfig
// cannot trip its own breaker.
//
// Bounds: entries are created only by recordFailure (success and
// check never grow the table), capped at maxTracked; stale closed
// entries are pruned first and a still-full table fails closed
// (recordFailure throws, caller rejects the frame) instead of
// evicting a live open breaker. Failures older than
// failureWindowMs decay instead of accumulating forever. A
// backwards clock never shortens a cooldown or expires a probe
// early. snapshot() exposes counts only, no peer IDs.
//
// Disabled is not a passthrough: check/guard reject and
// record*/forget throw, mirroring the epoch wires. No default or
// wire change; nothing is wired into bootstrap-join here.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'failureThreshold', 'failureWindowMs',
  'cooldownMs', 'maxCooldownMs', 'probeTimeoutMs', 'maxTracked',
  'now'];
const PROTOCOL_FAILURE_REASONS = new Set(
  ['invalid-frame', 'invalid-cell']);

export class EpochPeerCircuitBreaker {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch circuit-breaker option');
    }
    const { enabled = false, failureThreshold = 8,
      failureWindowMs = 60000, cooldownMs = 60000,
      maxCooldownMs = 3600000, probeTimeoutMs = 30000,
      maxTracked = 1024, now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('epoch circuit breaker: enabled must be boolean');
    }
    if (!Number.isInteger(failureThreshold) ||
        failureThreshold < 1 || failureThreshold > 1000) {
      throw new TypeError(
        'epoch circuit breaker: failureThreshold must be 1..1000');
    }
    if (!Number.isInteger(failureWindowMs) ||
        failureWindowMs < 1 || failureWindowMs > 3600000 ||
        !Number.isInteger(cooldownMs) || cooldownMs < 1000 ||
        cooldownMs > 3600000 ||
        !Number.isInteger(maxCooldownMs) ||
        maxCooldownMs < cooldownMs || maxCooldownMs > 86400000 ||
        !Number.isInteger(probeTimeoutMs) || probeTimeoutMs < 1 ||
        probeTimeoutMs > 3600000 ||
        !Number.isInteger(maxTracked) || maxTracked < 1 ||
        maxTracked > 65536 || typeof now !== 'function') {
      throw new TypeError(
        'epoch circuit breaker: invalid window/cooldown/cap/now');
    }
    this.enabled = enabled;
    this.failureThreshold = failureThreshold;
    this.failureWindowMs = failureWindowMs;
    this.cooldownMs = cooldownMs;
    this.maxCooldownMs = maxCooldownMs;
    this.probeTimeoutMs = probeTimeoutMs;
    this.maxTracked = maxTracked;
    this.now = now;
    // peerNodeId -> {failures, lastFailureAt, openUntil,
    //   cooldownLevel, probeStartedAt}
    this.peers = new Map();
    this.lastSeenAt = null;
    this.stats = { opened: 0, reopened: 0, closed: 0,
      rejectedWhileOpen: 0, probesAdmitted: 0,
      probesAbandoned: 0, trackingRefused: 0 };
  }

  #clock() {
    const at = this.now();
    if (!Number.isFinite(at)) return null;
    // A backwards clock never shortens a cooldown, decays a
    // failure, or expires a probe early.
    if (this.lastSeenAt === null || at > this.lastSeenAt) {
      this.lastSeenAt = at;
    }
    return this.lastSeenAt;
  }

  #assertPeer(peerNodeId) {
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
  }

  #assertEnabled(action) {
    if (!this.enabled) {
      throw new Error(
        `epoch circuit breaker: disabled, refusing to ${action}`);
    }
  }

  /** Lazily settle an entry at time `at`: an abandoned half-open
   * probe counts as a failed probe and reopens with backoff.
   * Returns the effective state: closed | open | half-open. */
  #settle(entry, at) {
    if (entry.openUntil === null) return 'closed';
    if (at < entry.openUntil) return 'open';
    if (entry.probeStartedAt === null) return 'half-open';
    if (at - entry.probeStartedAt < this.probeTimeoutMs) {
      return 'half-open';
    }
    entry.probeStartedAt = null;
    this.stats.probesAbandoned++;
    this.#open(entry, at, true);
    return 'open';
  }

  #open(entry, at, isReopen) {
    const cooldown = Math.min(this.maxCooldownMs,
      this.cooldownMs * 2 ** entry.cooldownLevel);
    entry.cooldownLevel++;
    entry.openUntil = at + cooldown;
    entry.probeStartedAt = null;
    entry.failures = 0;
    this.stats.opened++;
    if (isReopen) this.stats.reopened++;
    return cooldown;
  }

  /** Cheap pre-delegation gate for one inbound frame from an
   * authenticated peer. Never throws on peer input and never
   * creates an entry. In half-open state exactly one probe is
   * admitted; the caller must settle it via recordSuccess /
   * recordFailure (guard() does this automatically). */
  check(peerNodeId) {
    const bad = (reason, retryAfterMs = null) => Object.freeze(
      { ok: false, state: null, reason, retryAfterMs });
    if (!this.enabled) return bad('disabled');
    if (!HASH.test(peerNodeId ?? '')) {
      return bad('malformed-peer-id');
    }
    const at = this.#clock();
    if (at === null) return bad('invalid-clock');
    const entry = this.peers.get(peerNodeId);
    if (!entry) {
      return Object.freeze(
        { ok: true, state: 'closed', reason: null, retryAfterMs: 0 });
    }
    const state = this.#settle(entry, at);
    if (state === 'open') {
      this.stats.rejectedWhileOpen++;
      return Object.freeze({ ok: false, state, reason: 'circuit-open',
        retryAfterMs: entry.openUntil - at });
    }
    if (state === 'half-open') {
      if (entry.probeStartedAt !== null) {
        this.stats.rejectedWhileOpen++;
        return Object.freeze({ ok: false, state,
          reason: 'probe-in-flight',
          retryAfterMs: entry.probeStartedAt + this.probeTimeoutMs - at });
      }
      entry.probeStartedAt = at;
      this.stats.probesAdmitted++;
      return Object.freeze(
        { ok: true, state, reason: null, retryAfterMs: 0 });
    }
    return Object.freeze(
      { ok: true, state, reason: null, retryAfterMs: 0 });
  }

  /** Record one protocol failure from an authenticated peer.
   * Local-caller API: throws when disabled, on a malformed id, on
   * an invalid clock, or when the table is full of live entries
   * (fail closed; the caller must reject the frame). Failures
   * recorded while open are ignored and never extend the
   * cooldown, so a flood cannot postpone the half-open probe. */
  recordFailure(peerNodeId) {
    this.#assertEnabled('record failure');
    this.#assertPeer(peerNodeId);
    const at = this.#clock();
    if (at === null) {
      throw new Error('epoch circuit breaker: invalid clock');
    }
    let entry = this.peers.get(peerNodeId);
    if (!entry) {
      if (this.peers.size >= this.maxTracked) this.#prune(at);
      if (this.peers.size >= this.maxTracked) {
        this.stats.trackingRefused++;
        throw new Error(
          'epoch circuit breaker: maxTracked reached, refusing ' +
          'untracked failure (fail closed)');
      }
      entry = { failures: 0, lastFailureAt: null, openUntil: null,
        cooldownLevel: 0, probeStartedAt: null };
      this.peers.set(peerNodeId, entry);
    }
    const state = this.#settle(entry, at);
    if (state === 'open') {
      return Object.freeze({ state, failures: entry.failures,
        retryAfterMs: entry.openUntil - at });
    }
    if (state === 'half-open') {
      // Failed probe: reopen immediately, with backoff.
      const cooldown = this.#open(entry, at, true);
      return Object.freeze(
        { state: 'open', failures: 0, retryAfterMs: cooldown });
    }
    if (entry.lastFailureAt !== null &&
        at - entry.lastFailureAt >= this.failureWindowMs) {
      entry.failures = 0; // stale failures decay, never accumulate
    }
    entry.failures++;
    entry.lastFailureAt = at;
    if (entry.failures >= this.failureThreshold) {
      const cooldown = this.#open(entry, at, false);
      return Object.freeze(
        { state: 'open', failures: 0, retryAfterMs: cooldown });
    }
    return Object.freeze({ state: 'closed',
      failures: entry.failures, retryAfterMs: 0 });
  }

  /** Record one accepted frame from an authenticated peer. Never
   * creates an entry. Only a half-open probe success closes an
   * open breaker (and resets backoff); a success recorded while
   * fully open is ignored, since that frame should never have
   * been delegated. */
  recordSuccess(peerNodeId) {
    this.#assertEnabled('record success');
    this.#assertPeer(peerNodeId);
    const at = this.#clock();
    if (at === null) {
      throw new Error('epoch circuit breaker: invalid clock');
    }
    const entry = this.peers.get(peerNodeId);
    if (!entry) return Object.freeze({ state: 'closed' });
    const state = this.#settle(entry, at);
    if (state === 'open') return Object.freeze({ state });
    if (state === 'half-open' && entry.probeStartedAt === null) {
      // No probe was admitted through check(); do not let an
      // unadmitted success close the breaker.
      return Object.freeze({ state });
    }
    const wasOpen = entry.openUntil !== null;
    entry.failures = 0;
    entry.lastFailureAt = null;
    entry.openUntil = null;
    entry.cooldownLevel = 0;
    entry.probeStartedAt = null;
    if (wasOpen) this.stats.closed++;
    return Object.freeze({ state: 'closed' });
  }

  /** Run one synchronous wire delegation behind the breaker.
   * `fn` returns a wire-style result ({ok, reason, ...}); by
   * default only protocol-invalid reasons count as failures.
   * Breaker-rejected frames never call `fn`. A throwing `fn`
   * counts as a failure and rethrows (fail closed). */
  guard(peerNodeId, fn, { isFailure = null } = {}) {
    if (typeof fn !== 'function' ||
        (isFailure !== null && typeof isFailure !== 'function')) {
      throw new TypeError('guard requires fn and optional isFailure');
    }
    const gate = this.check(peerNodeId);
    if (!gate.ok) {
      return Object.freeze({ ok: false, reason: gate.reason,
        retryAfterMs: gate.retryAfterMs });
    }
    let result;
    try {
      result = fn();
    } catch (err) {
      this.recordFailure(peerNodeId);
      throw err;
    }
    const failed = isFailure
      ? Boolean(isFailure(result))
      : Boolean(result && result.ok === false &&
          PROTOCOL_FAILURE_REASONS.has(result.reason));
    if (failed) this.recordFailure(peerNodeId);
    else if (result && result.ok === true) {
      this.recordSuccess(peerNodeId);
    } else if (gate.state === 'half-open') {
      // Probe neither succeeded nor protocol-failed (e.g.
      // rate-limited): release the probe slot without closing or
      // reopening, so the next frame becomes the probe.
      const entry = this.peers.get(peerNodeId);
      if (entry) entry.probeStartedAt = null;
    }
    return result;
  }

  /** Local-only removal (peer unregistered). Returns whether an
   * entry existed. Remote peers cannot call this; note that
   * forgetting on disconnect resets failure history, so compose
   * with the revocation guard when a persistent ban is intended. */
  forget(peerNodeId) {
    this.#assertEnabled('forget peer');
    this.#assertPeer(peerNodeId);
    return this.peers.delete(peerNodeId);
  }

  #prune(at) {
    for (const [peerNodeId, entry] of this.peers) {
      if (entry.openUntil !== null) continue; // never evict live
      if (entry.lastFailureAt === null ||
          at - entry.lastFailureAt >= this.failureWindowMs) {
        this.peers.delete(peerNodeId);
      }
    }
  }

  snapshot() {
    let open = 0;
    let halfOpen = 0;
    const at = this.enabled ? this.#clock() : null;
    if (at !== null) {
      for (const entry of this.peers.values()) {
        const state = this.#settle(entry, at);
        if (state === 'open') open++;
        else if (state === 'half-open') halfOpen++;
      }
    }
    return Object.freeze({ enabled: this.enabled,
      tracked: this.peers.size, maxTracked: this.maxTracked,
      open, halfOpen, closed: this.peers.size - open - halfOpen,
      ...this.stats });
  }
}
