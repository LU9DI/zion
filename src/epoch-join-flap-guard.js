// Join-flap damping for epoch sessions (opt-in, fail-closed,
// unwired; docs/epoch-join-flap-guard.md). Composition gap after
// #233 and the queued epoch slices: the queued registries bound
// concurrent peers (maxPeers), aggregate frame work, starvation,
// invalid-frame quarantine, idle expiry and operator revocation,
// but nothing bounds registration churn itself. register() in a
// registry allocates a wire, receiver reorder buffer and sender
// per peer; an admitted peer (or a churn of admitted identities)
// that joins and leaves in a tight loop forces that allocation /
// teardown work and registry bookkeeping at whatever rate it
// likes, and can repeatedly occupy and free slots so honest joins
// race a moving target. Frame budgets never see it: a flapping
// peer need not send a single cell.
//
// This guard is the missing admission layer a composer calls
// before registry.register():
//
// - tryJoin(peerNodeId) admits at most maxJoinsPerWindow joins
//   per window across all peers (allocation-churn bound), and
//   records the join time only on acceptance. Rejected joins
//   (cooldown, already joined, rate-limited, table full) create
//   no state and consume no join budget, so spoofed ids and
//   retry storms cannot grow the table or spend honest peers'
//   join allowance.
// - noteLeft(peerNodeId) ends a session. A session that lived at
//   least minSessionMs is honest churn: no penalty, flap history
//   cleared, immediate rejoin allowed. A shorter session is a
//   flap: the peer enters a cooldown of baseCooldownMs, doubling
//   per consecutive flap (capped at maxCooldownMs), during which
//   tryJoin rejects with retryAfterMs. Flap history decays after
//   flapDecayMs without a flap, so an old incident does not
//   escalate a new one forever.
// - abortJoin(peerNodeId) undoes an accepted join whose
//   downstream register() then failed: no flap penalty (the peer
//   never had a session), but the global join budget is NOT
//   refunded, so join/abort loops still hit the churn bound.
//
// Attribution safety: all entry points are local-only and must be
// called with the transport-authenticated (genesis-bound) peer
// id, exactly as the queued registries require; there is no wire
// parser, so a remote peer cannot fill the table. The table is
// bounded (maxTracked) and fails closed instead of evicting a
// live cooldown; stale entries (not joined, cooldown expired,
// flap history decayed) are pruned lazily. A backwards clock
// never shortens a cooldown or reopens a join window.
// snapshot() exposes counts only, no peer IDs.
//
// This is not revocation (night9, operator-decided, no early
// release), not idle expiry (night10, quiet established
// sessions), not the circuit breaker (night12, protocol-invalid
// frames) and not fair share (night13, frame-budget starvation):
// it only damps how often sessions may be created. Disabled is
// not a passthrough: tryJoin rejects and noteLeft/abortJoin
// throw, mirroring the epoch wires. No default or wire change;
// nothing is wired into bootstrap-join.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'minSessionMs', 'baseCooldownMs',
  'maxCooldownMs', 'flapDecayMs', 'maxJoinsPerWindow',
  'windowMs', 'maxTracked', 'now'];

export class EpochJoinFlapGuard {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch join-flap option');
    }
    const { enabled = false, minSessionMs = 30000,
      baseCooldownMs = 5000, maxCooldownMs = 3600000,
      flapDecayMs = 3600000, maxJoinsPerWindow = 64,
      windowMs = 60000, maxTracked = 1024,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError(
        'epoch join-flap guard: enabled must be boolean');
    }
    const intIn = (v, lo, hi) =>
      Number.isInteger(v) && v >= lo && v <= hi;
    if (!intIn(minSessionMs, 1, 86400000) ||
        !intIn(baseCooldownMs, 1, 86400000) ||
        !intIn(maxCooldownMs, 1, 604800000) ||
        maxCooldownMs < baseCooldownMs ||
        !intIn(flapDecayMs, 1, 604800000) ||
        !intIn(maxJoinsPerWindow, 1, 1048576) ||
        !intIn(windowMs, 1000, 3600000) ||
        !intIn(maxTracked, 1, 65536) ||
        typeof now !== 'function') {
      throw new TypeError(
        'epoch join-flap guard: invalid timing/budget/cap/now');
    }
    this.enabled = enabled;
    this.minSessionMs = minSessionMs;
    this.baseCooldownMs = baseCooldownMs;
    this.maxCooldownMs = maxCooldownMs;
    this.flapDecayMs = flapDecayMs;
    this.maxJoinsPerWindow = maxJoinsPerWindow;
    this.windowMs = windowMs;
    this.maxTracked = maxTracked;
    this.now = now;
    // peerNodeId -> {joinedAt|null, flaps, cooldownUntil,
    //                lastFlapAt|null, lastLeftAt|null}
    this.peers = new Map();
    this.windowStart = null;
    this.joinsInWindow = 0;
    this.lastSeenAt = null;
    this.stats = { accepted: 0, flaps: 0, aborted: 0,
      rejectedDisabled: 0, rejectedCooldown: 0,
      rejectedAlreadyJoined: 0, rejectedJoinRate: 0,
      rejectedTableFull: 0 };
  }

  #clock() {
    const at = this.now();
    if (!Number.isFinite(at)) return null;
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
        `epoch join-flap guard: disabled, refusing to ${action}`);
    }
  }

  /** Roll the global join window if due. Anchors to `at`, not
   * windowStart + k*windowMs, so a long idle gap does not leave
   * the guard permanently near a window boundary. */
  #roll(at) {
    if (this.windowStart === null) this.windowStart = at;
    if (at - this.windowStart >= this.windowMs) {
      this.windowStart = at;
      this.joinsInWindow = 0;
    }
  }

  #decayed(entry, at) {
    return entry.lastFlapAt === null ||
      at - entry.lastFlapAt > this.flapDecayMs;
  }

  /** Drop entries that carry no live state: not joined, cooldown
   * expired and flap history decayed (or never flapped and left
   * longer than flapDecayMs ago). Never evicts a live cooldown
   * or a joined session. */
  #prune(at) {
    for (const [id, entry] of this.peers) {
      if (entry.joinedAt !== null) continue;
      if (entry.cooldownUntil > at) continue;
      const anchor = entry.lastFlapAt ?? entry.lastLeftAt;
      if (anchor !== null && at - anchor > this.flapDecayMs) {
        this.peers.delete(id);
      }
    }
  }

  /** Ask to create a session for this peer. On acceptance the
   * caller registers the session downstream and later calls
   * noteLeft() on disconnect, or abortJoin() if registration
   * failed. Never throws for ordinary rejection; throws only on
   * malformed input. */
  tryJoin(peerNodeId) {
    this.#assertPeer(peerNodeId);
    if (!this.enabled) {
      this.stats.rejectedDisabled++;
      return { accepted: false, reason: 'disabled',
        retryAfterMs: null };
    }
    const at = this.#clock();
    if (at === null) {
      return { accepted: false, reason: 'invalid-clock',
        retryAfterMs: null };
    }
    this.#roll(at);
    const existing = this.peers.get(peerNodeId);
    if (existing?.joinedAt !== null && existing !== undefined) {
      this.stats.rejectedAlreadyJoined++;
      return { accepted: false, reason: 'already-joined',
        retryAfterMs: null };
    }
    if (existing && existing.cooldownUntil > at) {
      this.stats.rejectedCooldown++;
      return { accepted: false, reason: 'cooldown',
        retryAfterMs: existing.cooldownUntil - at };
    }
    if (!existing && this.peers.size >= this.maxTracked) {
      this.#prune(at);
      if (this.peers.size >= this.maxTracked) {
        this.stats.rejectedTableFull++;
        return { accepted: false, reason: 'table-full',
          retryAfterMs: null };
      }
    }
    if (this.joinsInWindow >= this.maxJoinsPerWindow) {
      this.stats.rejectedJoinRate++;
      return { accepted: false, reason: 'join-rate-limited',
        retryAfterMs: this.windowStart + this.windowMs - at };
    }
    this.joinsInWindow++;
    this.stats.accepted++;
    if (existing) {
      existing.joinedAt = at;
      existing.cooldownUntil = 0;
    } else {
      this.peers.set(peerNodeId, { joinedAt: at, flaps: 0,
        cooldownUntil: 0, lastFlapAt: null, lastLeftAt: null });
    }
    return { accepted: true, reason: null, retryAfterMs: null };
  }

  /** End a joined session. Returns {flap, cooldownMs}: a short
   * session flaps and starts/escalates a cooldown; a session of
   * at least minSessionMs clears flap history. Throws when
   * disabled, on malformed id, or if the peer is not joined --
   * a leave without a join is a caller bug, never peer input. */
  noteLeft(peerNodeId) {
    this.#assertEnabled('noteLeft');
    this.#assertPeer(peerNodeId);
    const at = this.#clock();
    if (at === null) {
      throw new Error('epoch join-flap guard: invalid clock');
    }
    const entry = this.peers.get(peerNodeId);
    if (!entry || entry.joinedAt === null) {
      throw new Error(
        'epoch join-flap guard: peer not joined');
    }
    const livedMs = at - entry.joinedAt;
    entry.joinedAt = null;
    entry.lastLeftAt = at;
    if (livedMs >= this.minSessionMs) {
      entry.flaps = 0;
      entry.lastFlapAt = null;
      entry.cooldownUntil = 0;
      return { flap: false, cooldownMs: 0 };
    }
    if (this.#decayed(entry, at)) entry.flaps = 0;
    entry.flaps++;
    entry.lastFlapAt = at;
    const cooldownMs = Math.min(this.maxCooldownMs,
      this.baseCooldownMs * 2 ** (entry.flaps - 1));
    entry.cooldownUntil = at + cooldownMs;
    this.stats.flaps++;
    return { flap: true, cooldownMs };
  }

  /** Undo an accepted join whose downstream registration failed.
   * No flap penalty, but the global join budget stays spent. */
  abortJoin(peerNodeId) {
    this.#assertEnabled('abortJoin');
    this.#assertPeer(peerNodeId);
    const entry = this.peers.get(peerNodeId);
    if (!entry || entry.joinedAt === null) {
      throw new Error(
        'epoch join-flap guard: peer not joined');
    }
    entry.joinedAt = null;
    entry.lastLeftAt = this.#clock();
    this.stats.aborted++;
  }

  snapshot() {
    const at = this.#clock();
    if (at !== null && this.enabled) {
      this.#roll(at);
      this.#prune(at);
    }
    let joined = 0;
    let coolingDown = 0;
    for (const entry of this.peers.values()) {
      if (entry.joinedAt !== null) joined++;
      else if (at !== null && entry.cooldownUntil > at) {
        coolingDown++;
      }
    }
    return {
      enabled: this.enabled,
      tracked: this.peers.size,
      joined,
      coolingDown,
      joinsInWindow: this.joinsInWindow,
      maxJoinsPerWindow: this.maxJoinsPerWindow,
      ...this.stats,
    };
  }
}
