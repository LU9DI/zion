// Fair-share admission for aggregate epoch budgets (opt-in,
// fail-closed, unwired; docs/epoch-fair-share-gate.md).
// Composition gap after #233 and the queued epoch slices: the
// queued registries bound aggregate work per window (EPOCH_CELL
// 32768/60 s, EPOCH_NACK 256 frames/4096 cells, EPOCH_END 256),
// but admission inside those budgets is first-come-first-served.
// One fast or hostile-but-admitted peer can consume the whole
// aggregate window in the first seconds, and every honest peer
// arriving later in that window is rejected as rate-limited even
// though it used nothing -- aggregate caps bound total work, they
// do not stop starvation. Per-peer caps do not fix this either:
// they bound each peer, not the race for the shared remainder.
//
// This gate is the missing admission layer a composer can put in
// front of an aggregate budget. Each locally registered peer gets
// a weighted guaranteed share of the window budget. Spending
// within the guarantee is always admitted (subject to the total).
// Borrowing beyond it is admitted only while the remainder still
// covers the other peers' unmet guarantees, scaled down linearly
// as the window elapses: early in the window a late honest peer's
// share is reserved against a flooder, late in the window idle
// shares are released so capacity is not wasted. It never raises
// the aggregate cap; it only decides who may spend it.
//
// Attribution safety: register()/unregister() are local-only and
// tryAcquire() must be called with the transport-authenticated
// (genesis-bound) fromNodeId, exactly as the queued registries
// require. Unknown peers are rejected without creating state, so
// spoofed ids cannot grow the table or dilute guarantees.
// Unregistering does not refund the window: usage is retained as
// a tombstone until rollover, so churn (leave + rejoin) cannot
// reset a peer's spent share or manufacture a fresh guarantee.
// A backwards clock never reopens a window or releases reserve
// early. snapshot() exposes counts only, no peer IDs.
//
// Disabled is not a passthrough: tryAcquire rejects and
// register/unregister throw, mirroring the epoch wires. No
// default or wire change; nothing is wired into bootstrap-join.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'windowMs', 'totalBudget', 'maxPeers',
  'now'];

export class EpochFairShareGate {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch fair-share option');
    }
    const { enabled = false, windowMs = 60000,
      totalBudget = 4096, maxPeers = 32,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError(
        'epoch fair-share gate: enabled must be boolean');
    }
    if (!Number.isInteger(windowMs) || windowMs < 1000 ||
        windowMs > 3600000 ||
        !Number.isInteger(totalBudget) || totalBudget < 1 ||
        totalBudget > 1048576 ||
        !Number.isInteger(maxPeers) || maxPeers < 1 ||
        maxPeers > 1024 || typeof now !== 'function') {
      throw new TypeError(
        'epoch fair-share gate: invalid window/budget/cap/now');
    }
    this.enabled = enabled;
    this.windowMs = windowMs;
    this.totalBudget = totalBudget;
    this.maxPeers = maxPeers;
    this.now = now;
    // peerNodeId -> {weight, used, registered}
    // Unregistered entries stay as usage tombstones until the
    // window rolls over; they hold no guarantee.
    this.peers = new Map();
    this.windowStart = null;
    this.lastSeenAt = null;
    this.stats = { accepted: 0, acceptedBorrowed: 0,
      rejectedDisabled: 0, rejectedUnknownPeer: 0,
      rejectedAggregate: 0, rejectedReserved: 0 };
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
        `epoch fair-share gate: disabled, refusing to ${action}`);
    }
  }

  /** Roll the window if due; returns elapsed ms in the window.
   * Rollover zeroes usage and drops tombstones, keeps weights. */
  #roll(at) {
    if (this.windowStart === null) this.windowStart = at;
    if (at - this.windowStart >= this.windowMs) {
      // Anchor to `at`, not windowStart + k*windowMs: a long
      // idle gap must not leave the gate permanently near the
      // end of a window with reserve already released.
      this.windowStart = at;
      for (const [id, entry] of this.peers) {
        if (!entry.registered) this.peers.delete(id);
        else entry.used = 0;
      }
    }
    return at - this.windowStart;
  }

  #guarantee(entry, totalWeight) {
    return Math.floor(
      this.totalBudget * entry.weight / totalWeight);
  }

  register(peerNodeId, weight = 1) {
    this.#assertEnabled('register');
    this.#assertPeer(peerNodeId);
    if (!Number.isInteger(weight) || weight < 1 || weight > 16) {
      throw new TypeError(
        'epoch fair-share gate: weight must be 1..16');
    }
    const at = this.#clock();
    if (at === null) {
      throw new Error('epoch fair-share gate: invalid clock');
    }
    this.#roll(at);
    const existing = this.peers.get(peerNodeId);
    if (existing?.registered) {
      throw new Error(
        'epoch fair-share gate: peer already registered');
    }
    const registered = [...this.peers.values()]
      .filter(e => e.registered).length;
    if (registered >= this.maxPeers) {
      throw new Error('epoch fair-share gate: maxPeers reached');
    }
    if (existing) {
      // Rejoin after churn: spent share is NOT refunded.
      existing.registered = true;
      existing.weight = weight;
    } else {
      this.peers.set(peerNodeId,
        { weight, used: 0, registered: true });
    }
  }

  unregister(peerNodeId) {
    this.#assertEnabled('unregister');
    this.#assertPeer(peerNodeId);
    const at = this.#clock();
    if (at === null) {
      throw new Error('epoch fair-share gate: invalid clock');
    }
    this.#roll(at);
    const entry = this.peers.get(peerNodeId);
    if (!entry?.registered) {
      throw new Error(
        'epoch fair-share gate: peer not registered');
    }
    entry.registered = false; // tombstone keeps `used`
  }

  /** Try to spend `cost` aggregate units for a registered peer.
   * Returns {accepted, borrowed?, reason?}; never throws for
   * ordinary rejection, throws only on malformed input. */
  tryAcquire(peerNodeId, cost = 1) {
    this.#assertPeer(peerNodeId);
    if (!Number.isInteger(cost) || cost < 1 ||
        cost > this.totalBudget) {
      throw new TypeError(
        'epoch fair-share gate: cost must be 1..totalBudget');
    }
    if (!this.enabled) {
      this.stats.rejectedDisabled++;
      return { accepted: false, reason: 'disabled' };
    }
    const at = this.#clock();
    if (at === null) {
      return { accepted: false, reason: 'invalid-clock' };
    }
    const elapsed = this.#roll(at);
    const entry = this.peers.get(peerNodeId);
    if (!entry?.registered) {
      this.stats.rejectedUnknownPeer++;
      return { accepted: false, reason: 'unknown-peer' };
    }
    let totalUsed = 0;
    let totalWeight = 0;
    for (const e of this.peers.values()) {
      totalUsed += e.used;
      if (e.registered) totalWeight += e.weight;
    }
    if (totalUsed + cost > this.totalBudget) {
      this.stats.rejectedAggregate++;
      return { accepted: false, reason: 'aggregate-budget' };
    }
    const guarantee = this.#guarantee(entry, totalWeight);
    if (entry.used + cost <= guarantee) {
      entry.used += cost;
      this.stats.accepted++;
      return { accepted: true, borrowed: false };
    }
    // Borrowing: preserve other peers' unmet guarantees, with
    // the reserve released linearly across the window.
    let unmet = 0;
    for (const e of this.peers.values()) {
      if (e === entry || !e.registered) continue;
      unmet += Math.max(0, this.#guarantee(e, totalWeight) - e.used);
    }
    const reserve = Math.ceil(
      unmet * (1 - elapsed / this.windowMs));
    const remainingAfter = this.totalBudget - totalUsed - cost;
    if (remainingAfter < reserve) {
      this.stats.rejectedReserved++;
      return { accepted: false, reason: 'reserved-for-peers' };
    }
    entry.used += cost;
    this.stats.accepted++;
    this.stats.acceptedBorrowed++;
    return { accepted: true, borrowed: true };
  }

  snapshot() {
    const at = this.#clock();
    if (at !== null && this.enabled) this.#roll(at);
    let registered = 0;
    let windowUsed = 0;
    for (const e of this.peers.values()) {
      if (e.registered) registered++;
      windowUsed += e.used;
    }
    return {
      enabled: this.enabled,
      peers: registered,
      maxPeers: this.maxPeers,
      windowUsed,
      totalBudget: this.totalBudget,
      ...this.stats,
    };
  }
}
