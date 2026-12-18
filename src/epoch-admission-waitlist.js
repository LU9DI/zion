// Bounded FIFO admission waitlist for the epoch plane (opt-in,
// fail-closed, unwired; docs/epoch-admission-waitlist.md).
// Composition gap after #233 and the queued epoch slices: the
// registries bound concurrent peers (maxPeers) and fail closed
// when full, join-flap damping punishes rapid re-joins, and fair
// share splits budgets among admitted peers -- but a peer that
// arrives while the plane is full has nowhere to wait. Its only
// options are to retry (a retry storm exactly when the plane is
// saturated, which flap damping then reads as flapping) or to
// race every other rejected peer for the next freed slot, so
// admission under load is a thundering-herd lottery with no
// arrival order at all.
//
// This waitlist is the missing queue a composer places in front
// of the queued registries' register() path:
//
// - enqueue(peer) parks an authenticated peer that could not be
//   admitted, in arrival (FIFO) order, one entry per peer.
//   Re-enqueueing is idempotent: it returns the existing
//   position and never extends the entry's expiry, so a peer
//   cannot pin a queue slot forever by refreshing it.
// - Entries expire after waitTtlMs (lazy sweep on every call; no
//   timers). The table is bounded (maxWaiting) and fails closed
//   when full instead of evicting a waiting peer.
// - When a registry slot frees, the composer calls offerNext():
//   the head waiter -- and only the head -- gets an offer valid
//   for offerTtlMs, and onOffer(peerNodeId) fires once, after
//   the offer is committed. Only one offer is outstanding at a
//   time, so a freed slot cannot be promised twice. Once
//   offered, the offer deadline governs (the wait TTL no longer
//   applies), so a late offer is still claimable for its full
//   window.
// - claim(peer) succeeds only for the offered peer inside its
//   window; any other peer is refused and changes no state, so
//   a slot cannot be stolen by a faster racer. An offer that
//   expires or is cancelled removes that peer entirely (it may
//   re-enqueue at the tail): a dead head can never pin the
//   queue, and the composer simply calls offerNext() again.
// - cancel(peer) removes a waiting or offered peer (disconnect,
//   revocation, drain). Nothing is auto-offered in response:
//   the composer owns slot accounting and decides when to call
//   offerNext(), mirroring the drain coordinator's no-timers,
//   caller-driven transitions.
//
// Attribution safety mirrors the queued slices: local-only entry
// points, called with the transport-authenticated (genesis-bound)
// peer id; there is no wire parser. Honest bound: identity
// creation is free, so FIFO here is fairness among authenticated
// ids, not Sybil resistance -- one entry per id, a bounded
// table and finite TTLs only cap the damage. A backwards clock
// is clamped to the maximum seen, so it can neither expire
// entries early nor extend them; an invalid clock fails closed
// (enqueue/offerNext/claim refuse) instead of guessing.
// snapshot() exposes counts only, no peer IDs. Disabled is not
// a passthrough: enqueue rejects and offerNext/claim/cancel/
// poll throw, mirroring the epoch wires. No default or wire
// change; nothing is wired into bootstrap-join. This is not
// fair-share budgeting (admitted peers), not join-flap damping
// (re-join rate) and not the drain lifecycle (shutdown): it
// only orders peers waiting for a free slot.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'maxWaiting', 'waitTtlMs', 'offerTtlMs',
  'onOffer', 'now'];

export class EpochAdmissionWaitlist {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch admission-waitlist option');
    }
    const { enabled = false, maxWaiting = 64, waitTtlMs = 60000,
      offerTtlMs = 10000, onOffer = null,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError(
        'epoch admission waitlist: enabled must be boolean');
    }
    if (!Number.isInteger(maxWaiting) || maxWaiting < 1 ||
        maxWaiting > 1024) {
      throw new TypeError(
        'epoch admission waitlist: maxWaiting must be 1..1024');
    }
    // No zero/infinite waits or offers: every entry and every
    // offer always has a finite deadline.
    for (const [name, value] of [['waitTtlMs', waitTtlMs],
        ['offerTtlMs', offerTtlMs]]) {
      if (!Number.isInteger(value) || value < 1 ||
          value > 3600000) {
        throw new TypeError(
          `epoch admission waitlist: ${name} must be 1..3600000`);
      }
    }
    if (onOffer !== null && typeof onOffer !== 'function') {
      throw new TypeError(
        'epoch admission waitlist: onOffer must be a function');
    }
    if (typeof now !== 'function') {
      throw new TypeError(
        'epoch admission waitlist: now must be a function');
    }
    this.enabled = enabled;
    this.maxWaiting = maxWaiting;
    this.waitTtlMs = waitTtlMs;
    this.offerTtlMs = offerTtlMs;
    this.onOffer = onOffer;
    this.now = now;
    // peerNodeId -> {expiresAt, offerExpiresAt|null}; Map
    // insertion order is the FIFO order. The offered peer, when
    // one exists, is always the head entry.
    this.entries = new Map();
    this.maxSeen = null;
    this.stats = { enqueued: 0, duplicates: 0, rejectedFull: 0,
      rejectedDisabled: 0, expiredWaiting: 0, offers: 0,
      offersExpired: 0, claims: 0, claimsRejected: 0,
      cancelled: 0, callbackErrors: 0 };
  }

  // Clamped clock: backwards steps freeze time instead of moving
  // deadlines; a non-finite reading is invalid (null).
  #clock() {
    const at = this.now();
    if (!Number.isFinite(at)) return null;
    if (this.maxSeen === null || at > this.maxSeen) {
      this.maxSeen = at;
    }
    return this.maxSeen;
  }

  #assertPeer(peerNodeId) {
    if (!HASH.test(peerNodeId ?? '')) {
      throw new TypeError('peerNodeId must be a SHA-256 node ID');
    }
  }

  #assertEnabled(action) {
    if (!this.enabled) {
      throw new Error(`epoch admission waitlist: disabled, ` +
        `cannot ${action}`);
    }
  }

  // Lazy expiry at `at`: an expired offer removes its peer
  // entirely (head unpinned); expired waiters drop out wherever
  // they sit. Offered entries are governed by the offer
  // deadline only, never by the wait TTL.
  #sweep(at) {
    for (const [peerNodeId, entry] of this.entries) {
      if (entry.offerExpiresAt !== null) {
        if (at >= entry.offerExpiresAt) {
          this.entries.delete(peerNodeId);
          this.stats.offersExpired++;
        }
      } else if (at >= entry.expiresAt) {
        this.entries.delete(peerNodeId);
        this.stats.expiredWaiting++;
      }
    }
  }

  #position(peerNodeId) {
    let position = 0;
    for (const id of this.entries.keys()) {
      position++;
      if (id === peerNodeId) return position;
    }
    return null;
  }

  #offeredPeer() {
    for (const [peerNodeId, entry] of this.entries) {
      if (entry.offerExpiresAt !== null) return peerNodeId;
    }
    return null;
  }

  /** Park a peer that could not be admitted. Returns frozen
   * {accepted, position, reason}: position is 1-based FIFO
   * order (the offered head is position 1); reason is null on
   * acceptance, else 'disabled' | 'full' | 'duplicate' (a
   * duplicate is accepted=true with its existing position and
   * its original expiry -- refreshing never extends a wait). */
  enqueue(peerNodeId) {
    this.#assertPeer(peerNodeId);
    if (!this.enabled) {
      this.stats.rejectedDisabled++;
      return Object.freeze({ accepted: false, position: null,
        reason: 'disabled' });
    }
    const at = this.#clock();
    if (at === null) {
      // Fail closed: without a trustworthy clock there is no
      // expiry, so refuse rather than park a peer forever.
      throw new Error('epoch admission waitlist: invalid clock, ' +
        'cannot enqueue');
    }
    this.#sweep(at);
    if (this.entries.has(peerNodeId)) {
      this.stats.duplicates++;
      return Object.freeze({ accepted: true,
        position: this.#position(peerNodeId), reason: 'duplicate' });
    }
    if (this.entries.size >= this.maxWaiting) {
      // Fail closed instead of evicting a waiting peer.
      this.stats.rejectedFull++;
      return Object.freeze({ accepted: false, position: null,
        reason: 'full' });
    }
    this.entries.set(peerNodeId,
      { expiresAt: at + this.waitTtlMs, offerExpiresAt: null });
    this.stats.enqueued++;
    return Object.freeze({ accepted: true,
      position: this.entries.size, reason: null });
  }

  /** Offer the freed slot to the head waiter. Returns the
   * offered peerNodeId, the already-offered peer if an offer is
   * outstanding (idempotent, deadline never extended, onOffer
   * not refired), or null when nobody is waiting. */
  offerNext() {
    this.#assertEnabled('offerNext');
    const at = this.#clock();
    if (at === null) {
      throw new Error('epoch admission waitlist: invalid clock, ' +
        'cannot offer');
    }
    this.#sweep(at);
    const offered = this.#offeredPeer();
    if (offered !== null) return offered;
    const head = this.entries.keys().next();
    if (head.done) return null;
    const entry = this.entries.get(head.value);
    entry.offerExpiresAt = at + this.offerTtlMs;
    this.stats.offers++;
    if (this.onOffer) {
      // Offer is committed first; a throwing callback
      // propagates but the offer stands and never refires.
      try {
        this.onOffer(head.value);
      } catch (err) {
        this.stats.callbackErrors++;
        throw err;
      }
    }
    return head.value;
  }

  /** Claim an outstanding offer. True only for the offered peer
   * inside its window (entry removed; the composer then
   * register()s it). Any other peer, or a claim after expiry,
   * is false and creates/removes no other state. */
  claim(peerNodeId) {
    this.#assertEnabled('claim');
    this.#assertPeer(peerNodeId);
    const at = this.#clock();
    if (at === null) {
      throw new Error('epoch admission waitlist: invalid clock, ' +
        'cannot claim');
    }
    this.#sweep(at);
    const entry = this.entries.get(peerNodeId);
    if (!entry || entry.offerExpiresAt === null) {
      this.stats.claimsRejected++;
      return false;
    }
    this.entries.delete(peerNodeId);
    this.stats.claims++;
    return true;
  }

  /** Remove a waiting or offered peer. Returns whether it was
   * present. Never auto-offers the next peer: the composer
   * calls offerNext() when it decides a slot is free. */
  cancel(peerNodeId) {
    this.#assertEnabled('cancel');
    this.#assertPeer(peerNodeId);
    const removed = this.entries.delete(peerNodeId);
    if (removed) this.stats.cancelled++;
    return removed;
  }

  /** Where a peer stands: frozen {state, position} with state
   * 'offered' | 'waiting' | 'absent' (position null when
   * absent). Read-only apart from lazy expiry; creates no
   * state for unknown peers. */
  status(peerNodeId) {
    this.#assertPeer(peerNodeId);
    const at = this.#clock();
    if (at !== null) this.#sweep(at);
    const entry = this.entries.get(peerNodeId);
    if (!entry) {
      return Object.freeze({ state: 'absent', position: null });
    }
    return Object.freeze({
      state: entry.offerExpiresAt !== null ? 'offered' : 'waiting',
      position: this.#position(peerNodeId) });
  }

  /** Drive lazy expiry. Returns the snapshot. */
  poll() {
    this.#assertEnabled('poll');
    const at = this.#clock();
    if (at !== null) this.#sweep(at);
    return this.snapshot();
  }

  /** Counts and stats only, no peer IDs. */
  snapshot() {
    return Object.freeze({
      enabled: this.enabled,
      waiting: this.entries.size -
        (this.#offeredPeer() === null ? 0 : 1),
      offered: this.#offeredPeer() === null ? 0 : 1,
      maxWaiting: this.maxWaiting,
      stats: Object.freeze({ ...this.stats }) });
  }
}
