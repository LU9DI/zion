// Receiver-credit flow control for the epoch plane (opt-in,
// fail-closed, unwired; docs/epoch-flow-credit-gate.md).
// Composition gap after #233 and the queued epoch slices: every
// bound so far is a rejection after the fact -- inbound budgets
// count cells already received, the egress gate caps what the
// local node writes, the circuit breaker quarantines invalid
// frames. But the reorder receiver only buffers maxBufferedCells
// (default 64) ahead of the expected seq and throws on anything
// further, while a sender may legitimately write thousands of
// cells per window. Nothing tells the sender how much room the
// receiver actually has, so a fast honest sender overruns the
// reorder window, its cells are dropped as invalid, tail-loss
// recovery (EPOCH_END/NACK) has to repair avoidable loss, and
// the drops look exactly like protocol abuse to the queued
// circuit breaker.
//
// This gate is the missing sender-side credit ledger a composer
// places in front of EpochCellWire.sendCells():
//
// - register(peer) opens a ledger with zero credit: fail closed
//   until the receiver advertises room. Duplicate registration
//   throws (a reset must go through unregister() first, so a
//   live ledger can never be silently zeroed); the table is
//   bounded (maxPeers) and fails closed instead of evicting.
// - grant(peer, cumulativeLimit, grantSeq) records a receiver
//   advertisement, cumulative like a TCP/HTTP-2 window: the
//   sender may have sent at most cumulativeLimit cells in total
//   for this session. grantSeq must strictly increase and the
//   limit must never decrease, so a replayed or reordered stale
//   advertisement can neither inflate nor shrink credit. A
//   grant that would leave more than maxOutstanding (default
//   64, mirroring the reorder window) unconsumed cells is
//   rejected whole, never clamped silently: the receiver can
//   never be credited beyond the buffer it actually has.
// - tryConsume(peer, cells) atomically spends credit for a
//   whole batch before any cell is written; insufficient,
//   expired or unknown-peer credit spends nothing. There is no
//   refund: a downstream partial send still spent the window
//   the receiver reserved, mirroring the egress gate.
// - Credit goes stale: if no fresh grant arrives within
//   creditTtlMs, consumption fails closed ('credit-expired')
//   until a new grant (higher seq) refreshes it -- a vanished
//   or partitioned receiver must not leave the sender writing
//   into a window nobody is draining. Expiry never resets the
//   cumulative counters, so refreshing cannot mint credit.
// - unregister(peer) drops the ledger (session end, revocation,
//   drain); re-registering starts a new session at zero credit,
//   which is safe because the receiver's reorder window also
//   restarts -- join-flap damping bounds how often that can
//   happen.
//
// Attribution safety mirrors the queued slices: local-only entry
// points, no wire parser -- the composer feeds grant() only
// from authenticated receiver advertisements (a future wire
// type is a separate, genesis-gated decision; none is added
// here, and the default/legacy wire is unchanged). A backwards
// clock is clamped to the maximum seen, so it can neither
// expire credit early nor extend it; an invalid clock fails
// closed instead of guessing. snapshot() exposes counts and
// aggregate credit only, no peer IDs. Disabled is not a
// passthrough: tryConsume rejects and register/grant/
// unregister throw. This is not an egress budget (rate over
// time), not fair share (splitting a shared window) and not
// tail-loss recovery (repair after loss): it only stops the
// sender from overrunning the receiver's advertised room.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'maxPeers', 'maxOutstanding',
  'creditTtlMs', 'now'];

export class EpochFlowCreditGate {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch flow-credit option');
    }
    const { enabled = false, maxPeers = 32, maxOutstanding = 64,
      creditTtlMs = 30000, now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError(
        'epoch flow-credit gate: enabled must be boolean');
    }
    if (!Number.isInteger(maxPeers) || maxPeers < 1 ||
        maxPeers > 1024) {
      throw new TypeError(
        'epoch flow-credit gate: maxPeers must be 1..1024');
    }
    // No zero/unbounded window: outstanding credit is always
    // finite and never exceeds a plausible reorder buffer.
    if (!Number.isInteger(maxOutstanding) || maxOutstanding < 1 ||
        maxOutstanding > 65536) {
      throw new TypeError('epoch flow-credit gate: ' +
        'maxOutstanding must be 1..65536');
    }
    if (!Number.isInteger(creditTtlMs) || creditTtlMs < 1 ||
        creditTtlMs > 3600000) {
      throw new TypeError('epoch flow-credit gate: ' +
        'creditTtlMs must be 1..3600000');
    }
    if (typeof now !== 'function') {
      throw new TypeError(
        'epoch flow-credit gate: now must be a function');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.maxOutstanding = maxOutstanding;
    this.creditTtlMs = creditTtlMs;
    this.now = now;
    // peerNodeId -> {limit, consumed, lastGrantSeq, grantedAt};
    // grantedAt is null until the first accepted grant.
    this.peers = new Map();
    this.maxSeen = null;
    this.stats = { registered: 0, unregistered: 0, grants: 0,
      grantsRejected: 0, consumedCells: 0, consumeRejected: 0,
      rejectedDisabled: 0 };
  }

  // Clamped clock: backwards steps freeze time instead of
  // moving deadlines; a non-finite reading is invalid (null).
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
      throw new Error(`epoch flow-credit gate: disabled, ` +
        `cannot ${action}`);
    }
  }

  #available(entry) {
    return entry.limit - entry.consumed;
  }

  /** Open a zero-credit ledger for a peer. Throws when
   * disabled, already registered (unregister first), or the
   * bounded table is full -- never evicts a live ledger. */
  register(peerNodeId) {
    this.#assertEnabled('register');
    this.#assertPeer(peerNodeId);
    if (this.peers.has(peerNodeId)) {
      throw new Error('epoch flow-credit gate: peer already ' +
        'registered');
    }
    if (this.peers.size >= this.maxPeers) {
      throw new Error('epoch flow-credit gate: peer table full');
    }
    this.peers.set(peerNodeId, { limit: 0, consumed: 0,
      lastGrantSeq: null, grantedAt: null });
    this.stats.registered++;
  }

  /** Record a receiver advertisement: cumulative cells the
   * sender may have sent this session, with a strictly
   * increasing grantSeq. Returns frozen {accepted, reason,
   * available}; stale/replayed seq, a decreasing limit, an
   * over-window grant or an unknown peer change no state. */
  grant(peerNodeId, cumulativeLimit, grantSeq) {
    this.#assertEnabled('grant');
    this.#assertPeer(peerNodeId);
    if (!Number.isSafeInteger(cumulativeLimit) ||
        cumulativeLimit < 0 ||
        !Number.isSafeInteger(grantSeq) || grantSeq < 0) {
      throw new TypeError('epoch flow-credit gate: ' +
        'cumulativeLimit/grantSeq must be non-negative integers');
    }
    const reject = reason => {
      this.stats.grantsRejected++;
      const entry = this.peers.get(peerNodeId);
      return Object.freeze({ accepted: false, reason,
        available: entry ? this.#available(entry) : null });
    };
    const entry = this.peers.get(peerNodeId);
    if (!entry) return reject('unknown-peer');
    if (entry.lastGrantSeq !== null &&
        grantSeq <= entry.lastGrantSeq) {
      return reject('stale-grant');
    }
    if (cumulativeLimit < entry.limit) {
      return reject('limit-decrease');
    }
    if (cumulativeLimit - entry.consumed > this.maxOutstanding) {
      return reject('over-window');
    }
    const at = this.#clock();
    if (at === null) return reject('invalid-clock');
    entry.limit = cumulativeLimit;
    entry.lastGrantSeq = grantSeq;
    entry.grantedAt = at;
    this.stats.grants++;
    return Object.freeze({ accepted: true, reason: null,
      available: this.#available(entry) });
  }

  /** Atomically spend credit for a whole batch before sending.
   * Returns frozen {ok, reason, available}: reason is null on
   * success, else 'disabled' | 'unknown-peer' | 'no-credit' |
   * 'insufficient-credit' | 'credit-expired' | 'invalid-clock'.
   * A rejection spends nothing; success has no refund. */
  tryConsume(peerNodeId, cells) {
    this.#assertPeer(peerNodeId);
    if (!Number.isSafeInteger(cells) || cells < 1) {
      throw new TypeError('epoch flow-credit gate: cells must ' +
        'be a positive integer');
    }
    const reject = (reason, entry = null) => {
      this.stats.consumeRejected++;
      if (reason === 'disabled') this.stats.rejectedDisabled++;
      return Object.freeze({ ok: false, reason,
        available: entry ? this.#available(entry) : null });
    };
    if (!this.enabled) return reject('disabled');
    const entry = this.peers.get(peerNodeId);
    if (!entry) return reject('unknown-peer');
    if (entry.grantedAt === null) return reject('no-credit', entry);
    const at = this.#clock();
    if (at === null) return reject('invalid-clock', entry);
    if (at - entry.grantedAt >= this.creditTtlMs) {
      return reject('credit-expired', entry);
    }
    if (cells > this.#available(entry)) {
      return reject('insufficient-credit', entry);
    }
    entry.consumed += cells;
    this.stats.consumedCells += cells;
    return Object.freeze({ ok: true, reason: null,
      available: this.#available(entry) });
  }

  /** Drop a peer's ledger. Returns whether it was present.
   * Re-registering afterwards is a new session at zero credit. */
  unregister(peerNodeId) {
    this.#assertEnabled('unregister');
    this.#assertPeer(peerNodeId);
    const removed = this.peers.delete(peerNodeId);
    if (removed) this.stats.unregistered++;
    return removed;
  }

  /** Where a peer stands: frozen {registered, available,
   * expired} (available null when absent). Read-only; creates
   * no state for unknown peers. */
  status(peerNodeId) {
    this.#assertPeer(peerNodeId);
    const entry = this.peers.get(peerNodeId);
    if (!entry) {
      return Object.freeze({ registered: false, available: null,
        expired: false });
    }
    const at = this.#clock();
    const expired = entry.grantedAt !== null && at !== null &&
      at - entry.grantedAt >= this.creditTtlMs;
    return Object.freeze({ registered: true,
      available: this.#available(entry), expired });
  }

  /** Counts and aggregate credit only, no peer IDs. */
  snapshot() {
    let available = 0;
    let consumed = 0;
    for (const entry of this.peers.values()) {
      available += this.#available(entry);
      consumed += entry.consumed;
    }
    return Object.freeze({
      enabled: this.enabled,
      peers: this.peers.size,
      maxPeers: this.maxPeers,
      maxOutstanding: this.maxOutstanding,
      availableCells: available,
      consumedCells: consumed,
      stats: Object.freeze({ ...this.stats }) });
  }
}
