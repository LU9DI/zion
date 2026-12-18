// NACK coalescing with backoff for the epoch plane (opt-in,
// fail-closed, unwired; docs/epoch-nack-coalescer.md).
// Composition gap after #233 and the queued epoch slices: tail
// loss recovery re-announces by design -- EpochEndWire invokes
// onNack on every EPOCH_END announcement ("retransmit rounds
// re-announce, as in the rig") and gap detection can fire per
// arriving cell -- yet nothing on the receiver side coalesces
// those events. A composer wiring onNack straight to
// EpochNackWire.sendNack() emits one NACK frame per event, each
// requesting up to 64 retained 4096 B cells, and burns the
// nack wire's anti-amplification budget (defaults 32 frames /
// 1024 cells per 60 s) on duplicates of the same missing set.
// Once that budget is spent, later legitimate NACKs are
// rejected over-budget and tail loss becomes unrecoverable
// for the rest of the window -- the recovery mechanism
// exhausts itself. The queued slices bound other things
// (nack registry: multi-peer dispatch; circuit breaker:
// invalid-frame quarantine; egress/fair-share/flow-credit:
// data-plane writes); none paces the NACKs themselves.
//
// This coalescer is the missing receiver-side pacer a composer
// places between EpochEndWire.onNack / gap detection and
// EpochNackWire.sendNack():
//
// - register(peer) opens an empty pending set. Duplicate
//   registration throws (a reset goes through unregister()
//   first); the table is bounded (maxPeers) and fails closed
//   instead of evicting a live peer.
// - noteMissing(peer, seqs) merges a missing set (1..64 uint32
//   seqs, mirroring the nackThrough/sendNack cap; duplicates
//   in the input collapse). The first note after registration
//   or after progress returns 'send-now' with the merged,
//   sorted batch, so recovery latency is unchanged. Further
//   notes inside the current interval return 'coalesced' and
//   only merge into the pending set -- duplicate seqs already
//   pending are suppressed, never re-requested in a second
//   frame. A note that would push the pending set past
//   maxPendingSeqs (default 64, the wire cap) is rejected
//   whole, merging nothing: the next re-announcement retries,
//   and a partial merge would silently drop seqs.
// - flush(peer) is the composer's timer tick: 'idle' when
//   nothing is pending, 'coalesced' with retryAfterMs while
//   the interval runs, else 'send-now' with the pending batch
//   (sorted, at most maxPendingSeqs; splitNackSeqs downstream
//   still handles the uint32 wrap). Each send without
//   intervening progress doubles the interval from
//   baseIntervalMs (default 250 ms) up to maxIntervalMs
//   (default 30 s), so a peer that never retransmits is asked
//   exponentially less often instead of at announcement rate.
// - noteProgress(peer, seqs) records seqs the reorder
//   receiver actually delivered: they leave the pending set
//   and the backoff resets, so the next genuine gap sends
//   immediately again. Progress is local-only truth from the
//   receiver; a remote peer cannot mint it to reset pacing.
// - unregister(peer) drops all state (session end, revocation,
//   drain); re-registering starts empty, bounded by the queued
//   join-flap damping.
//
// Attribution safety mirrors the queued slices: local-only
// entry points, no wire parser -- the composer feeds
// noteMissing() only from the authenticated EpochEndWire
// report / local gap detection, and noteProgress() only from
// local delivery. No wire type is added and the
// default/legacy wire is unchanged. A backwards clock is
// clamped to the maximum seen, so it can neither shorten an
// interval nor extend one; an invalid clock fails closed
// (note/flush rejected, nothing merged or sent). snapshot()
// exposes counts only, no peer IDs. Disabled is not a
// passthrough: noteMissing/flush reject and register/
// unregister/noteProgress throw. This is not the nack budget
// (anti-amplification on the sender side, unchanged), not
// retransmit retention and not loss detection: it only stops
// the receiver from asking for the same cells over and over.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'maxPeers', 'maxPendingSeqs',
  'baseIntervalMs', 'maxIntervalMs', 'now'];

export class EpochNackCoalescer {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch nack-coalescer option');
    }
    const { enabled = false, maxPeers = 32, maxPendingSeqs = 64,
      baseIntervalMs = 250, maxIntervalMs = 30000,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError(
        'epoch nack coalescer: enabled must be boolean');
    }
    if (!Number.isInteger(maxPeers) || maxPeers < 1 ||
        maxPeers > 1024) {
      throw new TypeError(
        'epoch nack coalescer: maxPeers must be 1..1024');
    }
    // Pending can never exceed one wire-valid NACK batch.
    if (!Number.isInteger(maxPendingSeqs) ||
        maxPendingSeqs < 1 || maxPendingSeqs > 64) {
      throw new TypeError('epoch nack coalescer: ' +
        'maxPendingSeqs must be 1..64');
    }
    if (!Number.isInteger(baseIntervalMs) ||
        baseIntervalMs < 1 || baseIntervalMs > 3600000 ||
        !Number.isInteger(maxIntervalMs) ||
        maxIntervalMs < baseIntervalMs ||
        maxIntervalMs > 3600000) {
      throw new TypeError('epoch nack coalescer: intervals ' +
        'must satisfy 1 <= base <= max <= 3600000');
    }
    if (typeof now !== 'function') {
      throw new TypeError(
        'epoch nack coalescer: now must be a function');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.maxPendingSeqs = maxPendingSeqs;
    this.baseIntervalMs = baseIntervalMs;
    this.maxIntervalMs = maxIntervalMs;
    this.now = now;
    // peerNodeId -> {pending:Set, lastSentAt, rounds};
    // rounds counts sends since last progress (backoff level).
    this.peers = new Map();
    this.maxSeen = null;
    this.stats = { registered: 0, unregistered: 0, notes: 0,
      sends: 0, coalesced: 0, duplicatesSuppressed: 0,
      progressSeqs: 0, rejected: 0, rejectedDisabled: 0 };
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

  #assertSeqs(seqs) {
    if (!Array.isArray(seqs) || seqs.length < 1 ||
        seqs.length > 64 ||
        seqs.some(s => !Number.isInteger(s) || s < 0 ||
          s > 0xffffffff)) {
      throw new TypeError('epoch nack coalescer: seqs must ' +
        'be 1..64 uint32 integers');
    }
  }

  #assertEnabled(action) {
    if (!this.enabled) {
      throw new Error(`epoch nack coalescer: disabled, ` +
        `cannot ${action}`);
    }
  }

  // Interval after `rounds` sends without progress: base,
  // doubling per extra round, capped. rounds >= 1 here.
  #intervalMs(rounds) {
    return Math.min(this.maxIntervalMs,
      this.baseIntervalMs * 2 ** (rounds - 1));
  }

  // Milliseconds until the next send is allowed (0 = now).
  #retryAfterMs(entry, at) {
    if (entry.lastSentAt === null) return 0;
    const next = entry.lastSentAt +
      this.#intervalMs(entry.rounds);
    return Math.max(0, next - at);
  }

  #reject(reason, entry = null) {
    this.stats.rejected++;
    if (reason === 'disabled') this.stats.rejectedDisabled++;
    return Object.freeze({ action: 'rejected', reason,
      seqs: Object.freeze([]), retryAfterMs: null,
      pending: entry ? entry.pending.size : null });
  }

  // Drain the pending set as one sorted batch and start the
  // next backoff interval.
  #send(entry, at) {
    const seqs = [...entry.pending].sort((a, b) => a - b);
    entry.pending.clear();
    entry.lastSentAt = at;
    entry.rounds++;
    this.stats.sends++;
    return Object.freeze({ action: 'send-now', reason: null,
      seqs: Object.freeze(seqs),
      retryAfterMs: this.#intervalMs(entry.rounds),
      pending: 0 });
  }

  /** Open an empty pending set for a peer. Throws when
   * disabled, already registered (unregister first), or the
   * bounded table is full -- never evicts a live peer. */
  register(peerNodeId) {
    this.#assertEnabled('register');
    this.#assertPeer(peerNodeId);
    if (this.peers.has(peerNodeId)) {
      throw new Error('epoch nack coalescer: peer already ' +
        'registered');
    }
    if (this.peers.size >= this.maxPeers) {
      throw new Error('epoch nack coalescer: peer table full');
    }
    this.peers.set(peerNodeId,
      { pending: new Set(), lastSentAt: null, rounds: 0 });
    this.stats.registered++;
  }

  /** Merge a missing set from the authenticated end/gap
   * report. Returns frozen {action, reason, seqs,
   * retryAfterMs, pending}: 'send-now' carries the batch to
   * hand to sendNack() immediately; 'coalesced' merged into
   * pending (retryAfterMs until flush may send); 'rejected'
   * merged and sent nothing. */
  noteMissing(peerNodeId, seqs) {
    this.#assertPeer(peerNodeId);
    this.#assertSeqs(seqs);
    if (!this.enabled) return this.#reject('disabled');
    const entry = this.peers.get(peerNodeId);
    if (!entry) return this.#reject('unknown-peer');
    const at = this.#clock();
    if (at === null) return this.#reject('invalid-clock', entry);
    const fresh = [...new Set(seqs)]
      .filter(s => !entry.pending.has(s));
    if (entry.pending.size + fresh.length >
        this.maxPendingSeqs) {
      return this.#reject('pending-full', entry);
    }
    this.stats.notes++;
    this.stats.duplicatesSuppressed +=
      seqs.length - fresh.length;
    for (const s of fresh) entry.pending.add(s);
    if (entry.pending.size === 0) {
      // All duplicates of an already-sent batch inside its
      // interval, or nothing new to ask for.
      this.stats.coalesced++;
      return Object.freeze({ action: 'coalesced', reason: null,
        seqs: Object.freeze([]),
        retryAfterMs: this.#retryAfterMs(entry, at),
        pending: 0 });
    }
    const wait = this.#retryAfterMs(entry, at);
    if (wait > 0) {
      this.stats.coalesced++;
      return Object.freeze({ action: 'coalesced', reason: null,
        seqs: Object.freeze([]), retryAfterMs: wait,
        pending: entry.pending.size });
    }
    return this.#send(entry, at);
  }

  /** Timer tick: send the coalesced pending batch once its
   * interval has elapsed. 'idle' when nothing is pending. */
  flush(peerNodeId) {
    this.#assertPeer(peerNodeId);
    if (!this.enabled) return this.#reject('disabled');
    const entry = this.peers.get(peerNodeId);
    if (!entry) return this.#reject('unknown-peer');
    if (entry.pending.size === 0) {
      return Object.freeze({ action: 'idle', reason: null,
        seqs: Object.freeze([]), retryAfterMs: null,
        pending: 0 });
    }
    const at = this.#clock();
    if (at === null) return this.#reject('invalid-clock', entry);
    const wait = this.#retryAfterMs(entry, at);
    if (wait > 0) {
      this.stats.coalesced++;
      return Object.freeze({ action: 'coalesced', reason: null,
        seqs: Object.freeze([]), retryAfterMs: wait,
        pending: entry.pending.size });
    }
    return this.#send(entry, at);
  }

  /** Record locally delivered seqs: they leave pending and
   * the backoff resets, so the next gap sends immediately.
   * Returns frozen {removed, pending}. */
  noteProgress(peerNodeId, seqs) {
    this.#assertEnabled('noteProgress');
    this.#assertPeer(peerNodeId);
    this.#assertSeqs(seqs);
    const entry = this.peers.get(peerNodeId);
    if (!entry) {
      throw new Error('epoch nack coalescer: unknown peer');
    }
    let removed = 0;
    for (const s of new Set(seqs)) {
      if (entry.pending.delete(s)) removed++;
    }
    entry.rounds = 0;
    entry.lastSentAt = null;
    this.stats.progressSeqs += removed;
    return Object.freeze({ removed,
      pending: entry.pending.size });
  }

  /** Drop a peer's state. Returns whether it was present. */
  unregister(peerNodeId) {
    this.#assertEnabled('unregister');
    this.#assertPeer(peerNodeId);
    const removed = this.peers.delete(peerNodeId);
    if (removed) this.stats.unregistered++;
    return removed;
  }

  /** Where a peer stands: frozen {registered, pending,
   * rounds, retryAfterMs} (nulls when absent). Read-only;
   * creates no state for unknown peers. */
  status(peerNodeId) {
    this.#assertPeer(peerNodeId);
    const entry = this.peers.get(peerNodeId);
    if (!entry) {
      return Object.freeze({ registered: false, pending: null,
        rounds: null, retryAfterMs: null });
    }
    const at = this.#clock();
    return Object.freeze({ registered: true,
      pending: entry.pending.size, rounds: entry.rounds,
      retryAfterMs: at === null ? null :
        this.#retryAfterMs(entry, at) });
  }

  /** Counts only, no peer IDs. */
  snapshot() {
    let pending = 0;
    for (const entry of this.peers.values()) {
      pending += entry.pending.size;
    }
    return Object.freeze({
      enabled: this.enabled,
      peers: this.peers.size,
      maxPeers: this.maxPeers,
      maxPendingSeqs: this.maxPendingSeqs,
      pendingSeqs: pending,
      stats: Object.freeze({ ...this.stats }) });
  }
}
