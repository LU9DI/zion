// Gap watchdog for the epoch reorder receiver (opt-in,
// fail-closed, unwired; docs/epoch-gap-watchdog.md).
// Composition gap after #233 and the queued epoch slices: the
// reorder receiver (createReorderReceiver) delivers strictly
// in seq order and buffers successors behind a missing cell
// (up to 64 x 4096 B). If that cell never arrives -- the
// sender's retransmit retention evicted it, the nack budget
// window was spent, the peer restarted its stream -- every
// buffered successor is held forever, the buffer fills, and
// further cells throw beyond-window: the stream is wedged
// permanently with no signal to tear down and resync. The
// queued slices do not cover this: the idle sweeper expires
// sessions with NO activity, but a wedged peer keeps sending
// successors/cover, so it never looks idle; the circuit
// breaker quarantines invalid frames, and wedged cells are
// valid; the nack coalescer paces recovery requests but
// never declares recovery hopeless; drain/admission govern
// session lifecycle, not a blocked seq gap. Skipping the
// missing seq is not an option either: the codec decoder
// requires in-order seq, so buffered frames cannot be
// delivered byte-exact past a hole. The only sound exit is
// a bounded deadline after which the composer tears the
// session down and resyncs from a fresh join.
//
// This watchdog is that deadline, fed local-only truth:
// - register(peer) opens empty state. Duplicate registration
//   throws (a reset goes through unregister() first); the
//   table is bounded (maxPeers) and fails closed instead of
//   evicting a live peer. Unknown peers never create state:
//   noteGap()/tick() reject them, noteProgress() throws.
// - noteGap(peer, bufferedCells) records that the receiver
//   holds bufferedCells (1..64, the reorder window cap)
//   behind a missing seq. The FIRST note anchors the gap
//   clock; later notes only raise the peak buffered count
//   and NEVER re-anchor, so a peer drip-feeding successors
//   or cover cannot extend its own deadline.
// - noteProgress(peer) is local delivery truth (the reorder
//   receiver emitted frames): it clears the gap and the
//   warn flag, so a recovered stream starts clean and a
//   later gap anchors fresh. A remote peer cannot mint it.
// - tick(peer) is the composer's timer evaluation: 'idle'
//   (no gap), 'watching', 'warn' once warnAfterMs elapses
//   (counted once), 'expired' once gapDeadlineMs elapses.
//   Expiry LATCHES: later progress does not clear it, only
//   unregister()+register() (the resync) does, so a cell
//   arriving after the deadline cannot silently resurrect
//   a stream the composer may already be tearing down.
// - sweep(onExpire) evaluates every peer and calls the
//   composer's onExpire(peerNodeId) for each newly expired
//   gap; if the callback throws, that peer stays un-notified
//   and is retried on the next sweep, never dropped.
//
// Attribution safety mirrors the queued slices: local-only
// entry points, no wire parser -- the composer feeds
// noteGap() only from its own receiver state and
// noteProgress() only from local delivery. No wire type is
// added and the default/legacy wire is unchanged. A
// backwards clock is clamped to the maximum seen, so it can
// neither expire a gap early nor extend one; an invalid
// clock fails closed (note/tick rejected, nothing anchored
// or expired). snapshot() exposes counts only, no peer IDs.
// Disabled is not a passthrough: noteGap/tick reject and
// register/unregister/noteProgress/sweep throw. This is not
// loss detection, not retransmission and not session idle
// expiry: it only bounds how long a blocked seq gap may
// wedge a stream before resync is declared.
const HASH = /^[a-f0-9]{64}$/;
const KNOWN = ['enabled', 'maxPeers', 'warnAfterMs',
  'gapDeadlineMs', 'now'];

export class EpochGapWatchdog {
  constructor(options = {}) {
    if (!options || typeof options !== 'object' ||
        Array.isArray(options) ||
        Reflect.ownKeys(options).some(k => !KNOWN.includes(k))) {
      throw new TypeError('Unknown epoch gap-watchdog option');
    }
    const { enabled = false, maxPeers = 32,
      warnAfterMs = 60000, gapDeadlineMs = 180000,
      now = () => Date.now() } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError(
        'epoch gap watchdog: enabled must be boolean');
    }
    if (!Number.isInteger(maxPeers) || maxPeers < 1 ||
        maxPeers > 1024) {
      throw new TypeError(
        'epoch gap watchdog: maxPeers must be 1..1024');
    }
    // Default deadline spans three 60 s nack-budget windows,
    // so legitimate recovery (incl. coalescer backoff capped
    // at 30 s) gets its rounds before resync is declared.
    if (!Number.isInteger(warnAfterMs) || warnAfterMs < 1 ||
        !Number.isInteger(gapDeadlineMs) ||
        gapDeadlineMs <= warnAfterMs ||
        gapDeadlineMs > 3600000) {
      throw new TypeError('epoch gap watchdog: deadlines ' +
        'must satisfy 1 <= warn < deadline <= 3600000');
    }
    if (typeof now !== 'function') {
      throw new TypeError(
        'epoch gap watchdog: now must be a function');
    }
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.warnAfterMs = warnAfterMs;
    this.gapDeadlineMs = gapDeadlineMs;
    this.now = now;
    // peerNodeId -> {gapSince, peakBuffered, warned, expired,
    // notified}; gapSince null = no open gap.
    this.peers = new Map();
    this.maxSeen = null;
    this.stats = { registered: 0, unregistered: 0, gaps: 0,
      gapNotes: 0, progressClears: 0, warned: 0, expired: 0,
      notified: 0, rejected: 0, rejectedDisabled: 0 };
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
      throw new Error(`epoch gap watchdog: disabled, ` +
        `cannot ${action}`);
    }
  }

  #reject(reason) {
    this.stats.rejected++;
    if (reason === 'disabled') this.stats.rejectedDisabled++;
    return Object.freeze({ action: 'rejected', reason,
      gapAgeMs: null, deadlineInMs: null, peakBuffered: null });
  }

  // Evaluate an entry at `at`, latching warn/expire at most
  // once each. Returns the public frozen verdict.
  #evaluate(entry, at) {
    if (entry.gapSince === null) {
      return Object.freeze({ action: 'idle', reason: null,
        gapAgeMs: null, deadlineInMs: null,
        peakBuffered: entry.peakBuffered });
    }
    const age = at - entry.gapSince;
    if (!entry.expired && age >= this.gapDeadlineMs) {
      entry.expired = true;
      this.stats.expired++;
    }
    if (!entry.expired && !entry.warned &&
        age >= this.warnAfterMs) {
      entry.warned = true;
      this.stats.warned++;
    }
    const action = entry.expired ? 'expired'
      : age >= this.warnAfterMs ? 'warn' : 'watching';
    return Object.freeze({ action, reason: null,
      gapAgeMs: age,
      deadlineInMs: Math.max(0, this.gapDeadlineMs - age),
      peakBuffered: entry.peakBuffered });
  }

  register(peerNodeId) {
    this.#assertEnabled('register');
    this.#assertPeer(peerNodeId);
    if (this.peers.has(peerNodeId)) {
      throw new Error('epoch gap watchdog: peer already ' +
        'registered, unregister first');
    }
    if (this.peers.size >= this.maxPeers) {
      throw new Error('epoch gap watchdog: peer table full, ' +
        'refusing to evict a live peer');
    }
    this.peers.set(peerNodeId, { gapSince: null,
      peakBuffered: 0, warned: false, expired: false,
      notified: false });
    this.stats.registered++;
  }

  unregister(peerNodeId) {
    this.#assertEnabled('unregister');
    this.#assertPeer(peerNodeId);
    if (!this.peers.delete(peerNodeId)) {
      throw new Error('epoch gap watchdog: unknown peer');
    }
    this.stats.unregistered++;
  }

  /** Record buffered successors behind a missing seq. The
   * first note anchors the deadline; repeats never extend
   * it. Unknown peer / invalid clock / disabled reject and
   * create or mutate nothing. */
  noteGap(peerNodeId, bufferedCells) {
    this.#assertPeer(peerNodeId);
    if (!Number.isInteger(bufferedCells) ||
        bufferedCells < 1 || bufferedCells > 64) {
      throw new TypeError('epoch gap watchdog: ' +
        'bufferedCells must be 1..64 (reorder window cap)');
    }
    if (!this.enabled) return this.#reject('disabled');
    const entry = this.peers.get(peerNodeId);
    if (!entry) return this.#reject('unknown-peer');
    const at = this.#clock();
    if (at === null) return this.#reject('invalid-clock');
    if (entry.gapSince === null) {
      entry.gapSince = at;
      entry.peakBuffered = bufferedCells;
      entry.warned = false;
      entry.expired = false;
      entry.notified = false;
      this.stats.gaps++;
    } else {
      entry.peakBuffered = Math.max(entry.peakBuffered,
        bufferedCells);
    }
    this.stats.gapNotes++;
    return this.#evaluate(entry, at);
  }

  /** Local delivery resumed: clear the open gap. An expired
   * (latched) gap is NOT cleared -- resync via
   * unregister()+register() is the only exit. */
  noteProgress(peerNodeId) {
    this.#assertEnabled('noteProgress');
    this.#assertPeer(peerNodeId);
    const entry = this.peers.get(peerNodeId);
    if (!entry) {
      throw new Error('epoch gap watchdog: unknown peer');
    }
    if (entry.gapSince !== null && !entry.expired) {
      entry.gapSince = null;
      entry.peakBuffered = 0;
      entry.warned = false;
      this.stats.progressClears++;
      return Object.freeze({ action: 'clear', reason: null,
        gapAgeMs: null, deadlineInMs: null, peakBuffered: 0 });
    }
    const at = this.#clock();
    if (at === null) return this.#reject('invalid-clock');
    return this.#evaluate(entry, at);
  }

  /** Timer evaluation for one peer; rejects (mutating
   * nothing) when disabled, unknown, or clock-invalid. */
  tick(peerNodeId) {
    this.#assertPeer(peerNodeId);
    if (!this.enabled) return this.#reject('disabled');
    const entry = this.peers.get(peerNodeId);
    if (!entry) return this.#reject('unknown-peer');
    const at = this.#clock();
    if (at === null) return this.#reject('invalid-clock');
    return this.#evaluate(entry, at);
  }

  /** Evaluate all peers; call onExpire(peerNodeId) once per
   * newly expired gap. A throwing callback leaves that peer
   * un-notified for the next sweep. Returns counts only. */
  sweep(onExpire) {
    this.#assertEnabled('sweep');
    if (typeof onExpire !== 'function') {
      throw new TypeError('epoch gap watchdog: onExpire ' +
        'must be a function');
    }
    const at = this.#clock();
    if (at === null) {
      this.stats.rejected++;
      return Object.freeze({ notified: 0, pendingNotify: 0,
        reason: 'invalid-clock' });
    }
    let notified = 0, pendingNotify = 0;
    for (const [peerNodeId, entry] of this.peers) {
      this.#evaluate(entry, at);
      if (!entry.expired || entry.notified) continue;
      try {
        onExpire(peerNodeId);
        entry.notified = true;
        notified++;
        this.stats.notified++;
      } catch {
        pendingNotify++;
      }
    }
    return Object.freeze({ notified, pendingNotify,
      reason: null });
  }

  /** Counts only -- never peer IDs. */
  snapshot() {
    let gapped = 0, warned = 0, expired = 0;
    for (const entry of this.peers.values()) {
      if (entry.gapSince !== null) gapped++;
      if (entry.warned) warned++;
      if (entry.expired) expired++;
    }
    return Object.freeze({ enabled: this.enabled,
      peers: this.peers.size, gapped, warned, expired,
      stats: Object.freeze({ ...this.stats }) });
  }
}
