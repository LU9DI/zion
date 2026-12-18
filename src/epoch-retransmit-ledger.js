
/**
 * EpochRetransmitLedger — opt-in, unwired, default off.
 *
 * Sender-side bookkeeping for unacknowledged epoch cells. Queued
 * guards decide WHETHER a retransmit may happen (NACK registry and
 * coalescer, egress retransmit reserve, gap watchdog), the RTO
 * estimator says HOW LONG to wait, and the sequence allocator owns
 * seq uniqueness — but nothing remembers WHICH sent cells are still
 * unacked, how many attempts each has had, or when each becomes due
 * again. Without that ledger a sender either resends blindly
 * (duplicates, wasted egress reserve) or forgets tail loss entirely.
 *
 * This slice owns only that bookkeeping. It sends nothing, parses
 * no wire frames, stores no payloads, and starts no timers: the
 * caller tracks each cell it actually sends, feeds authenticated
 * ACKs back, polls due(), and reports each resend it performs.
 *
 * Semantics (enabled only; disabled is NOT a passthrough — track()
 * rejects 'disabled' and register/unregister/ack/due/
 * markRetransmitted/abandon throw, so default behavior and the wire
 * are unchanged):
 * - track(peerId, seq, nowMs, rtoMs) records one in-flight cell
 *   with attempts=1 and deadline nowMs+rtoMs. A duplicate seq is
 *   rejected without mutation (a resend must go through
 *   markRetransmitted, never re-track, so attempts cannot reset).
 *   Unknown peers reject and create no state. A full per-peer
 *   ledger rejects 'full' and evicts nothing — the caller must
 *   stop sending to that peer, not silently drop the oldest cell.
 * - ack(peerId, cumulativeThroughSeq, selectiveSeqs) removes every
 *   tracked seq <= cumulativeThroughSeq plus the listed selective
 *   seqs, atomically: all inputs are validated before any removal.
 *   A cumulative ACK beyond the highest seq ever tracked for the
 *   peer throws and mutates nothing (fail-closed against a forged
 *   or misrouted ACK clearing real state). Selective seqs that are
 *   not tracked are ignored and counted as spurious.
 * - due(peerId, nowMs) is read-only and splits expired cells into
 *   `retransmit` (attempts < maxAttempts) and `exhausted`
 *   (attempts == maxAttempts), both sorted by seq. Exhausted cells
 *   are never silently dropped: they stay tracked until ACKed or
 *   the caller tears the peer down via abandon().
 * - markRetransmitted(peerId, seq, nowMs, rtoMs) increments
 *   attempts and re-arms the deadline; it throws for an untracked
 *   seq and once attempts == maxAttempts (no infinite retry).
 * - unregister(peerId) throws while cells are unacked; abandon()
 *   is the explicit, counted way to discard a peer and its ledger.
 * - Bounded, fail-closed: at most maxPeers peers, at most
 *   maxUnackedPerPeer cells each; overflow throws/rejects and
 *   evicts nobody. Time must be monotonic non-decreasing across
 *   calls; a regressed clock throws and mutates nothing.
 * - snapshot() counts only — no peer IDs, no seqs.
 *
 * Caller contract: register only authenticated peers; track every
 * cell actually sent exactly once; feed only authenticated ACKs;
 * call markRetransmitted only after a resend actually happened;
 * treat any `exhausted` cell as a peer-teardown decision, not a
 * silent drop. This slice grants no permission to send — egress,
 * credit, window, and pacing guards still apply upstream.
 *
 * Non-claims: not a sender, timer, RTO estimator, congestion or
 * flow control, or wire format; not persistence (restart forgets
 * the ledger); no WAN/NAT/public-network claim. Local evidence
 * only; the external 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_MAX_UNACKED_PER_PEER = 1024;
const DEFAULT_MAX_ATTEMPTS = 5;
const MAX_PEER_ID_LENGTH = 128;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validatePositiveInt(name, value, max) {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new RangeError(`${name} must be a safe integer in [1, ${max}]`);
  }
}

function validateSeq(name, value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative safe integer`);
  }
}

class EpochRetransmitLedger {
  constructor(options = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('options must be an object');
    }
    const {
      enabled = false,
      maxPeers = DEFAULT_MAX_PEERS,
      maxUnackedPerPeer = DEFAULT_MAX_UNACKED_PER_PEER,
      maxAttempts = DEFAULT_MAX_ATTEMPTS,
    } = options;
    if (typeof enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    validatePositiveInt('maxPeers', maxPeers, 65_536);
    validatePositiveInt('maxUnackedPerPeer', maxUnackedPerPeer, 1_000_000);
    validatePositiveInt('maxAttempts', maxAttempts, 1_000);
    this.enabled = enabled;
    this.maxPeers = maxPeers;
    this.maxUnackedPerPeer = maxUnackedPerPeer;
    this.maxAttempts = maxAttempts;
    // peerId -> { cells: Map<seq, {attempts, deadlineMs}>, highestTrackedSeq }
    this._peers = new Map();
    this._lastNowMs = null;
    this._counters = {
      registered: 0, unregistered: 0, abandoned: 0, abandonedCells: 0,
      tracked: 0, acked: 0, retransmitted: 0, spuriousSelectiveAcks: 0,
      rejectedDisabled: 0, rejectedUnknownPeer: 0,
      rejectedDuplicate: 0, rejectedFull: 0,
    };
  }

  _assertEnabled(action) {
    if (!this.enabled) {
      throw new Error(`epoch retransmit ledger: disabled, refusing to ${action}`);
    }
  }

  _advanceClock(nowMs) {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new RangeError('nowMs must be a non-negative safe integer');
    }
    if (this._lastNowMs !== null && nowMs < this._lastNowMs) {
      throw new RangeError('nowMs regressed; refusing (fail-closed)');
    }
    this._lastNowMs = nowMs;
  }

  _deadline(nowMs, rtoMs) {
    validatePositiveInt('rtoMs', rtoMs, Number.MAX_SAFE_INTEGER);
    const deadlineMs = nowMs + rtoMs;
    if (!Number.isSafeInteger(deadlineMs)) {
      throw new RangeError('deadline overflow; refusing (fail-closed)');
    }
    return deadlineMs;
  }

  _peer(peerId) {
    const peer = this._peers.get(peerId);
    if (!peer) throw new Error('peer not registered');
    return peer;
  }

  register(peerId) {
    this._assertEnabled('register');
    validatePeerId(peerId);
    if (this._peers.has(peerId)) throw new Error('peer already registered');
    if (this._peers.size >= this.maxPeers) {
      throw new Error('peer table full; refusing (fail-closed, no eviction)');
    }
    this._peers.set(peerId, { cells: new Map(), highestTrackedSeq: -1 });
    this._counters.registered += 1;
  }

  unregister(peerId) {
    this._assertEnabled('unregister');
    validatePeerId(peerId);
    const peer = this._peer(peerId);
    if (peer.cells.size > 0) {
      throw new Error('peer has unacked cells; refusing (use abandon to discard)');
    }
    this._peers.delete(peerId);
    this._counters.unregistered += 1;
  }

  /** Explicit teardown: discard peer and any unacked cells, counted. */
  abandon(peerId) {
    this._assertEnabled('abandon');
    validatePeerId(peerId);
    const peer = this._peer(peerId);
    const discarded = peer.cells.size;
    this._peers.delete(peerId);
    this._counters.abandoned += 1;
    this._counters.abandonedCells += discarded;
    return { discarded };
  }

  track(peerId, seq, nowMs, rtoMs) {
    validatePeerId(peerId);
    validateSeq('seq', seq);
    if (!this.enabled) {
      this._counters.rejectedDisabled += 1;
      return { accepted: false, reason: 'disabled' };
    }
    this._advanceClock(nowMs);
    const deadlineMs = this._deadline(nowMs, rtoMs);
    const peer = this._peers.get(peerId);
    if (!peer) {
      this._counters.rejectedUnknownPeer += 1;
      return { accepted: false, reason: 'unknown-peer' };
    }
    if (peer.cells.has(seq)) {
      this._counters.rejectedDuplicate += 1;
      return { accepted: false, reason: 'duplicate' };
    }
    if (peer.cells.size >= this.maxUnackedPerPeer) {
      this._counters.rejectedFull += 1;
      return { accepted: false, reason: 'full' };
    }
    peer.cells.set(seq, { attempts: 1, deadlineMs });
    if (seq > peer.highestTrackedSeq) peer.highestTrackedSeq = seq;
    this._counters.tracked += 1;
    return { accepted: true, reason: 'ok' };
  }

  ack(peerId, cumulativeThroughSeq = null, selectiveSeqs = []) {
    this._assertEnabled('ack');
    validatePeerId(peerId);
    const peer = this._peer(peerId);
    if (cumulativeThroughSeq !== null) {
      validateSeq('cumulativeThroughSeq', cumulativeThroughSeq);
      if (cumulativeThroughSeq > peer.highestTrackedSeq) {
        throw new RangeError(
          'cumulative ACK beyond highest tracked seq; refusing (fail-closed)');
      }
    }
    if (!Array.isArray(selectiveSeqs) ||
        selectiveSeqs.length > this.maxUnackedPerPeer) {
      throw new RangeError(
        'selectiveSeqs must be an array no longer than maxUnackedPerPeer');
    }
    for (const seq of selectiveSeqs) validateSeq('selectiveSeq', seq);
    // All validation done; mutate atomically from here.
    let acked = 0;
    const removed = new Set();
    if (cumulativeThroughSeq !== null) {
      for (const seq of [...peer.cells.keys()]) {
        if (seq <= cumulativeThroughSeq) {
          peer.cells.delete(seq);
          removed.add(seq);
          acked += 1;
        }
      }
    }
    for (const seq of new Set(selectiveSeqs)) {
      if (removed.has(seq)) continue;
      if (peer.cells.delete(seq)) acked += 1;
      else this._counters.spuriousSelectiveAcks += 1;
    }
    this._counters.acked += acked;
    return { acked, remaining: peer.cells.size };
  }

  /** Read-only: expired cells split into retransmit vs exhausted. */
  due(peerId, nowMs) {
    this._assertEnabled('due');
    validatePeerId(peerId);
    this._advanceClock(nowMs);
    const peer = this._peer(peerId);
    const retransmit = [];
    const exhausted = [];
    for (const [seq, cell] of peer.cells) {
      if (cell.deadlineMs > nowMs) continue;
      const entry = { seq, attempts: cell.attempts, deadlineMs: cell.deadlineMs };
      if (cell.attempts < this.maxAttempts) retransmit.push(entry);
      else exhausted.push(entry);
    }
    retransmit.sort((a, b) => a.seq - b.seq);
    exhausted.sort((a, b) => a.seq - b.seq);
    return { retransmit, exhausted };
  }

  markRetransmitted(peerId, seq, nowMs, rtoMs) {
    this._assertEnabled('markRetransmitted');
    validatePeerId(peerId);
    validateSeq('seq', seq);
    this._advanceClock(nowMs);
    const deadlineMs = this._deadline(nowMs, rtoMs);
    const peer = this._peer(peerId);
    const cell = peer.cells.get(seq);
    if (!cell) throw new Error('seq not tracked (already acked or never sent)');
    if (cell.attempts >= this.maxAttempts) {
      throw new Error('maxAttempts reached; refusing further retransmit (fail-closed)');
    }
    cell.attempts += 1;
    cell.deadlineMs = deadlineMs;
    this._counters.retransmitted += 1;
    return { attempts: cell.attempts, deadlineMs };
  }

  unackedCount(peerId) {
    validatePeerId(peerId);
    if (!this.enabled) return 0;
    const peer = this._peers.get(peerId);
    return peer ? peer.cells.size : 0;
  }

  snapshot() {
    let unacked = 0;
    for (const peer of this._peers.values()) unacked += peer.cells.size;
    return {
      enabled: this.enabled,
      peers: this._peers.size,
      unacked,
      maxPeers: this.maxPeers,
      maxUnackedPerPeer: this.maxUnackedPerPeer,
      maxAttempts: this.maxAttempts,
      ...this._counters,
    };
  }
}

export { EpochRetransmitLedger };
