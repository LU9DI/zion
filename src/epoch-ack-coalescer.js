
/**
 * EpochAckCoalescer — opt-in, unwired, default off.
 *
 * Receiver-side delayed-ACK decision for the epoch plane. Queued
 * guards coalesce NACKs (night19) and the retransmit ledger
 * (night28) consumes cumulative ACKs sender-side, but nothing
 * decides WHEN the receiver emits a cumulative ACK: acking every
 * delivered cell spends egress budget and peer processing on
 * control traffic, while acking too rarely stalls the sender's
 * window/credit and inflates its RTO samples. This slice owns
 * only that timing decision. It sends nothing, parses no wire
 * frames, generates no selective-ACK blocks, and starts no
 * timers: the caller reports each in-order delivery advance,
 * polls for deadline expiry, and sends the ACK itself whenever
 * this slice says one is due.
 *
 * Semantics:
 * - Disabled (default) is fail-safe, never withholding: every
 *   noteDelivered() returns ack:true reason 'disabled', so
 *   default behavior and the wire are unchanged. register /
 *   unregister / poll / flush / abandon throw while disabled,
 *   so no state can accumulate behind the flag.
 * - Enabled: noteDelivered(peerId, cumulativeSeq, nowMs, flags)
 *   records that delivery has advanced contiguously through
 *   cumulativeSeq. An ACK is due immediately when flags say
 *   outOfOrder, gapFilled, or endOfEpoch (loss/recovery/end
 *   signals must never wait), when the pending cell count
 *   reaches ackEveryCells ('threshold'), or on a duplicate
 *   cumulativeSeq ('duplicate' — a retransmit of already-acked
 *   data means the earlier ACK was probably lost). Otherwise
 *   the ACK is deferred: pending cells accumulate and a
 *   deadline of firstPendingAt + maxDelayMs is armed; poll()
 *   reports 'deadline' once nowMs reaches it. Emitting an ACK
 *   (any reason) clears pending and the deadline.
 * - cumulativeSeq must never regress for a peer: a smaller seq
 *   throws and mutates nothing (stale/forged delivery report).
 *   A forward jump counts as that many pending cells, bounded
 *   by maxBatchCells per call; larger jumps throw unmutated.
 * - Unknown peers throw and create no state. Peer table is
 *   bounded (maxPeers) fail-closed, evicting nobody. Time must
 *   be monotonic non-decreasing per peer; a regressed clock
 *   throws and mutates nothing.
 * - unregister() throws while an ACK is pending (the peer must
 *   not vanish owing the sender an ACK); flush() emits it,
 *   abandon() is the explicit counted discard.
 * - snapshot() counts only — no peer IDs, no seqs.
 *
 * Caller contract: register only authenticated peers with the
 * cumulative seq already delivered before registration (default
 * -1 = nothing delivered); report only authenticated, in-order
 * delivery advances; poll at least every maxDelayMs while a
 * deadline is armed or the ACK waits for the next poll; send
 * the ACK promptly when told. This slice grants no permission
 * to send — egress/pacing guards still apply to the ACK itself.
 *
 * Non-claims: not a sender, timer, SACK generator, congestion
 * or flow control, or wire format; not persistence (restart
 * forgets pending ACKs, so flush before shutdown); no
 * WAN/NAT/public-network claim. Local evidence only; the
 * external 72h canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_ACK_EVERY_CELLS = 8;
const DEFAULT_MAX_DELAY_MS = 50;
const DEFAULT_MAX_BATCH_CELLS = 4096;
const MAX_PEER_ID_LENGTH = 128;

function validatePeerId(peerId) {
  if (typeof peerId !== 'string' || peerId.length === 0 ||
      peerId.length > MAX_PEER_ID_LENGTH) {
    throw new TypeError('peerId must be a non-empty string <= 128 chars');
  }
}

function validatePositiveInt(name, value, max) {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new TypeError(name + ' must be a safe integer in [1, ' + max + ']');
  }
}

function validateNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

class EpochAckCoalescer {
  constructor(options) {
    const opts = options || {};
    if (typeof opts !== 'object' || Array.isArray(opts)) {
      throw new TypeError('options must be an object');
    }
    this.enabled = opts.enabled === undefined ? false : opts.enabled;
    if (typeof this.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    this.maxPeers = opts.maxPeers === undefined
      ? DEFAULT_MAX_PEERS : opts.maxPeers;
    this.ackEveryCells = opts.ackEveryCells === undefined
      ? DEFAULT_ACK_EVERY_CELLS : opts.ackEveryCells;
    this.maxDelayMs = opts.maxDelayMs === undefined
      ? DEFAULT_MAX_DELAY_MS : opts.maxDelayMs;
    this.maxBatchCells = opts.maxBatchCells === undefined
      ? DEFAULT_MAX_BATCH_CELLS : opts.maxBatchCells;
    validatePositiveInt('maxPeers', this.maxPeers, 65536);
    validatePositiveInt('ackEveryCells', this.ackEveryCells, 1048576);
    validatePositiveInt('maxDelayMs', this.maxDelayMs, 3600000);
    validatePositiveInt('maxBatchCells', this.maxBatchCells, 1048576);
    this.peers = new Map();
    this.counters = {
      acksEmitted: 0, immediateAcks: 0, thresholdAcks: 0,
      deadlineAcks: 0, duplicateAcks: 0, flushAcks: 0,
      deferredNotes: 0, abandonedPeers: 0, abandonedPendingCells: 0,
    };
  }

  requireEnabled(op) {
    if (!this.enabled) throw new Error(op + ': EpochAckCoalescer disabled');
  }

  requirePeer(peerId) {
    validatePeerId(peerId);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    return peer;
  }

  checkClock(peer, nowMs) {
    validateNow(nowMs);
    if (nowMs < peer.lastNowMs) throw new Error('clock regression');
  }

  emit(peer, reason) {
    peer.pendingCells = 0;
    peer.deadlineMs = null;
    this.counters.acksEmitted += 1;
    if (reason === 'threshold') this.counters.thresholdAcks += 1;
    else if (reason === 'deadline') this.counters.deadlineAcks += 1;
    else if (reason === 'duplicate') this.counters.duplicateAcks += 1;
    else if (reason === 'flush') this.counters.flushAcks += 1;
    else this.counters.immediateAcks += 1;
    return {
      ack: true, reason, cumulativeSeq: peer.cumulativeSeq,
      pendingCells: 0, deadlineMs: null,
    };
  }

  register(peerId, initialCumulativeSeq) {
    this.requireEnabled('register');
    validatePeerId(peerId);
    const initial = initialCumulativeSeq === undefined
      ? -1 : initialCumulativeSeq;
    if (!Number.isSafeInteger(initial) || initial < -1) {
      throw new TypeError('initialCumulativeSeq must be a safe integer >= -1');
    }
    if (this.peers.has(peerId)) throw new Error('peer already registered');
    if (this.peers.size >= this.maxPeers) throw new Error('peer table full');
    this.peers.set(peerId, {
      cumulativeSeq: initial, pendingCells: 0,
      deadlineMs: null, lastNowMs: 0,
    });
    return { registered: true, peers: this.peers.size };
  }

  noteDelivered(peerId, cumulativeSeq, nowMs, flags) {
    validatePeerId(peerId);
    if (!Number.isSafeInteger(cumulativeSeq) || cumulativeSeq < 0) {
      throw new TypeError('cumulativeSeq must be a non-negative safe integer');
    }
    validateNow(nowMs);
    const f = flags || {};
    if (typeof f !== 'object' || Array.isArray(f)) {
      throw new TypeError('flags must be an object');
    }
    for (const key of ['outOfOrder', 'gapFilled', 'endOfEpoch']) {
      if (f[key] !== undefined && typeof f[key] !== 'boolean') {
        throw new TypeError('flags.' + key + ' must be a boolean');
      }
    }
    if (!this.enabled) {
      // Fail-safe: never withhold an ACK behind the flag.
      return {
        ack: true, reason: 'disabled', cumulativeSeq,
        pendingCells: 0, deadlineMs: null,
      };
    }
    const peer = this.requirePeer(peerId);
    this.checkClock(peer, nowMs);
    if (cumulativeSeq < peer.cumulativeSeq) {
      throw new Error('cumulativeSeq regression');
    }
    const delta = cumulativeSeq - peer.cumulativeSeq;
    if (delta > this.maxBatchCells) {
      throw new Error('delivery batch exceeds maxBatchCells');
    }
    const armsDeadline = peer.pendingCells === 0 && delta > 0 &&
      !f.outOfOrder && !f.gapFilled && !f.endOfEpoch &&
      peer.pendingCells + delta < this.ackEveryCells;
    if (armsDeadline && nowMs > Number.MAX_SAFE_INTEGER - this.maxDelayMs) {
      throw new Error('deadline overflow');
    }
    peer.lastNowMs = nowMs;
    if (delta === 0) return this.emit(peer, 'duplicate');
    peer.cumulativeSeq = cumulativeSeq;
    peer.pendingCells += delta;
    if (f.endOfEpoch) return this.emit(peer, 'end-of-epoch');
    if (f.gapFilled) return this.emit(peer, 'gap-filled');
    if (f.outOfOrder) return this.emit(peer, 'out-of-order');
    if (peer.pendingCells >= this.ackEveryCells) {
      return this.emit(peer, 'threshold');
    }
    if (peer.deadlineMs === null) {
      peer.deadlineMs = nowMs + this.maxDelayMs;
    }
    this.counters.deferredNotes += 1;
    return {
      ack: false, reason: 'deferred', cumulativeSeq: peer.cumulativeSeq,
      pendingCells: peer.pendingCells, deadlineMs: peer.deadlineMs,
    };
  }

  poll(peerId, nowMs) {
    this.requireEnabled('poll');
    const peer = this.requirePeer(peerId);
    this.checkClock(peer, nowMs);
    peer.lastNowMs = nowMs;
    if (peer.pendingCells > 0 && peer.deadlineMs !== null &&
        nowMs >= peer.deadlineMs) {
      return this.emit(peer, 'deadline');
    }
    return {
      ack: false, reason: peer.pendingCells > 0 ? 'waiting' : 'idle',
      cumulativeSeq: peer.cumulativeSeq,
      pendingCells: peer.pendingCells, deadlineMs: peer.deadlineMs,
    };
  }

  flush(peerId) {
    this.requireEnabled('flush');
    const peer = this.requirePeer(peerId);
    if (peer.pendingCells === 0) {
      return {
        ack: false, reason: 'idle', cumulativeSeq: peer.cumulativeSeq,
        pendingCells: 0, deadlineMs: null,
      };
    }
    return this.emit(peer, 'flush');
  }

  unregister(peerId) {
    this.requireEnabled('unregister');
    const peer = this.requirePeer(peerId);
    if (peer.pendingCells > 0) {
      throw new Error('peer has a pending ACK; flush or abandon first');
    }
    this.peers.delete(peerId);
    return { unregistered: true, peers: this.peers.size };
  }

  abandon(peerId) {
    this.requireEnabled('abandon');
    const peer = this.requirePeer(peerId);
    this.counters.abandonedPeers += 1;
    this.counters.abandonedPendingCells += peer.pendingCells;
    const discarded = peer.pendingCells;
    this.peers.delete(peerId);
    return { abandoned: true, discardedPendingCells: discarded };
  }

  snapshot() {
    let pendingPeers = 0;
    let pendingCells = 0;
    for (const peer of this.peers.values()) {
      if (peer.pendingCells > 0) pendingPeers += 1;
      pendingCells += peer.pendingCells;
    }
    return {
      enabled: this.enabled, peers: this.peers.size,
      pendingPeers, pendingCells, ...this.counters,
    };
  }
}

export { EpochAckCoalescer };
