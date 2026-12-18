
/**
 * EpochKeyUsageGuard — opt-in, unwired, default off, no timers.
 *
 * Per-peer, per-epoch key-usage budget for the epoch plane.
 * Queued guards bound volume in aggregate (egress, fair-share,
 * flow credit, cwnd, pacing), datagram size (MTU guard), which
 * epoch a receiver accepts (transition guard) and how seqs are
 * allocated inside an epoch (sequence allocator) — but nothing
 * bounds how much one epoch's key material may be USED before
 * the epoch must roll. AEAD safety degrades with use: nonce /
 * counter space is finite, and per-key invocation and byte
 * limits (the reason TLS 1.3 / QUIC mandate key update) are a
 * hard cryptographic bound, not a performance knob. A long-lived
 * session that never rolls its epoch silently walks toward
 * counter exhaustion, where the only safe move left is an
 * abrupt stop. This slice owns only that accounting decision:
 * cells, bytes and age spent under the current epoch, a
 * warning band so rekey can be scheduled early, and a
 * fail-closed stop at the budget. It derives no keys, encrypts
 * nothing, parses no wire frames, authenticates nobody and
 * starts no timers: key derivation and the rekey handshake stay
 * with the caller.
 *
 * Semantics:
 * - Disabled (default) never withholds: tryUse() allows with
 *   reason 'disabled' and holds no state, so default behavior
 *   and wire are unchanged. State calls (register, noteRekey,
 *   unregister, abandon) throw while disabled, so no state
 *   accumulates behind the flag.
 * - Enabled: register(peerId, epoch, nowMs) pins the peer's
 *   current epoch with zero usage. tryUse(peerId, epoch, bytes,
 *   nowMs) is the pre-send check for one cell of `bytes` under
 *   `epoch`: it commits usage atomically with the check, or
 *   denies whole and mutates nothing.
 * - Epoch mismatch denies ('epoch-mismatch', unmutated): usage
 *   is never booked against an epoch other than the pinned
 *   one, so a stale sender cannot spend the new epoch's budget
 *   nor hide spend in a dead epoch.
 * - Budgets fail closed: a cell that would exceed
 *   maxCellsPerEpoch (default 2^20) denies
 *   'cell-budget-exhausted', one that would exceed
 *   maxBytesPerEpoch (default 2^30) denies whole
 *   'byte-budget-exhausted' (never partially booked), and at
 *   age >= maxEpochAgeMs (default 1 h, exclusive deadline) any
 *   use denies 'epoch-expired' even with budget left — an idle
 *   epoch still ages out. Every budget/age denial carries
 *   rekeyRequired: true; the only way forward is noteRekey().
 * - Warning band: once any dimension (cells, bytes, age)
 *   reaches warnAtPercent (default 80) of its budget, admitted
 *   cells return reason 'rekey-advised' instead of
 *   'within-budget', so the caller can roll the epoch before
 *   the hard stop instead of discovering it mid-burst.
 * - noteRekey(peerId, newEpoch, nowMs) is the caller's
 *   assertion that fresh key material for newEpoch is in
 *   place: newEpoch must be strictly greater than the pinned
 *   epoch and at most maxEpochJump (default 1) ahead — a
 *   corrupted rotation cannot skip the peer into an epoch the
 *   receiver will never accept. Usage resets to zero, the age
 *   clock restarts, and the retired epoch's final usage is
 *   returned and counted. Rekeying early (before exhaustion)
 *   is always allowed; there is no minimum epoch lifetime, so
 *   a suspected compromise can roll immediately.
 * - Bounds fail closed with nothing mutated on rejection: peer
 *   table maxPeers (default 256) with no eviction (evicting a
 *   peer would forget its spend and reopen the budget),
 *   epoch space 0..2^32-1, per-cell bytes bounded by
 *   maxCellBytes (default 65536), unknown peer throws creating
 *   nothing, duplicate register throws, per-peer clock
 *   regression throws unmutated (time never rewinds an epoch's
 *   age back inside its budget), age-deadline overflow throws.
 * - unregister(peerId, nowMs) throws while a rekey is required
 *   (budget exhausted or epoch expired): the exhausted epoch
 *   must be rolled or explicitly discarded, not silently
 *   forgotten — re-registering the same peer afterwards would
 *   otherwise mint a fresh budget under the same epoch.
 *   abandon() is the explicit, counted discard.
 * - snapshot() counts only — no peer IDs.
 *
 * Caller contract: register at handshake with the negotiated
 * epoch; ask tryUse before sealing each cell and seal only on
 * allowed, under exactly the epoch asked about; treat
 * 'rekey-advised' as schedule-the-rollover-now and any
 * rekeyRequired denial as stop-and-roll before the next cell;
 * noteRekey only after the new epoch's keys are actually
 * installed (pairs with the queued transition guard's
 * advance() on the receiver and the sequence allocator's
 * rollover on the sender). This guard is permission about key
 * USAGE, never about volume, size or trust: every other queued
 * guard still bounds the send.
 *
 * Non-claims: not key derivation, AEAD, nonce management, a
 * rekey handshake, authentication, or persistence (restart
 * forgets spend — re-register at the current epoch only if
 * spend is known to be zero, else roll first). The default
 * budgets are conservative placeholders, not a cryptographic
 * claim for any specific cipher; the wiring decision must set
 * them from the actual AEAD's per-key limits. No WAN/NAT/
 * public-network claim; local evidence only, the external 72h
 * canary remains a separate gate.
 */

const DEFAULT_MAX_PEERS = 256;
const DEFAULT_MAX_CELLS_PER_EPOCH = 1048576; // 2^20
const DEFAULT_MAX_BYTES_PER_EPOCH = 1073741824; // 2^30
const DEFAULT_MAX_EPOCH_AGE_MS = 3600000; // 1 h
const DEFAULT_WARN_AT_PERCENT = 80;
const DEFAULT_MAX_EPOCH_JUMP = 1;
const DEFAULT_MAX_CELL_BYTES = 65536;
const MAX_EPOCH = 4294967295; // 2^32 - 1
const MAX_ID_LENGTH = 128;

function validateId(name, value) {
  if (typeof value !== 'string' || value.length === 0 ||
      value.length > MAX_ID_LENGTH) {
    throw new TypeError(name + ' must be a non-empty string <= 128 chars');
  }
}

function validateInt(name, value, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(
      name + ' must be a safe integer in [' + min + ', ' + max + ']');
  }
}

function validateNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    throw new TypeError('nowMs must be a non-negative safe integer');
  }
}

class EpochKeyUsageGuard {
  constructor(options) {
    const opts = options || {};
    if (typeof opts !== 'object' || Array.isArray(opts)) {
      throw new TypeError('options must be an object');
    }
    this.enabled = opts.enabled === undefined ? false : opts.enabled;
    if (typeof this.enabled !== 'boolean') {
      throw new TypeError('enabled must be a boolean');
    }
    const pick = (name, fallback) =>
      opts[name] === undefined ? fallback : opts[name];
    this.maxPeers = pick('maxPeers', DEFAULT_MAX_PEERS);
    this.maxCellsPerEpoch = pick('maxCellsPerEpoch',
      DEFAULT_MAX_CELLS_PER_EPOCH);
    this.maxBytesPerEpoch = pick('maxBytesPerEpoch',
      DEFAULT_MAX_BYTES_PER_EPOCH);
    this.maxEpochAgeMs = pick('maxEpochAgeMs', DEFAULT_MAX_EPOCH_AGE_MS);
    this.warnAtPercent = pick('warnAtPercent', DEFAULT_WARN_AT_PERCENT);
    this.maxEpochJump = pick('maxEpochJump', DEFAULT_MAX_EPOCH_JUMP);
    this.maxCellBytes = pick('maxCellBytes', DEFAULT_MAX_CELL_BYTES);
    validateInt('maxPeers', this.maxPeers, 1, 65536);
    // Caps keep used*100 (warning math) far inside safe integers.
    validateInt('maxCellsPerEpoch', this.maxCellsPerEpoch, 1, 2147483647);
    validateInt('maxBytesPerEpoch', this.maxBytesPerEpoch, 1, 1099511627776);
    validateInt('maxEpochAgeMs', this.maxEpochAgeMs, 1, 86400000);
    validateInt('warnAtPercent', this.warnAtPercent, 1, 100);
    validateInt('maxEpochJump', this.maxEpochJump, 1, MAX_EPOCH);
    validateInt('maxCellBytes', this.maxCellBytes, 1, 1048576);
    if (this.maxCellBytes > this.maxBytesPerEpoch) {
      throw new TypeError(
        'require maxCellBytes <= maxBytesPerEpoch');
    }
    this.peers = new Map();
    this.counters = {
      registered: 0, admitted: 0, admittedWarned: 0, admittedBytes: 0,
      deniedEpochMismatch: 0, deniedCellBudget: 0, deniedByteBudget: 0,
      deniedEpochExpired: 0, rekeys: 0, rekeysWhileExhausted: 0,
      retiredCells: 0, retiredBytes: 0,
      abandoned: 0, unregistered: 0,
    };
  }

  _requireEnabled(op) {
    if (!this.enabled) {
      throw new Error('EpochKeyUsageGuard disabled: ' + op);
    }
  }

  _peer(peerId, nowMs) {
    validateId('peerId', peerId);
    validateNow(nowMs);
    const peer = this.peers.get(peerId);
    if (!peer) throw new Error('unknown peer');
    if (nowMs < peer.lastNowMs) {
      throw new Error('clock regression');
    }
    return peer;
  }

  _ageMs(peer, nowMs) {
    return nowMs - peer.startedMs;
  }

  _expired(peer, nowMs) {
    return this._ageMs(peer, nowMs) >= this.maxEpochAgeMs;
  }

  _exhausted(peer) {
    return peer.cells >= this.maxCellsPerEpoch ||
      peer.bytes >= this.maxBytesPerEpoch;
  }

  _warned(peer, nowMs) {
    const pct = this.warnAtPercent;
    return peer.cells * 100 >= this.maxCellsPerEpoch * pct ||
      peer.bytes * 100 >= this.maxBytesPerEpoch * pct ||
      this._ageMs(peer, nowMs) * 100 >= this.maxEpochAgeMs * pct;
  }

  _remaining(peer, nowMs) {
    return {
      cellsRemaining: this.maxCellsPerEpoch - peer.cells,
      bytesRemaining: this.maxBytesPerEpoch - peer.bytes,
      ageRemainingMs: Math.max(0,
        this.maxEpochAgeMs - this._ageMs(peer, nowMs)),
    };
  }

  register(peerId, epoch, nowMs) {
    this._requireEnabled('register');
    validateId('peerId', peerId);
    validateInt('epoch', epoch, 0, MAX_EPOCH);
    validateNow(nowMs);
    if (!Number.isSafeInteger(nowMs + this.maxEpochAgeMs)) {
      throw new Error('epoch deadline overflow');
    }
    if (this.peers.has(peerId)) throw new Error('peer already registered');
    if (this.peers.size >= this.maxPeers) {
      throw new Error('peer table full');
    }
    this.peers.set(peerId, {
      epoch, cells: 0, bytes: 0, startedMs: nowMs, lastNowMs: nowMs,
    });
    this.counters.registered += 1;
    return { registered: true, epoch,
      ...this._remaining(this.peers.get(peerId), nowMs) };
  }

  tryUse(peerId, epoch, bytes, nowMs) {
    if (!this.enabled) {
      return { allowed: true, reason: 'disabled', rekeyRequired: false,
        epoch: null };
    }
    validateInt('epoch', epoch, 0, MAX_EPOCH);
    validateInt('bytes', bytes, 1, this.maxCellBytes);
    const peer = this._peer(peerId, nowMs);
    const deny = (reason, counter) => {
      this.counters[counter] += 1;
      peer.lastNowMs = nowMs;
      return { allowed: false, reason,
        rekeyRequired: reason !== 'epoch-mismatch',
        epoch: peer.epoch, ...this._remaining(peer, nowMs) };
    };
    if (epoch !== peer.epoch) return deny('epoch-mismatch',
      'deniedEpochMismatch');
    if (this._expired(peer, nowMs)) return deny('epoch-expired',
      'deniedEpochExpired');
    if (peer.cells + 1 > this.maxCellsPerEpoch) {
      return deny('cell-budget-exhausted', 'deniedCellBudget');
    }
    if (peer.bytes + bytes > this.maxBytesPerEpoch) {
      return deny('byte-budget-exhausted', 'deniedByteBudget');
    }
    peer.cells += 1;
    peer.bytes += bytes;
    peer.lastNowMs = nowMs;
    this.counters.admitted += 1;
    this.counters.admittedBytes += bytes;
    const warned = this._warned(peer, nowMs);
    if (warned) this.counters.admittedWarned += 1;
    return { allowed: true,
      reason: warned ? 'rekey-advised' : 'within-budget',
      rekeyRequired: false, epoch: peer.epoch,
      ...this._remaining(peer, nowMs) };
  }

  noteRekey(peerId, newEpoch, nowMs) {
    this._requireEnabled('noteRekey');
    validateInt('newEpoch', newEpoch, 0, MAX_EPOCH);
    const peer = this._peer(peerId, nowMs);
    if (newEpoch <= peer.epoch) {
      throw new Error('newEpoch must be strictly greater than current');
    }
    if (newEpoch - peer.epoch > this.maxEpochJump) {
      throw new Error('epoch jump too large');
    }
    if (!Number.isSafeInteger(nowMs + this.maxEpochAgeMs)) {
      throw new Error('epoch deadline overflow');
    }
    const retired = { epoch: peer.epoch, cells: peer.cells,
      bytes: peer.bytes, ageMs: this._ageMs(peer, nowMs) };
    const wasExhausted = this._exhausted(peer) ||
      this._expired(peer, nowMs);
    peer.epoch = newEpoch;
    peer.cells = 0;
    peer.bytes = 0;
    peer.startedMs = nowMs;
    peer.lastNowMs = nowMs;
    this.counters.rekeys += 1;
    if (wasExhausted) this.counters.rekeysWhileExhausted += 1;
    this.counters.retiredCells += retired.cells;
    this.counters.retiredBytes += retired.bytes;
    return { rekeyed: true, epoch: newEpoch, retired,
      ...this._remaining(peer, nowMs) };
  }

  status(peerId, nowMs) {
    if (!this.enabled) {
      return { state: 'disabled', epoch: null };
    }
    const peer = this._peer(peerId, nowMs);
    peer.lastNowMs = nowMs;
    const expired = this._expired(peer, nowMs);
    const exhausted = this._exhausted(peer);
    const state = expired ? 'expired'
      : exhausted ? 'exhausted'
      : this._warned(peer, nowMs) ? 'rekey-advised' : 'fresh';
    return { state, epoch: peer.epoch, cells: peer.cells,
      bytes: peer.bytes, ageMs: this._ageMs(peer, nowMs),
      rekeyRequired: expired || exhausted,
      ...this._remaining(peer, nowMs) };
  }

  unregister(peerId, nowMs) {
    this._requireEnabled('unregister');
    const peer = this._peer(peerId, nowMs);
    if (this._exhausted(peer) || this._expired(peer, nowMs)) {
      throw new Error(
        'rekey required; noteRekey or abandon before unregister');
    }
    this.peers.delete(peerId);
    this.counters.unregistered += 1;
    return { unregistered: true };
  }

  abandon(peerId) {
    this._requireEnabled('abandon');
    validateId('peerId', peerId);
    if (!this.peers.delete(peerId)) throw new Error('unknown peer');
    this.counters.abandoned += 1;
    return { abandoned: true };
  }

  snapshot() {
    let peersWarned = 0;
    let peersExhausted = 0;
    for (const peer of this.peers.values()) {
      if (this._exhausted(peer)) peersExhausted += 1;
      else if (this._warned(peer, peer.lastNowMs)) peersWarned += 1;
    }
    return {
      enabled: this.enabled,
      peers: this.peers.size,
      peersWarned, peersExhausted,
      ...this.counters,
    };
  }
}

export { EpochKeyUsageGuard };
